#!/usr/bin/env python3
"""Network Search Tool.

A dependency-free defensive network reconnaissance and administration
toolkit for networks you own or are authorized to test: discovery,
DNS/WHOIS lookups, ping quality, traceroute, TCP port/banner/risk checks,
TLS and HTTP security-header audits, DNS security records, subnet
splitting/merging, Wake-on-LAN, MAC vendor lookup, proxy checks, network
calculators, and a combined reconnaissance report with JSON/CSV export.

Defensive use only: no exploitation, password guessing, denial of
service, evasion, or traffic interception features are included.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import io
import ipaddress
import json
import math
import platform
import re
import socket
import ssl
import statistics
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

__version__ = "2.0.0"

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 6379, 8080, 8443, 27017]
MAX_HOSTS = 1024
MAX_SUBNETS = 256


@dataclass
class HostResult:
    ip: str
    reachable: bool
    hostname: str | None = None


@dataclass
class PortResult:
    port: int
    open: bool
    service: str | None = None
    banner: str | None = None
    risk_level: str = "info"
    risk_reason: str | None = None
    recommendation: str | None = None


# Defensive exposure guidance for well-known services. This only classifies
# an already-discovered open port; it never tries to exploit the service.
PORT_RISKS: dict[int, tuple[str, str, str]] = {
    21: ("high", "FTP may send credentials and files without encryption.", "Disable FTP or replace it with SFTP/FTPS and restrict access by firewall."),
    23: ("critical", "Telnet sends credentials and commands in clear text.", "Disable Telnet immediately and use SSH instead."),
    25: ("medium", "SMTP can be abused for spam if relaying is misconfigured.", "Require authentication/TLS and confirm the server is not an open relay."),
    53: ("medium", "Exposed DNS can be abused for amplification if recursion is open.", "Disable open recursion for untrusted clients."),
    80: ("low", "Plain HTTP is not encrypted.", "Redirect to HTTPS and enable HSTS."),
    110: ("high", "POP3 without TLS may expose mail credentials.", "Use POP3S (995) or disable POP3."),
    143: ("high", "IMAP without TLS may expose mail credentials.", "Use IMAPS (993) or require STARTTLS."),
    445: ("critical", "SMB exposure is a common ransomware and lateral-movement path.", "Never expose SMB to untrusted networks; block it at the firewall."),
    3306: ("critical", "MySQL database port is exposed.", "Bind the database to localhost/VPN only and block public access."),
    3389: ("critical", "RDP is heavily targeted for password attacks.", "Put RDP behind a VPN, enable NLA/MFA, and restrict source IPs."),
    5432: ("critical", "PostgreSQL database port is exposed.", "Bind the database to localhost/VPN only and block public access."),
    5900: ("high", "VNC remote desktop is exposed and often weakly protected.", "Tunnel VNC through SSH/VPN and use a strong password."),
    6379: ("critical", "Redis is exposed; unauthenticated Redis can lead to data loss.", "Enable authentication, bind to localhost, and block public access."),
    8080: ("medium", "Alternate HTTP/admin interfaces are often left unpatched.", "Confirm what this service is, patch it, and restrict access."),
    8443: ("medium", "Alternate HTTPS/admin interface is exposed.", "Confirm what this service is, patch it, and restrict access."),
    27017: ("critical", "MongoDB database port is exposed.", "Enable authentication, bind to localhost/VPN, and block public access."),
}


def port_risk(port: int, is_open: bool) -> tuple[str, str | None, str | None]:
    """Return (level, reason, recommendation) for a port result."""
    if not is_open:
        return "info", None, None
    if port in PORT_RISKS:
        return PORT_RISKS[port]
    return (
        "low",
        "An open port increases the attack surface even when the service is expected.",
        "Confirm this service is needed, patched, and restricted to trusted sources.",
    )


def sanitize_banner(raw: bytes, limit: int = 200) -> str | None:
    """Turn raw banner bytes into a short printable string, or None."""
    text = raw.decode("utf-8", errors="replace")
    text = "".join(char if char.isprintable() else " " for char in text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:limit] or None


def grab_banner(sock: socket.socket, host: str, port: int, timeout: float) -> str | None:
    """Read a service banner defensively (no credentials, no exploitation).

    Many services greet first (SSH/FTP/SMTP). For HTTP-like ports a single
    harmless HEAD request is sent so the Server header can be identified.
    """
    sock.settimeout(max(0.2, min(timeout, 2.0)))
    try:
        if port in {80, 8000, 8080, 8888}:
            sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode("ascii", errors="ignore"))
        data = sock.recv(1024)
    except OSError:
        return None
    banner = sanitize_banner(data)
    if banner and port in {80, 8000, 8080, 8888}:
        server = re.search(r"Server:\s*([^\r\n]+)", data.decode("utf-8", errors="replace"), re.I)
        status = banner.split(" Server:")[0]
        return f"{status} | Server: {server.group(1).strip()}"[:200] if server else status
    return banner


def parse_ports(value: str) -> list[int]:
    """Parse a comma-separated port list and ranges, e.g. '22,80,8000-8010'."""
    ports: set[int] = set()
    for part in value.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start_text, end_text = part.split("-", 1)
            start, end = int(start_text), int(end_text)
            if start > end:
                raise argparse.ArgumentTypeError(f"Invalid port range: {part}")
            ports.update(range(start, end + 1))
        else:
            ports.add(int(part))
    invalid = [port for port in ports if not 1 <= port <= 65535]
    if invalid:
        raise argparse.ArgumentTypeError(f"Ports must be between 1 and 65535: {invalid}")
    if not ports:
        raise argparse.ArgumentTypeError("At least one port is required")
    return sorted(ports)


def expand_network(value: str) -> list[str]:
    """Expand a CIDR network into host addresses, with a safety limit."""
    network = ipaddress.ip_network(value, strict=False)
    hosts = [str(host) for host in network.hosts()]
    if not hosts:  # /32 or /128
        hosts = [str(network.network_address)]
    if len(hosts) > MAX_HOSTS:
        raise ValueError(
            f"Network has {len(hosts)} hosts; the safety limit is {MAX_HOSTS}. "
            "Use a smaller range, for example a /24."
        )
    return hosts


def reverse_dns(ip: str) -> str | None:
    try:
        hostname, _, _ = socket.gethostbyaddr(ip)
        return hostname
    except (socket.herror, socket.gaierror, OSError):
        return None


def ping(ip: str, timeout: float) -> bool:
    system = platform.system().lower()
    if system == "windows":
        command = ["ping", "-n", "1", "-w", str(max(1, int(timeout * 1000))), ip]
    elif system == "darwin":
        command = ["ping", "-c", "1", "-W", str(max(1, int(timeout * 1000))), ip]
    else:
        command = ["ping", "-c", "1", "-W", str(max(1, int(timeout))), ip]
    try:
        completed = subprocess.run(
            command,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout + 2,
            check=False,
        )
        return completed.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def discover(network: str, timeout: float, workers: int) -> list[HostResult]:
    hosts = expand_network(network)

    def check(ip: str) -> HostResult:
        reachable = ping(ip, timeout)
        return HostResult(ip=ip, reachable=reachable, hostname=reverse_dns(ip) if reachable else None)

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        results = list(executor.map(check, hosts))
    return [result for result in results if result.reachable]


def lookup(target: str) -> dict:
    """Resolve a hostname or describe an IP address."""
    try:
        ip = ipaddress.ip_address(target)
        return {
            "input": target,
            "type": f"IPv{ip.version}",
            "hostname": reverse_dns(target),
            "is_private": ip.is_private,
            "is_loopback": ip.is_loopback,
            "is_multicast": ip.is_multicast,
            "is_reserved": ip.is_reserved,
        }
    except ValueError:
        pass

    addresses: dict[str, list[str]] = {"ipv4": [], "ipv6": []}
    for family, _, _, _, sockaddr in socket.getaddrinfo(target, None):
        address = sockaddr[0]
        key = "ipv4" if family == socket.AF_INET else "ipv6"
        if address not in addresses[key]:
            addresses[key].append(address)
    return {"input": target, "type": "hostname", **addresses}


def service_name(port: int) -> str | None:
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return None


def check_port(host: str, port: int, timeout: float, banner: bool = False) -> PortResult:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            level, reason, recommendation = port_risk(port, True)
            return PortResult(
                port=port,
                open=True,
                service=service_name(port),
                banner=grab_banner(sock, host, port, timeout) if banner else None,
                risk_level=level,
                risk_reason=reason,
                recommendation=recommendation,
            )
    except OSError:
        level, reason, recommendation = port_risk(port, False)
        return PortResult(
            port=port, open=False, service=service_name(port),
            risk_level=level, risk_reason=reason, recommendation=recommendation,
        )


def scan_ports(
    host: str, ports: list[int], timeout: float, workers: int, banner: bool = False
) -> list[PortResult]:
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        return list(
            executor.map(lambda port: check_port(host, port, timeout, banner=banner), ports)
        )


def local_info() -> dict:
    hostname = socket.gethostname()
    local_ip = None
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("8.8.8.8", 80))
            local_ip = sock.getsockname()[0]
    except OSError:
        pass

    addresses: list[str] = []
    try:
        for _, _, _, _, sockaddr in socket.getaddrinfo(hostname, None):
            if sockaddr[0] not in addresses:
                addresses.append(sockaddr[0])
    except socket.gaierror:
        pass

    return {"hostname": hostname, "local_ip": local_ip, "addresses": addresses}


def validate_host(host: str) -> str:
    host = host.strip()
    if not host or any(char.isspace() for char in host) or host.startswith("-"):
        raise ValueError("Enter a valid hostname or IP address.")
    return host


def ping_host(host: str, count: int = 4, timeout: float = 1.0) -> dict:
    host = validate_host(host)
    count = max(1, min(20, count))
    attempts = []
    for index in range(count):
        started = time.perf_counter()
        reachable = ping(host, timeout)
        attempts.append(
            {
                "attempt": index + 1,
                "reachable": reachable,
                "response_time_ms": round((time.perf_counter() - started) * 1000),
            }
        )
    return {"host": host, "attempts": attempts, **latency_stats(attempts)}


def latency_stats(attempts: list[dict]) -> dict:
    """Summarize ping attempts: loss, min/avg/max, jitter and stability."""
    successful = [a for a in attempts if a.get("reachable")]
    times = [a["response_time_ms"] for a in successful]
    total = len(attempts)
    failed = total - len(successful)
    jitter = (
        round(statistics.pstdev(times), 2) if len(times) > 1 else (0.0 if times else None)
    )
    loss = round(failed / total * 100, 1) if total else 100.0
    if not times:
        quality = "unreachable"
    elif loss == 0 and (jitter or 0) < 5 and max(times) < 100:
        quality = "excellent"
    elif loss <= 10 and (jitter or 0) < 20:
        quality = "good"
    elif loss <= 30:
        quality = "unstable"
    else:
        quality = "poor"
    return {
        "successful": len(successful),
        "failed": failed,
        "packet_loss_percent": loss,
        "min_response_time_ms": min(times) if times else None,
        "average_response_time_ms": round(sum(times) / len(times)) if times else None,
        "max_response_time_ms": max(times) if times else None,
        "jitter_ms": jitter,
        "quality": quality,
    }


def traceroute(host: str, max_hops: int = 30, timeout: float = 2.0) -> dict:
    host = validate_host(host)
    max_hops = max(1, min(64, max_hops))
    system = platform.system().lower()
    if system == "windows":
        command = ["tracert", "-d", "-h", str(max_hops), "-w", str(max(1, int(timeout * 1000))), host]
    else:
        command = ["traceroute", "-n", "-m", str(max_hops), "-w", str(max(1, int(timeout))), host]
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=max(30, max_hops * (timeout + 1)),
            check=False,
        )
    except FileNotFoundError as error:
        raise ValueError("Traceroute is not installed on this system.") from error
    except subprocess.TimeoutExpired as error:
        output = (error.stdout or b"").decode(errors="replace") if isinstance(error.stdout, bytes) else (error.stdout or "")
        return {"host": host, "completed": False, "output": output.strip(), "error": "Traceroute timed out."}
    output = (completed.stdout or completed.stderr or "").strip()
    return {"host": host, "completed": completed.returncode == 0, "output": output}


def fetch_json(url: str, timeout: float = 10.0, accept: str = "application/rdap+json, application/json") -> dict:
    request = urllib.request.Request(
        url,
        headers={"Accept": accept, "User-Agent": f"network-search-tool/{__version__}"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as error:
        raise ValueError(f"Request failed: {error}") from error


def summarize_rdap(payload: dict) -> dict:
    events = {
        event.get("eventAction"): event.get("eventDate")
        for event in payload.get("events", [])
        if event.get("eventAction")
    }
    entities = []
    for entity in payload.get("entities", []):
        vcard = (entity.get("vcardArray") or [None, []])[1]
        name = next((item[3] for item in vcard if item and item[0] == "fn"), None)
        entities.append({"handle": entity.get("handle"), "roles": entity.get("roles", []), "name": name})
    return {
        "object_class": payload.get("objectClassName"),
        "handle": payload.get("handle"),
        "name": payload.get("ldhName") or payload.get("name"),
        "status": payload.get("status", []),
        "start_address": payload.get("startAddress"),
        "end_address": payload.get("endAddress"),
        "country": payload.get("country"),
        "events": events,
        "entities": entities,
        "nameservers": [server.get("ldhName") for server in payload.get("nameservers", [])],
        "links": [link.get("href") for link in payload.get("links", [])],
    }


def whois_lookup(target: str) -> dict:
    target = validate_host(target)
    try:
        ipaddress.ip_address(target)
        kind = "ip"
    except ValueError:
        kind = "domain"
    payload = fetch_json(f"https://rdap.org/{kind}/{urllib.parse.quote(target)}")
    return {"input": target, "type": kind, "rdap": summarize_rdap(payload)}


def reverse_lookup(ip: str) -> dict:
    address = ipaddress.ip_address(ip.strip())
    return {"ip": str(address), "hostname": reverse_dns(str(address)), "reverse_pointer": address.reverse_pointer}


def country_by_ip(ip: str) -> dict:
    address = ipaddress.ip_address(ip.strip())
    info = fetch_json(f"https://ipwho.is/{urllib.parse.quote(str(address))}")
    connection = info.get("connection") or {}
    return {
        "ip": str(address),
        "success": info.get("success"),
        "country": info.get("country"),
        "country_code": info.get("country_code"),
        "region": info.get("region"),
        "city": info.get("city"),
        "isp": connection.get("isp"),
        "organization": connection.get("org"),
        "asn": connection.get("asn"),
    }


def subnet_info(cidr: str) -> dict:
    network = ipaddress.ip_network(cidr.strip(), strict=False)
    if network.version != 4:
        raise ValueError("The subnet calculator currently supports IPv4 CIDR networks.")
    total = network.num_addresses
    usable = total if network.prefixlen >= 31 else total - 2
    first = network.network_address if network.prefixlen >= 31 else network.network_address + 1
    last = network.broadcast_address if network.prefixlen >= 31 else network.broadcast_address - 1
    return {
        "cidr": str(network),
        "network_address": str(network.network_address),
        "broadcast_address": str(network.broadcast_address),
        "subnet_mask": str(network.netmask),
        "wildcard_mask": str(network.hostmask),
        "first_usable": str(first),
        "last_usable": str(last),
        "total_addresses": total,
        "usable_hosts": usable,
    }


def mask_info(value: str) -> dict:
    text = value.strip()
    if text.startswith("/") or text.isdigit():
        prefix = int(text.lstrip("/"))
        if not 0 <= prefix <= 32:
            raise ValueError("Prefix must be between 0 and 32.")
        network = ipaddress.ip_network(f"0.0.0.0/{prefix}")
    else:
        mask = ipaddress.IPv4Address(text)
        prefix = bin(int(mask)).count("1")
        network = ipaddress.ip_network(f"0.0.0.0/{prefix}")
        if str(network.netmask) != str(mask):
            raise ValueError("Invalid subnet mask.")
    total = network.num_addresses
    return {
        "prefix": f"/{prefix}",
        "subnet_mask": str(network.netmask),
        "wildcard_mask": str(network.hostmask),
        "total_addresses": total,
        "usable_hosts": total if prefix >= 31 else total - 2,
    }


def split_subnet(cidr: str, new_prefix: int | None = None, count: int | None = None) -> dict:
    """Split an IPv4 CIDR into equal subnets by new prefix or by count."""
    network = ipaddress.ip_network(cidr.strip(), strict=False)
    if network.version != 4:
        raise ValueError("Subnet splitting currently supports IPv4 CIDR networks.")
    if (new_prefix is None) == (count is None):
        raise ValueError("Choose exactly one of --prefix or --count.")
    if count is not None:
        if count < 1 or count > MAX_SUBNETS:
            raise ValueError(f"Count must be between 1 and {MAX_SUBNETS}.")
        extra_bits = math.ceil(math.log2(count)) if count > 1 else 0
        new_prefix = network.prefixlen + extra_bits
    assert new_prefix is not None
    if not network.prefixlen <= new_prefix <= 32:
        raise ValueError(
            f"New prefix must be between /{network.prefixlen} and /32 for {network}."
        )
    subnets = list(network.subnets(new_prefix=new_prefix))
    if len(subnets) > MAX_SUBNETS:
        raise ValueError(
            f"That would create {len(subnets)} subnets; the limit is {MAX_SUBNETS}. "
            "Use a smaller new prefix."
        )
    return {
        "original_cidr": str(network),
        "new_prefix": f"/{new_prefix}",
        "subnet_count": len(subnets),
        "subnets": [subnet_info(str(subnet)) for subnet in subnets],
    }


def merge_networks(values: list[str]) -> dict:
    """Merge/aggregate CIDR networks into the smallest equivalent list."""
    if not values:
        raise ValueError("Enter at least one CIDR network to merge.")
    networks = []
    for value in values:
        network = ipaddress.ip_network(value.strip(), strict=False)
        if network.version != 4:
            raise ValueError("Network merging currently supports IPv4 CIDR networks.")
        networks.append(network)
    merged = list(ipaddress.collapse_addresses(networks))
    return {
        "input_networks": [str(network) for network in networks],
        "merged_count": len(merged),
        "merged_networks": [str(network) for network in merged],
        "total_addresses": sum(network.num_addresses for network in merged),
    }


# Small built-in OUI table for common vendors (offline, honest scope:
# unknown prefixes simply return vendor=None instead of guessing).
MAC_VENDORS: dict[str, str] = {
    "000C29": "VMware", "005056": "VMware", "080027": "Oracle VirtualBox",
    "00155D": "Microsoft Hyper-V", "001C42": "Parallels", "525400": "QEMU/KVM",
    "B827EB": "Raspberry Pi Foundation", "DCA632": "Raspberry Pi Foundation",
    "E45F01": "Raspberry Pi Foundation", "240AC4": "Espressif (ESP32/ESP8266)",
    "3C71BF": "Espressif (ESP32/ESP8266)", "A4CF12": "Espressif (ESP32/ESP8266)",
    "001A2B": "Cisco", "000142": "Cisco", "001B0C": "Cisco", "F866F2": "Cisco",
    "001E58": "D-Link", "1C7EE5": "D-Link", "0026B9": "Dell", "001422": "Dell",
    "F8BC12": "Dell", "001E0B": "Hewlett Packard", "3C52A1": "HP",
    "001B78": "Hewlett Packard", "001E67": "Intel", "0024D7": "Intel",
    "3C970E": "Intel", "0015E9": "Ubiquiti", "0418D6": "Ubiquiti",
    "24A43C": "Ubiquiti", "802AA8": "Ubiquiti", "00156D": "Ubiquiti",
    "4C5E0C": "MikroTik", "6C3B6B": "MikroTik", "D6CA6D": "MikroTik",
    "001D0F": "TP-Link", "14CC20": "TP-Link", "50C7BF": "TP-Link",
    "A0F3C1": "TP-Link", "001E10": "Huawei", "002568": "Huawei",
    "286ED4": "Huawei", "8C34FD": "Huawei",
    "001F3B": "Intel", "0016EA": "Intel",     "F09FC2": "Ubiquiti", "002722": "Ubiquiti", "0017C2": "Netgear",
    "0024B2": "Netgear", "20E52A": "Netgear", "001E2A": "Netgear",
    "001D7E": "Cisco-Linksys", "001839": "Cisco-Linksys",
    "001A70": "Cisco-Linksys", "0014BF": "Cisco-Linksys",
    "3C0754": "Apple", "A8667F": "Apple", "F0D1A9": "Apple",
    "0017F2": "Apple", "0026BB": "Apple", "28CFDA": "Apple",
    "5C59AD": "Apple", "88665A": "Apple", "D4619D": "Apple",
    "001632": "Samsung", "00214C": "Samsung", "5C3C27": "Samsung",
    "8C7712": "Samsung", "E8508B": "Samsung", "001A8A": "Samsung",
    "64B310": "Xiaomi", "286C07": "Xiaomi", "34CE00": "Xiaomi",
    "7811DC": "Xiaomi", "001E0C": "Xiaomi", "F8A45F": "Xiaomi",
    "001A11": "Google", "F4F5D8": "Google", "54607E": "Google",
    "0017FA": "Microsoft", "001DD8": "Microsoft", "281878": "Microsoft",
    "7C1E52": "Microsoft",     "FC65DE": "Amazon", "FCA183": "Amazon", "44650D": "Amazon",
    "001A7D": "Amazon", "68542D": "Amazon", "000E58": "Sonos",
    "5CAAFD": "Sonos", "0017F0": "Sony", "0024BE": "Sony",
    "001D0D": "Sony", "001E45": "Sony", "001A80": "LG Electronics",
    "0022A9": "LG Electronics", "64BC0C": "LG Electronics",
    "001E75": "LG Electronics", "001F6B": "LG Electronics",
}


def normalize_mac(mac: str) -> str:
    """Normalize a MAC address to AA:BB:CC:DD:EE:FF or raise ValueError."""
    cleaned = re.sub(r"[^0-9A-Fa-f]", "", mac.strip())
    if len(cleaned) != 12:
        raise ValueError("Enter a valid MAC address, for example AA:BB:CC:DD:EE:FF.")
    cleaned = cleaned.upper()
    return ":".join(cleaned[i : i + 2] for i in range(0, 12, 2))


def mac_vendor(mac: str) -> dict:
    normalized = normalize_mac(mac)
    oui = normalized.replace(":", "")[:6]
    first_octet = int(normalized[:2], 16)
    return {
        "mac": normalized,
        "oui": oui,
        "vendor": MAC_VENDORS.get(oui),
        "is_multicast": bool(first_octet & 0x01),
        "is_locally_administered": bool(first_octet & 0x02),
        "note": (
            None
            if oui in MAC_VENDORS
            else "Vendor not in the small built-in offline table; no guess was made."
        ),
    }


def build_magic_packet(mac: str) -> bytes:
    """Build a Wake-on-LAN magic packet (6xFF + MAC repeated 16 times)."""
    normalized = normalize_mac(mac)
    mac_bytes = bytes(int(part, 16) for part in normalized.split(":"))
    return b"\xff" * 6 + mac_bytes * 16


def wake_on_lan(mac: str, broadcast: str = "255.255.255.255", port: int = 9) -> dict:
    """Send a Wake-on-LAN magic packet to wake your own device."""
    normalized = normalize_mac(mac)
    if not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535.")
    packet = build_magic_packet(normalized)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.sendto(packet, (broadcast, port))
    return {
        "mac": normalized,
        "vendor": mac_vendor(normalized)["vendor"],
        "broadcast": broadcast,
        "port": port,
        "packet_bytes": len(packet),
        "sent": True,
        "note": "Wake-on-LAN must be enabled in the device BIOS/OS and works on the local network.",
    }


def convert_units(amount: float, unit: str) -> dict:
    units = {
        "bit": 1, "bits": 1, "b": 8, "byte": 8, "bytes": 8,
        "kb": 8_000, "mb": 8_000_000, "gb": 8_000_000_000, "tb": 8_000_000_000_000,
        "kib": 8_192, "mib": 8_388_608, "gib": 8_589_934_592, "tib": 8_796_093_022_208,
        "kbps": 1_000, "mbps": 1_000_000, "gbps": 1_000_000_000,
    }
    key = unit.strip().lower()
    if key not in units:
        raise ValueError("Unsupported unit. Try bit, B, KB, MB, GB, or Mbps.")
    bits = amount * units[key]
    return {
        "input": f"{amount:g} {unit}",
        "bits": bits,
        "bytes": bits / 8,
        "kilobytes_kb": bits / 8_000,
        "megabytes_mb": bits / 8_000_000,
        "gigabytes_gb": bits / 8_000_000_000,
        "terabytes_tb": bits / 8_000_000_000_000,
        "megabits_per_second_if_speed": bits / 1_000_000,
    }


def proxy_check(proxy_url: str, target_url: str = "http://example.com/", timeout: float = 10.0) -> dict:
    proxy = urllib.parse.urlparse(proxy_url.strip())
    if proxy.scheme not in {"http", "https"} or not proxy.hostname:
        raise ValueError("Enter an HTTP/HTTPS proxy URL, for example http://127.0.0.1:8080.")
    target = urllib.parse.urlparse(target_url.strip())
    if target.scheme not in {"http", "https"} or not target.hostname:
        raise ValueError("Enter a valid HTTP/HTTPS target URL.")
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({target.scheme: proxy_url.strip()})
    )
    request = urllib.request.Request(target_url, headers={"User-Agent": f"network-search-tool/{__version__}"})
    started = time.perf_counter()
    try:
        with opener.open(request, timeout=timeout) as response:
            response.read(1024)
            return {
                "proxy": proxy_url,
                "target": target_url,
                "working": True,
                "status": response.status,
                "final_url": response.geturl(),
                "response_time_ms": round((time.perf_counter() - started) * 1000),
            }
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        return {
            "proxy": proxy_url,
            "target": target_url,
            "working": False,
            "error": str(error),
            "response_time_ms": round((time.perf_counter() - started) * 1000),
        }


def _cert_name(name_tuple) -> str | None:
    parts = []
    for rdn in name_tuple or ():
        for key, value in rdn:
            parts.append(f"{key}={value}")
    return ", ".join(parts) or None


def tls_check(host: str, port: int = 443, timeout: float = 5.0) -> dict:
    """Inspect a TLS certificate and negotiated protocol (defensive audit)."""
    host = validate_host(host)
    if not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535.")
    context = ssl.create_default_context()
    started = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                cert = tls.getpeercert()
                protocol = tls.version()
                cipher = tls.cipher()
    except (OSError, ssl.SSLError) as error:
        return {
            "host": host, "port": port, "tls_ok": False, "error": str(error),
            "findings": [f"TLS connection failed: {error}"],
        }
    not_before = cert.get("notBefore")
    not_after = cert.get("notAfter")
    expires = None
    days_remaining = None
    if not_after:
        expires = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days_remaining = (expires - datetime.now(timezone.utc)).days
    san = [value for kind, value in cert.get("subjectAltName", ()) if kind == "DNS"]
    findings: list[str] = []
    if days_remaining is not None and days_remaining < 0:
        findings.append("Certificate has EXPIRED. Renew it immediately.")
    elif days_remaining is not None and days_remaining < 30:
        findings.append(f"Certificate expires in {days_remaining} days. Renew it soon.")
    if protocol in {"TLSv1", "TLSv1.1", "SSLv3"}:
        findings.append(f"Outdated protocol negotiated: {protocol}. Disable TLS 1.1 and below.")
    if san and host.lower() not in [name.lower().lstrip("*.") for name in san] and not any(
        name.startswith("*.") and host.lower().endswith(name[1:].lower()) for name in san
    ):
        findings.append("Hostname is not clearly covered by the certificate SAN list.")
    if not findings:
        findings.append("No TLS problems found in this basic check.")
    return {
        "host": host,
        "port": port,
        "tls_ok": True,
        "protocol": protocol,
        "cipher": cipher[0] if cipher else None,
        "cipher_bits": cipher[2] if cipher and len(cipher) > 2 else None,
        "subject": _cert_name(cert.get("subject")),
        "issuer": _cert_name(cert.get("issuer")),
        "san_dns_names": san,
        "valid_from": not_before,
        "valid_until": not_after,
        "days_remaining": days_remaining,
        "response_time_ms": round((time.perf_counter() - started) * 1000),
        "findings": findings,
    }


SECURITY_HEADERS: dict[str, tuple[int, str]] = {
    "strict-transport-security": (20, "Add Strict-Transport-Security (HSTS) to force HTTPS."),
    "content-security-policy": (25, "Add a Content-Security-Policy to reduce XSS impact."),
    "x-frame-options": (15, "Add X-Frame-Options or CSP frame-ancestors to prevent clickjacking."),
    "x-content-type-options": (10, "Add X-Content-Type-Options: nosniff."),
    "referrer-policy": (10, "Add a Referrer-Policy such as strict-origin-when-cross-origin."),
    "permissions-policy": (10, "Add a Permissions-Policy to disable unneeded browser features."),
    "cross-origin-opener-policy": (10, "Add Cross-Origin-Opener-Policy: same-origin."),
}


def analyze_security_headers(headers: dict) -> dict:
    """Score HTTP security headers (pure function, unit-testable)."""
    lowered = {str(key).lower(): str(value) for key, value in headers.items()}
    present, missing, findings = [], [], []
    score = 0
    for header, (points, advice) in SECURITY_HEADERS.items():
        if header in lowered:
            # CSP frame-ancestors also satisfies clickjacking protection.
            present.append(header)
            score += points
        elif header == "x-frame-options" and "frame-ancestors" in lowered.get(
            "content-security-policy", ""
        ):
            present.append("content-security-policy frame-ancestors")
            score += points
        else:
            missing.append(header)
            findings.append(advice)
    hsts = lowered.get("strict-transport-security", "")
    if hsts:
        match = re.search(r"max-age=(\d+)", hsts)
        if match and int(match.group(1)) < 15552000:
            findings.append("HSTS max-age is under 180 days; consider 31536000.")
            score = max(0, score - 5)
    if "server" in lowered:
        findings.append(f"Server header discloses software: {lowered['server']}. Consider hiding version details.")
    if "x-powered-by" in lowered:
        findings.append(f"X-Powered-By discloses software: {lowered['x-powered-by']}. Remove it.")
        score = max(0, score - 5)
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 55 else "D" if score >= 35 else "F"
    return {
        "security_score": score,
        "grade": grade,
        "present_headers": present,
        "missing_headers": missing,
        "findings": findings or ["All checked security headers are present."],
    }


def http_headers_check(url: str, timeout: float = 10.0) -> dict:
    """Fetch a URL once and audit its HTTP security headers and cookies."""
    text = url.strip()
    if not re.match(r"https?://", text, re.I):
        text = f"https://{text}"
    parsed = urllib.parse.urlparse(text)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Enter a valid HTTP/HTTPS URL or domain.")
    request = urllib.request.Request(
        text, headers={"User-Agent": f"network-search-tool/{__version__}"}, method="GET"
    )
    started = time.perf_counter()
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            status = response.status
            final_url = response.geturl()
            headers = dict(response.headers.items())
            cookies = response.headers.get_all("Set-Cookie") or []
            response.read(4096)
    except urllib.error.HTTPError as error:
        status = error.code
        final_url = error.geturl()
        headers = dict(error.headers.items()) if error.headers else {}
        cookies = error.headers.get_all("Set-Cookie") if error.headers else []
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        return {"url": text, "reachable": False, "error": str(error), "findings": [f"Request failed: {error}"]}
    analysis = analyze_security_headers(headers)
    cookie_findings = []
    for cookie in cookies:
        name = cookie.split("=", 1)[0].strip()
        lowered = cookie.lower()
        missing_flags = [
            flag for flag in ("secure", "httponly", "samesite") if flag not in lowered
        ]
        if missing_flags:
            cookie_findings.append(
                f"Cookie '{name}' is missing flags: {', '.join(missing_flags)}."
            )
    return {
        "url": text,
        "final_url": final_url,
        "status": status,
        "reachable": True,
        "uses_https": final_url.lower().startswith("https://"),
        "response_time_ms": round((time.perf_counter() - started) * 1000),
        "server": headers.get("Server"),
        "cookies_checked": len(cookies),
        **analysis,
        "findings": analysis["findings"] + cookie_findings,
    }


def doh_query(name: str, record_type: str, timeout: float = 10.0) -> list[dict]:
    """DNS-over-HTTPS query via Cloudflare's public resolver."""
    params = urllib.parse.urlencode({"name": name, "type": record_type})
    payload = fetch_json(
        f"https://cloudflare-dns.com/dns-query?{params}",
        timeout=timeout,
        accept="application/dns-json",
    )
    return [
        {"name": answer.get("name"), "type": answer.get("type"), "ttl": answer.get("TTL"), "data": answer.get("data")}
        for answer in payload.get("Answer", [])
    ]


def analyze_dns_security(domain: str, records: dict[str, list[dict]]) -> dict:
    """Score SPF/DMARC/CAA/DNSSEC/MX posture from fetched records (pure)."""
    def texts(key: str) -> list[str]:
        return [str(item.get("data", "")).strip('"') for item in records.get(key, [])]

    txt = texts("TXT")
    spf = [value for value in txt if value.lower().startswith("v=spf1")]
    dmarc = [value for value in texts("DMARC") if value.lower().startswith("v=dmarc1")]
    caa = texts("CAA")
    findings: list[str] = []
    score = 0
    if spf:
        score += 25
        if "+all" in spf[0]:
            findings.append("SPF uses +all, which lets anyone send mail as this domain. Change it to -all or ~all.")
            score -= 15
        elif "?all" in spf[0]:
            findings.append("SPF uses ?all (neutral). Prefer -all or ~all.")
            score -= 5
    else:
        findings.append("No SPF record. Add one to reduce email spoofing.")
    if dmarc:
        score += 30
        policy = re.search(r"\bp=(\w+)", dmarc[0])
        if policy and policy.group(1).lower() == "none":
            findings.append("DMARC policy is p=none (monitoring only). Move to quarantine/reject when ready.")
            score -= 10
        if "rua=" not in dmarc[0]:
            findings.append("DMARC has no rua reporting address; add one to receive aggregate reports.")
    else:
        findings.append("No DMARC record at _dmarc. Add one to protect the domain from spoofing.")
    if caa:
        score += 20
    else:
        findings.append("No CAA record. Add CAA to control which certificate authorities may issue certificates.")
    if records.get("DS") or records.get("DNSKEY"):
        score += 15
        dnssec = True
    else:
        dnssec = False
        findings.append("No DNSSEC DS/DNSKEY records found. Enable DNSSEC at your registrar/DNS host if supported.")
    if records.get("MX"):
        score += 10
    else:
        findings.append("No MX records. This is fine only if the domain never receives email.")
    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 55 else "D" if score >= 35 else "F"
    return {
        "domain": domain,
        "security_score": score,
        "grade": grade,
        "spf": spf,
        "dmarc": dmarc,
        "caa": caa,
        "dnssec_present": dnssec,
        "mx": texts("MX"),
        "findings": findings or ["DNS security records look complete in this basic check."],
    }


def dns_security(domain: str) -> dict:
    domain = validate_host(domain.strip().lower())
    try:
        ipaddress.ip_address(domain)
        raise ValueError("DNS security check needs a domain name, not an IP address.")
    except ValueError as error:
        if "domain name" in str(error):
            raise
    records: dict[str, list[dict]] = {}
    for key, name, record_type in [
        ("A", domain, "A"), ("AAAA", domain, "AAAA"), ("MX", domain, "MX"),
        ("NS", domain, "NS"), ("TXT", domain, "TXT"), ("CAA", domain, "CAA"),
        ("DS", domain, "DS"), ("DNSKEY", domain, "DNSKEY"),
        ("DMARC", f"_dmarc.{domain}", "TXT"),
    ]:
        try:
            records[key] = doh_query(name, record_type)
        except ValueError:
            records[key] = []
    result = analyze_dns_security(domain, records)
    result["records"] = records
    return result


def flatten_for_csv(value, prefix: str = "") -> list[dict]:
    """Flatten nested results into key/value rows for CSV export."""
    rows: list[dict] = []
    if isinstance(value, dict):
        for key, item in value.items():
            rows.extend(flatten_for_csv(item, f"{prefix}.{key}" if prefix else str(key)))
    elif isinstance(value, list):
        if value and all(isinstance(item, dict) for item in value):
            for index, item in enumerate(value):
                rows.extend(flatten_for_csv(item, f"{prefix}[{index}]"))
        else:
            rows.append({"key": prefix, "value": "; ".join(str(item) for item in value)})
    else:
        rows.append({"key": prefix, "value": "" if value is None else value})
    return rows


def export_result(result, output: str, export_format: str = "json") -> str:
    """Write a result to a JSON or CSV file and return the path."""
    path = Path(output)
    if export_format == "csv":
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, fieldnames=["key", "value"])
        writer.writeheader()
        writer.writerows(flatten_for_csv(result))
        path.write_text(buffer.getvalue(), encoding="utf-8-sig")
    else:
        path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    return str(path)


def recon_report(target: str, timeout: float = 3.0) -> dict:
    """Combined defensive reconnaissance report for one host/domain.

    Runs lookup, ping quality, common-port scan with banners and risk
    classification, plus TLS, HTTP header and DNS security audits when the
    target looks like a domain. Every section fails independently so one
    blocked check never hides the rest of the report.
    """
    target = validate_host(target)
    is_ip = True
    try:
        ipaddress.ip_address(target)
    except ValueError:
        is_ip = False
    sections: dict[str, object] = {}
    findings: list[str] = []

    def run_section(name: str, func) -> None:
        try:
            sections[name] = func()
        except (ValueError, socket.gaierror, OSError) as error:
            sections[name] = {"error": str(error)}

    run_section("lookup", lambda: lookup(target))
    run_section("ping", lambda: ping_host(target, count=4, timeout=min(timeout, 1.0)))
    run_section(
        "ports",
        lambda: [asdict(r) for r in scan_ports(target, COMMON_PORTS, timeout, 32, banner=True)],
    )
    open_ports = [
        item for item in sections.get("ports", [])  # type: ignore[union-attr]
        if isinstance(item, dict) and item.get("open")
    ]
    for item in open_ports:
        if item.get("risk_level") in {"critical", "high"}:
            findings.append(
                f"Port {item['port']}/{item.get('service') or 'unknown'} is open "
                f"({item['risk_level']} risk): {item.get('recommendation')}"
            )
    if any(item["port"] == 443 for item in open_ports) or not is_ip:
        run_section("tls", lambda: tls_check(target, 443, timeout=max(timeout, 5.0)))
        tls = sections.get("tls")
        if isinstance(tls, dict):
            findings.extend(tls.get("findings", []))
    if not is_ip:
        run_section("http_headers", lambda: http_headers_check(f"https://{target}"))
        headers = sections.get("http_headers")
        if isinstance(headers, dict):
            findings.extend(headers.get("findings", []))
        run_section("dns_security", lambda: dns_security(target))
        dns = sections.get("dns_security")
        if isinstance(dns, dict):
            findings.extend(dns.get("findings", []))
    deductions = sum(
        {"critical": 20, "high": 12, "medium": 6, "low": 2}.get(item.get("risk_level", "info"), 0)
        for item in open_ports
    )
    score = max(0, 100 - deductions)
    return {
        "target": target,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "tool_version": __version__,
        "open_port_count": len(open_ports),
        "exposure_score": score,
        "findings": findings or ["No high-risk exposures found in this basic report."],
        "sections": sections,
        "note": "Defensive report for systems you own or are authorized to test.",
    }


def print_json(value) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Defensive network reconnaissance for networks you own or are authorized to test.",
        epilog="Only scan networks and devices you own or have permission to test.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    discover_parser = subparsers.add_parser("discover", help="Find reachable hosts in a CIDR network")
    discover_parser.add_argument("network", help="CIDR network, for example 192.168.1.0/24")
    discover_parser.add_argument("--timeout", type=float, default=1.0, help="Ping timeout in seconds")
    discover_parser.add_argument("--workers", type=int, default=64, help="Parallel workers")
    discover_parser.add_argument("--json", action="store_true", help="Print JSON")
    discover_parser.add_argument("--output", help="Export results to a JSON/CSV file")
    discover_parser.add_argument("--format", choices=["json", "csv"], default="json")

    lookup_parser = subparsers.add_parser("lookup", help="Look up a hostname or IP address")
    lookup_parser.add_argument("target", help="Hostname or IP address")
    lookup_parser.add_argument("--json", action="store_true", help="Print JSON")

    ports_parser = subparsers.add_parser("ports", help="Check TCP ports on a host")
    ports_parser.add_argument("host", help="Hostname or IP address")
    ports_parser.add_argument(
        "--ports",
        type=parse_ports,
        default=COMMON_PORTS,
        help="Comma-separated ports/ranges, for example 22,80,443 or 8000-8010",
    )
    ports_parser.add_argument("--timeout", type=float, default=1.0, help="Connection timeout in seconds")
    ports_parser.add_argument("--workers", type=int, default=64, help="Parallel workers")
    ports_parser.add_argument("--banner", action="store_true", help="Grab service banners and classify port risk")
    ports_parser.add_argument("--json", action="store_true", help="Print JSON")
    ports_parser.add_argument("--output", help="Export results to a JSON/CSV file")
    ports_parser.add_argument("--format", choices=["json", "csv"], default="json")

    info_parser = subparsers.add_parser("info", help="Show this device's hostname and local IP")
    info_parser.add_argument("--json", action="store_true", help="Print JSON")

    ping_parser = subparsers.add_parser("ping", help="Ping a hostname or IP address")
    ping_parser.add_argument("host")
    ping_parser.add_argument("--count", type=int, default=4)
    ping_parser.add_argument("--timeout", type=float, default=1.0)
    ping_parser.add_argument("--json", action="store_true", help="Print JSON")

    traceroute_parser = subparsers.add_parser("traceroute", help="Trace the route to a host")
    traceroute_parser.add_argument("host")
    traceroute_parser.add_argument("--max-hops", type=int, default=30)
    traceroute_parser.add_argument("--timeout", type=float, default=2.0)
    traceroute_parser.add_argument("--json", action="store_true", help="Print JSON")

    for name, help_text in [
        ("whois", "WHOIS/RDAP lookup for a domain or IP"),
        ("reverse", "Reverse DNS lookup for an IP"),
        ("country", "Country and ISP information for an IP"),
        ("subnet", "Calculate IPv4 subnet details from CIDR"),
        ("mask", "Convert between subnet mask and prefix"),
    ]:
        command_parser = subparsers.add_parser(name, help=help_text)
        command_parser.add_argument("target")
        command_parser.add_argument("--json", action="store_true", help="Print JSON")

    convert_parser = subparsers.add_parser("convert", help="Convert data or speed units")
    convert_parser.add_argument("amount", type=float)
    convert_parser.add_argument("unit", help="For example Mbps, GB, MB, or B")
    convert_parser.add_argument("--json", action="store_true", help="Print JSON")

    proxy_parser = subparsers.add_parser("proxy-check", help="Check an HTTP/HTTPS proxy")
    proxy_parser.add_argument("proxy", help="Proxy URL, for example http://127.0.0.1:8080")
    proxy_parser.add_argument("--target", default="http://example.com/")
    proxy_parser.add_argument("--timeout", type=float, default=10.0)
    proxy_parser.add_argument("--json", action="store_true", help="Print JSON")

    split_parser = subparsers.add_parser("split", help="Split a CIDR network into equal subnets")
    split_parser.add_argument("target", help="CIDR network, for example 192.168.1.0/24")
    split_group = split_parser.add_mutually_exclusive_group(required=True)
    split_group.add_argument("--prefix", type=int, help="New prefix length, for example 26")
    split_group.add_argument("--count", type=int, help="Number of subnets wanted, for example 4")
    split_parser.add_argument("--json", action="store_true", help="Print JSON")

    merge_parser = subparsers.add_parser("merge", help="Merge CIDR networks into the smallest list")
    merge_parser.add_argument("networks", nargs="+", help="CIDR networks to merge")
    merge_parser.add_argument("--json", action="store_true", help="Print JSON")

    tls_parser = subparsers.add_parser("tls", help="Inspect a TLS certificate and protocol")
    tls_parser.add_argument("host")
    tls_parser.add_argument("--port", type=int, default=443)
    tls_parser.add_argument("--timeout", type=float, default=5.0)
    tls_parser.add_argument("--json", action="store_true", help="Print JSON")

    headers_parser = subparsers.add_parser("headers", help="Audit HTTP security headers and cookies")
    headers_parser.add_argument("target", help="URL or domain")
    headers_parser.add_argument("--json", action="store_true", help="Print JSON")

    dnssec_parser = subparsers.add_parser("dns-security", help="Audit SPF/DMARC/CAA/DNSSEC/MX records")
    dnssec_parser.add_argument("target", help="Domain name")
    dnssec_parser.add_argument("--json", action="store_true", help="Print JSON")

    mac_parser = subparsers.add_parser("mac", help="Look up a MAC address vendor (offline table)")
    mac_parser.add_argument("target", help="MAC address")
    mac_parser.add_argument("--json", action="store_true", help="Print JSON")

    wol_parser = subparsers.add_parser("wol", help="Send a Wake-on-LAN packet to your own device")
    wol_parser.add_argument("target", help="MAC address")
    wol_parser.add_argument("--broadcast", default="255.255.255.255")
    wol_parser.add_argument("--port", type=int, default=9)
    wol_parser.add_argument("--json", action="store_true", help="Print JSON")

    report_parser = subparsers.add_parser("report", help="Combined defensive reconnaissance report")
    report_parser.add_argument("target", help="Hostname, domain, or IP address")
    report_parser.add_argument("--timeout", type=float, default=3.0)
    report_parser.add_argument("--json", action="store_true", help="Print JSON")
    report_parser.add_argument("--output", help="Export report to a JSON/CSV file")
    report_parser.add_argument("--format", choices=["json", "csv"], default="json")

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "discover":
            results = discover(args.network, args.timeout, max(1, args.workers))
            if args.output:
                print(f"Exported to {export_result([asdict(r) for r in results], args.output, args.format)}")
            if args.json:
                print_json([asdict(result) for result in results])
            elif not results:
                print("No reachable hosts found.")
            else:
                for result in results:
                    suffix = f" ({result.hostname})" if result.hostname else ""
                    print(f"{result.ip}{suffix}")
            return 0

        if args.command == "lookup":
            result = lookup(args.target)
            if args.json:
                print_json(result)
            else:
                for key, value in result.items():
                    print(f"{key}: {value}")
            return 0

        if args.command == "ports":
            results = scan_ports(args.host, args.ports, args.timeout, max(1, args.workers), banner=args.banner)
            if args.output:
                print(f"Exported to {export_result([asdict(r) for r in results], args.output, args.format)}")
            if args.json:
                print_json([asdict(result) for result in results])
            else:
                for result in results:
                    state = "open" if result.open else "closed/filtered"
                    service = f" {result.service}" if result.service else ""
                    risk = f" [{result.risk_level} risk]" if result.open else ""
                    banner = f" | {result.banner}" if result.banner else ""
                    print(f"{result.port}/tcp{service}: {state}{risk}{banner}")
                    if result.open and result.recommendation:
                        print(f"    -> {result.recommendation}")
            return 0

        if args.command == "info":
            result = local_info()
            if args.json:
                print_json(result)
            else:
                for key, value in result.items():
                    print(f"{key}: {value}")
            return 0

        dict_commands = {
            "ping": lambda: ping_host(args.host, args.count, args.timeout),
            "traceroute": lambda: traceroute(args.host, args.max_hops, args.timeout),
            "whois": lambda: whois_lookup(args.target),
            "reverse": lambda: reverse_lookup(args.target),
            "country": lambda: country_by_ip(args.target),
            "subnet": lambda: subnet_info(args.target),
            "mask": lambda: mask_info(args.target),
            "convert": lambda: convert_units(args.amount, args.unit),
            "proxy-check": lambda: proxy_check(args.proxy, args.target, args.timeout),
            "split": lambda: split_subnet(args.target, new_prefix=args.prefix, count=args.count),
            "merge": lambda: merge_networks(args.networks),
            "tls": lambda: tls_check(args.host, args.port, args.timeout),
            "headers": lambda: http_headers_check(args.target),
            "dns-security": lambda: dns_security(args.target),
            "mac": lambda: mac_vendor(args.target),
            "wol": lambda: wake_on_lan(args.target, args.broadcast, args.port),
            "report": lambda: recon_report(args.target, args.timeout),
        }
        if args.command in dict_commands:
            result = dict_commands[args.command]()
            if getattr(args, "output", None):
                print(f"Exported to {export_result(result, args.output, args.format)}")
            if args.json or args.command != "traceroute":
                print_json(result)
            else:
                print(result["output"])
            return 0
    except (ValueError, socket.gaierror) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
