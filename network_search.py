#!/usr/bin/env python3
"""Network Search Tool.

A small, dependency-free CLI for exploring networks you own or are
authorized to test: discovery, DNS/WHOIS lookups, ping, traceroute,
TCP port and proxy checks, and network calculators.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import ipaddress
import json
import platform
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 8080, 8443]
MAX_HOSTS = 1024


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


def check_port(host: str, port: int, timeout: float) -> PortResult:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return PortResult(port=port, open=True, service=service_name(port))
    except OSError:
        return PortResult(port=port, open=False, service=service_name(port))


def scan_ports(host: str, ports: list[int], timeout: float, workers: int) -> list[PortResult]:
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        return list(executor.map(lambda port: check_port(host, port, timeout), ports))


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
    successful = [attempt for attempt in attempts if attempt["reachable"]]
    return {
        "host": host,
        "attempts": attempts,
        "successful": len(successful),
        "failed": count - len(successful),
        "average_response_time_ms": (
            round(sum(attempt["response_time_ms"] for attempt in successful) / len(successful))
            if successful
            else None
        ),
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


def fetch_json(url: str, timeout: float = 10.0) -> dict:
    request = urllib.request.Request(
        url,
        headers={"Accept": "application/rdap+json, application/json", "User-Agent": "network-search-tool/1.0"},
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
    request = urllib.request.Request(target_url, headers={"User-Agent": "network-search-tool/1.0"})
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


def print_json(value) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Search and explore networks you own or are authorized to test.",
        epilog="Only scan networks and devices you own or have permission to test.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    discover_parser = subparsers.add_parser("discover", help="Find reachable hosts in a CIDR network")
    discover_parser.add_argument("network", help="CIDR network, for example 192.168.1.0/24")
    discover_parser.add_argument("--timeout", type=float, default=1.0, help="Ping timeout in seconds")
    discover_parser.add_argument("--workers", type=int, default=64, help="Parallel workers")
    discover_parser.add_argument("--json", action="store_true", help="Print JSON")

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
    ports_parser.add_argument("--json", action="store_true", help="Print JSON")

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

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "discover":
            results = discover(args.network, args.timeout, max(1, args.workers))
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
            results = scan_ports(args.host, args.ports, args.timeout, max(1, args.workers))
            if args.json:
                print_json([asdict(result) for result in results])
            else:
                for result in results:
                    state = "open" if result.open else "closed/filtered"
                    service = f" {result.service}" if result.service else ""
                    print(f"{result.port}/tcp{service}: {state}")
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
        }
        if args.command in dict_commands:
            result = dict_commands[args.command]()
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
