#!/usr/bin/env python3
"""Network Search Tool.

A small, dependency-free CLI for exploring networks you own or are
authorized to test: local-network discovery, DNS lookups, and TCP port checks.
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
    except (ValueError, socket.gaierror) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
