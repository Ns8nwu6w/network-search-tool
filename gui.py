#!/usr/bin/env python3
"""Local web GUI for Network Search Tool.

Run:
    python3 gui.py

Then open http://127.0.0.1:8000 in your browser.
Only scan networks and devices you own or are authorized to test.
"""

from __future__ import annotations

import argparse
import json
import mimetypes
import socket
import webbrowser
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from network_search import (
    COMMON_PORTS,
    __version__,
    convert_units,
    country_by_ip,
    discover,
    dns_security,
    http_headers_check,
    local_info,
    lookup,
    mac_vendor,
    mask_info,
    merge_networks,
    parse_ports,
    ping_host,
    proxy_check,
    recon_report,
    reverse_lookup,
    scan_ports,
    split_subnet,
    subnet_info,
    tls_check,
    traceroute,
    wake_on_lan,
    whois_lookup,
)

BASE_DIR = Path(__file__).resolve().parent
WEB_DIR = BASE_DIR / "web"
STATIC_FILES = {
    "/": WEB_DIR / "index.html",
    "/index.html": WEB_DIR / "index.html",
    "/styles.css": WEB_DIR / "styles.css",
    "/app.js": WEB_DIR / "app.js",
}


def first(query: dict[str, list[str]], name: str, default: str = "") -> str:
    values = query.get(name)
    return values[0].strip() if values else default


def bounded_float(value: str, default: float, minimum: float, maximum: float) -> float:
    try:
        number = float(value)
    except ValueError:
        return default
    return max(minimum, min(maximum, number))


def handle_api(path: str, query: dict[str, list[str]]) -> tuple[int, dict]:
    """Handle an API request and return (status, JSON-serializable payload)."""
    try:
        if path == "/api/info":
            return 200, {"ok": True, "result": local_info()}

        if path == "/api/lookup":
            target = first(query, "target")
            if not target:
                return 400, {"ok": False, "error": "أدخل اسم نطاق أو عنوان IP."}
            return 200, {"ok": True, "result": lookup(target)}

        if path == "/api/discover":
            network = first(query, "network")
            if not network:
                return 400, {"ok": False, "error": "أدخل نطاق الشبكة بصيغة CIDR، مثل 192.168.1.0/24."}
            timeout = bounded_float(first(query, "timeout"), 1.0, 0.2, 3.0)
            results = discover(network, timeout=timeout, workers=64)
            return 200, {"ok": True, "result": [asdict(result) for result in results]}

        if path == "/api/ports":
            host = first(query, "host")
            if not host:
                return 400, {"ok": False, "error": "أدخل اسم الجهاز أو عنوان IP."}
            ports_text = first(query, "ports")
            ports = parse_ports(ports_text) if ports_text else COMMON_PORTS
            if len(ports) > 1024:
                return 400, {"ok": False, "error": "الحد الأقصى 1024 منفذًا في الفحص الواحد."}
            timeout = bounded_float(first(query, "timeout"), 1.0, 0.2, 3.0)
            banner = first(query, "banner") in {"1", "true", "yes"}
            results = scan_ports(host, ports, timeout=timeout, workers=64, banner=banner)
            return 200, {"ok": True, "result": [asdict(result) for result in results]}

        simple_routes = {
            "/api/whois": lambda target: whois_lookup(target),
            "/api/reverse": lambda target: reverse_lookup(target),
            "/api/country": lambda target: country_by_ip(target),
            "/api/subnet": lambda target: subnet_info(target),
            "/api/mask": lambda target: mask_info(target),
            "/api/tls": lambda target: tls_check(target),
            "/api/headers": lambda target: http_headers_check(target),
            "/api/dns-security": lambda target: dns_security(target),
            "/api/mac": lambda target: mac_vendor(target),
        }
        if path in simple_routes:
            target = first(query, "target")
            if not target:
                return 400, {"ok": False, "error": "أدخل القيمة المطلوبة."}
            return 200, {"ok": True, "result": simple_routes[path](target)}

        if path == "/api/ping":
            host = first(query, "host")
            if not host:
                return 400, {"ok": False, "error": "أدخل اسم الجهاز أو عنوان IP."}
            timeout = bounded_float(first(query, "timeout"), 1.0, 0.2, 3.0)
            return 200, {"ok": True, "result": ping_host(host, count=4, timeout=timeout)}

        if path == "/api/traceroute":
            host = first(query, "host")
            if not host:
                return 400, {"ok": False, "error": "أدخل اسم الجهاز أو عنوان IP."}
            return 200, {"ok": True, "result": traceroute(host)}

        if path == "/api/convert":
            text = first(query, "target")
            parts = text.split()
            if len(parts) != 2:
                return 400, {"ok": False, "error": "اكتب القيمة والوحدة، مثل 100 Mbps."}
            return 200, {"ok": True, "result": convert_units(float(parts[0]), parts[1])}

        if path == "/api/split":
            target = first(query, "target")
            if not target:
                return 400, {"ok": False, "error": "أدخل الشبكة بصيغة CIDR، مثل 192.168.1.0/24."}
            prefix_text = first(query, "prefix")
            count_text = first(query, "count")
            try:
                prefix = int(prefix_text) if prefix_text else None
                count = int(count_text) if count_text else None
            except ValueError:
                return 400, {"ok": False, "error": "البادئة والعدد يجب أن يكونا أرقامًا صحيحة."}
            if prefix is None and count is None:
                count = 4
            return 200, {"ok": True, "result": split_subnet(target, new_prefix=prefix, count=count)}

        if path == "/api/merge":
            target = first(query, "target")
            networks = [part.strip() for part in target.replace(",", " ").split() if part.strip()]
            if not networks:
                return 400, {"ok": False, "error": "أدخل شبكات CIDR مفصولة بمسافات أو فواصل."}
            return 200, {"ok": True, "result": merge_networks(networks)}

        if path == "/api/wol":
            target = first(query, "target")
            if not target:
                return 400, {"ok": False, "error": "أدخل عنوان MAC للجهاز."}
            broadcast = first(query, "broadcast", "255.255.255.255")
            return 200, {"ok": True, "result": wake_on_lan(target, broadcast)}

        if path == "/api/report":
            target = first(query, "target")
            if not target:
                return 400, {"ok": False, "error": "أدخل اسم الجهاز أو النطاق أو عنوان IP."}
            return 200, {"ok": True, "result": recon_report(target)}

        if path == "/api/proxy":
            proxy = first(query, "proxy")
            if not proxy:
                return 400, {"ok": False, "error": "أدخل رابط البروكسي."}
            target = first(query, "target", "http://example.com/")
            return 200, {"ok": True, "result": proxy_check(proxy, target)}

        return 404, {"ok": False, "error": "المسار غير موجود."}
    except (ValueError, socket.gaierror) as error:
        return 400, {"ok": False, "error": str(error)}


class GuiHandler(BaseHTTPRequestHandler):
    server_version = f"NetworkSearchTool/{__version__}"

    def do_GET(self) -> None:  # noqa: N802 - required by BaseHTTPRequestHandler
        parsed = urlparse(self.path)
        if parsed.path.startswith("/api/"):
            status, payload = handle_api(parsed.path, parse_qs(parsed.query))
            self.send_json(status, payload)
            return

        file_path = STATIC_FILES.get(parsed.path)
        if file_path is None or not file_path.is_file():
            self.send_json(404, {"ok": False, "error": "الملف غير موجود."})
            return

        content = file_path.read_bytes()
        content_type = mimetypes.guess_type(file_path.name)[0] or "application/octet-stream"
        if content_type.startswith("text/") or content_type == "application/javascript":
            content_type += "; charset=utf-8"
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(content)

    def send_json(self, status: int, payload: dict) -> None:
        content = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(content)

    def log_message(self, format: str, *args) -> None:
        print(f"{self.address_string()} - {format % args}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the Network Search Tool web GUI locally.")
    parser.add_argument("--host", default="127.0.0.1", help="Host to bind (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8000, help="Port to bind (default: 8000)")
    parser.add_argument("--no-browser", action="store_true", help="Do not open the browser automatically")
    args = parser.parse_args()

    server = ThreadingHTTPServer((args.host, args.port), GuiHandler)
    url = f"http://{args.host}:{args.port}"
    print(f"Network Search Tool GUI: {url}")
    print("Press Ctrl+C to stop.")
    if not args.no_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
