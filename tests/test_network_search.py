import unittest

from network_search import expand_network, lookup, parse_ports


class NetworkSearchTests(unittest.TestCase):
    def test_parse_ports_with_range(self):
        self.assertEqual(parse_ports("443,22,8000-8002"), [22, 443, 8000, 8001, 8002])

    def test_expand_small_network(self):
        self.assertEqual(expand_network("192.168.1.0/30"), ["192.168.1.1", "192.168.1.2"])

    def test_expand_network_rejects_large_range(self):
        with self.assertRaises(ValueError):
            expand_network("10.0.0.0/16")

    def test_lookup_loopback(self):
        result = lookup("127.0.0.1")
        self.assertEqual(result["type"], "IPv4")
        self.assertTrue(result["is_loopback"])


if __name__ == "__main__":
    unittest.main()


class CalculatorTests(unittest.TestCase):
    def test_subnet_info(self):
        from network_search import subnet_info

        result = subnet_info("192.168.1.10/24")
        self.assertEqual(result["network_address"], "192.168.1.0")
        self.assertEqual(result["broadcast_address"], "192.168.1.255")
        self.assertEqual(result["usable_hosts"], 254)

    def test_mask_info(self):
        from network_search import mask_info

        self.assertEqual(mask_info("/24")["subnet_mask"], "255.255.255.0")
        self.assertEqual(mask_info("255.255.255.0")["prefix"], "/24")

    def test_convert_units(self):
        from network_search import convert_units

        self.assertEqual(convert_units(100, "Mbps")["megabits_per_second_if_speed"], 100)
        self.assertEqual(convert_units(1, "GB")["megabytes_mb"], 1000)


class DefensiveToolkitTests(unittest.TestCase):
    def test_split_subnet_by_count_and_prefix(self):
        from network_search import split_subnet

        by_count = split_subnet("192.168.1.0/24", count=4)
        self.assertEqual(by_count["new_prefix"], "/26")
        self.assertEqual(
            [item["cidr"] for item in by_count["subnets"]],
            ["192.168.1.0/26", "192.168.1.64/26", "192.168.1.128/26", "192.168.1.192/26"],
        )
        by_prefix = split_subnet("10.0.0.0/24", new_prefix=25)
        self.assertEqual(by_prefix["subnet_count"], 2)
        with self.assertRaises(ValueError):
            split_subnet("10.0.0.0/24")
        with self.assertRaises(ValueError):
            split_subnet("10.0.0.0/24", count=9999)

    def test_merge_networks(self):
        from network_search import merge_networks

        result = merge_networks(["192.168.1.128/25", "192.168.1.0/25", "10.0.0.0/24"])
        self.assertEqual(result["merged_networks"], ["10.0.0.0/24", "192.168.1.0/24"])
        self.assertEqual(result["total_addresses"], 512)

    def test_mac_vendor_and_magic_packet(self):
        from network_search import build_magic_packet, mac_vendor, normalize_mac

        self.assertEqual(normalize_mac("b8-27-eb-00-00-01"), "B8:27:EB:00:00:01")
        self.assertEqual(mac_vendor("B8:27:EB:00:00:01")["vendor"], "Raspberry Pi Foundation")
        self.assertIsNone(mac_vendor("00:11:22:33:44:55")["vendor"])
        packet = build_magic_packet("AA:BB:CC:DD:EE:FF")
        self.assertEqual(len(packet), 102)
        self.assertEqual(packet[:6], b"\xff" * 6)
        self.assertEqual(packet[6:12], bytes.fromhex("AABBCCDDEEFF"))
        with self.assertRaises(ValueError):
            normalize_mac("not-a-mac")

    def test_port_risk_and_banner_sanitize(self):
        from network_search import port_risk, sanitize_banner

        self.assertEqual(port_risk(23, True)[0], "critical")
        self.assertEqual(port_risk(443, True)[0], "low")
        self.assertEqual(port_risk(23, False)[0], "info")
        self.assertEqual(sanitize_banner(b"SSH-2.0-OpenSSH_9.6\r\n"), "SSH-2.0-OpenSSH_9.6")
        self.assertIsNone(sanitize_banner(b"\x00\x01"))

    def test_latency_stats(self):
        from network_search import latency_stats

        attempts = [
            {"reachable": True, "response_time_ms": 10},
            {"reachable": True, "response_time_ms": 12},
            {"reachable": False, "response_time_ms": 1000},
            {"reachable": True, "response_time_ms": 11},
        ]
        stats = latency_stats(attempts)
        self.assertEqual(stats["packet_loss_percent"], 25.0)
        self.assertEqual(stats["min_response_time_ms"], 10)
        self.assertEqual(stats["max_response_time_ms"], 12)
        self.assertEqual(stats["quality"], "unstable")
        self.assertEqual(latency_stats([])["quality"], "unreachable")

    def test_security_headers_scoring(self):
        from network_search import analyze_security_headers

        weak = analyze_security_headers({"Server": "Apache/2.4"})
        self.assertEqual(weak["grade"], "F")
        self.assertIn("strict-transport-security", weak["missing_headers"])
        strong = analyze_security_headers({
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "camera=()",
            "Cross-Origin-Opener-Policy": "same-origin",
        })
        self.assertEqual(strong["security_score"], 100)
        self.assertEqual(strong["grade"], "A")

    def test_dns_security_analysis(self):
        from network_search import analyze_dns_security

        def rec(data):
            return [{"data": data}]

        good = analyze_dns_security("example.com", {
            "TXT": rec('"v=spf1 -all"'),
            "DMARC": rec('"v=DMARC1; p=reject; rua=mailto:dmarc@example.com"'),
            "CAA": rec('0 issue "letsencrypt.org"'),
            "DS": rec("12345 13 2 ABCDEF"),
            "MX": rec("10 mail.example.com."),
        })
        self.assertEqual(good["security_score"], 100)
        bad = analyze_dns_security("example.com", {"TXT": rec('"v=spf1 +all"')})
        self.assertLess(bad["security_score"], 35)
        self.assertTrue(any("+all" in item for item in bad["findings"]))

    def test_tls_check_closed_port_fails_gracefully(self):
        from network_search import tls_check

        result = tls_check("127.0.0.1", port=9, timeout=1.0)
        self.assertFalse(result["tls_ok"])
        self.assertTrue(result["findings"])

    def test_export_json_and_csv(self):
        import json
        import tempfile
        from pathlib import Path

        from network_search import export_result, flatten_for_csv

        rows = flatten_for_csv({"a": {"b": 1}, "ports": [{"port": 22, "open": True}]})
        self.assertIn({"key": "a.b", "value": 1}, rows)
        self.assertIn({"key": "ports[0].port", "value": 22}, rows)
        with tempfile.TemporaryDirectory() as tmp:
            json_path = export_result({"x": 1}, str(Path(tmp) / "r.json"), "json")
            self.assertEqual(json.loads(Path(json_path).read_text())["x"], 1)
            csv_path = export_result({"x": 1}, str(Path(tmp) / "r.csv"), "csv")
            self.assertIn("x,1", Path(csv_path).read_text(encoding="utf-8-sig"))
