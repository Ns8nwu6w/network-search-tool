import unittest

from gui import handle_api


class GuiApiTests(unittest.TestCase):
    def test_lookup_requires_target(self):
        status, payload = handle_api("/api/lookup", {})
        self.assertEqual(status, 400)
        self.assertFalse(payload["ok"])

    def test_lookup_loopback(self):
        status, payload = handle_api("/api/lookup", {"target": ["127.0.0.1"]})
        self.assertEqual(status, 200)
        self.assertTrue(payload["ok"])
        self.assertTrue(payload["result"]["is_loopback"])

    def test_unknown_route(self):
        status, payload = handle_api("/api/unknown", {})
        self.assertEqual(status, 404)
        self.assertFalse(payload["ok"])


if __name__ == "__main__":
    unittest.main()


class GuiCalculatorTests(unittest.TestCase):
    def test_subnet_api(self):
        status, payload = handle_api("/api/subnet", {"target": ["192.168.1.0/24"]})
        self.assertEqual(status, 200)
        self.assertEqual(payload["result"]["usable_hosts"], 254)


class GuiDefensiveToolkitTests(unittest.TestCase):
    def test_split_and_merge_api(self):
        status, payload = handle_api("/api/split", {"target": ["192.168.1.0/24"], "count": ["4"]})
        self.assertEqual(status, 200)
        self.assertEqual(payload["result"]["subnet_count"], 4)
        status, payload = handle_api(
            "/api/merge", {"target": ["192.168.1.0/25 192.168.1.128/25"]}
        )
        self.assertEqual(status, 200)
        self.assertEqual(payload["result"]["merged_networks"], ["192.168.1.0/24"])

    def test_mac_api(self):
        status, payload = handle_api("/api/mac", {"target": ["B8:27:EB:00:00:01"]})
        self.assertEqual(status, 200)
        self.assertEqual(payload["result"]["vendor"], "Raspberry Pi Foundation")
        status, payload = handle_api("/api/mac", {"target": ["bad"]})
        self.assertEqual(status, 400)
