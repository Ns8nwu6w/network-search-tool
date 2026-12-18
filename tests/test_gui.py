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
