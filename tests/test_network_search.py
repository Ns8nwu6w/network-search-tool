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
