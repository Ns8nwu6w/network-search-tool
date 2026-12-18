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
