import unittest

import tls_pqc.helpers.endpoints as module


class TestPorts(unittest.TestCase):
    def test_default_and_dedupe(self):
        self.assertEqual(module.parse_ports("", "443"), [443])
        self.assertEqual(module.parse_ports(" 443, 8443,443 ", "443"), [443, 8443])

    def test_invalid_port(self):
        for value in ("abc", "0", "70000", "443-445"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    module.parse_ports(value, "443")


class TestEndpoints(unittest.TestCase):
    def test_split_host_port(self):
        self.assertEqual(module.split_host_port("a.test"), ("a.test", None))
        self.assertEqual(module.split_host_port("a.test:8443"), ("a.test", 8443))
        self.assertEqual(
            module.split_host_port("[2001:db8::1]:443"), ("2001:db8::1", 443)
        )
        self.assertEqual(module.split_host_port("2001:db8::1"), ("2001:db8::1", None))

    def test_url_targets(self):
        self.assertEqual(module.split_host_port("https://a.test"), ("a.test", None))
        self.assertEqual(
            module.split_host_port("https://a.test:8443/login?x=1#f"), ("a.test", 8443)
        )
        self.assertEqual(
            module.split_host_port("https://user@a.test/"), ("a.test", None)
        )
        self.assertEqual(
            module.split_host_port("https://[2001:db8::1]:9443/"),
            ("2001:db8::1", 9443),
        )
        endpoints = module.build_endpoints(["https://a.test/x"], [443], {})
        self.assertEqual([(e.host, e.port) for e in endpoints], [("a.test", 443)])

    def test_build_endpoints(self):
        endpoints = module.build_endpoints(
            ["192.0.2.1", "a.test:9443", "192.0.2.1"],
            [443, 8443],
            {"192.0.2.1": "asset-1"},
        )
        self.assertEqual(
            [(e.host, e.port, e.asset_id) for e in endpoints],
            [
                ("192.0.2.1", 443, "asset-1"),
                ("192.0.2.1", 8443, "asset-1"),
                ("a.test", 9443, None),
            ],
        )
        self.assertIsNone(endpoints[0].server_name)
        self.assertEqual(endpoints[2].server_name, "a.test")
