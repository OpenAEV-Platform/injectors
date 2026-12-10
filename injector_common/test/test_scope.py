import unittest

from injector_common.scope import (
    asset_domain_seeds,
    domain_seeds,
    in_scope,
    is_ip,
    normalize_name,
    parse_domains,
)


class TestScope(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(normalize_name(" *.Example.COM. "), "example.com")
        self.assertEqual(normalize_name(None), "")

    def test_parse_domains(self):
        self.assertEqual(
            parse_domains("Example.com, api.example.com example.com"),
            ["example.com", "api.example.com"],
        )
        self.assertEqual(parse_domains("", required=False), [])
        with self.assertRaises(ValueError):
            parse_domains("")
        with self.assertRaises(ValueError):
            parse_domains("http://example.com/path")

    def test_in_scope(self):
        domains = ["example.com"]
        self.assertTrue(in_scope("example.com", domains))
        self.assertTrue(in_scope("a.b.example.com", domains))
        self.assertFalse(in_scope("notexample.com", domains))
        self.assertFalse(in_scope("example.com.evil.io", domains))
        self.assertFalse(in_scope("1.2.3.4", domains))
        self.assertFalse(in_scope("", domains))

    def test_is_ip(self):
        self.assertTrue(is_ip("1.2.3.4"))
        self.assertTrue(is_ip("[2001:db8::1]"))
        self.assertFalse(is_ip("example.com"))

    def test_domain_seeds_skip_ips_and_names_that_are_not_domains(self):
        self.assertEqual(
            domain_seeds("Example.com, 10.0.0.1 WIN-SRV01,example.com"),
            (
                ["example.com"],
                ["10.0.0.1 (IP address)", "WIN-SRV01 (not a domain name)"],
            ),
        )
        self.assertEqual(
            domain_seeds(["", "[2001:db8::1]"]), ([], ["[2001:db8::1] (IP address)"])
        )
        self.assertEqual(domain_seeds(None), ([], []))

    def test_asset_domain_seeds_name_the_assets_skipped(self):
        self.assertEqual(
            asset_domain_seeds(
                [
                    ("web", "WWW.Example.com."),
                    ("dc", None),
                    ("printer", "10.0.0.9"),
                    ("api", "www.example.com"),
                ]
            ),
            (["www.example.com"], ["asset dc (no host name)", "10.0.0.9 (IP address)"]),
        )


if __name__ == "__main__":
    unittest.main()
