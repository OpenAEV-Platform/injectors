import unittest

from injector_common.scope import in_scope, is_ip, normalize_name, parse_domains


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


if __name__ == "__main__":
    unittest.main()
