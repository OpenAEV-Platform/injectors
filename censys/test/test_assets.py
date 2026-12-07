import unittest
from unittest.mock import MagicMock

from censys_injector.assets import asset_ids_by_ip, hostname_lookup


class TestHostnameLookup(unittest.TestCase):
    def test_matches_through_the_inject_with_the_launcher_access(self):
        helper = MagicMock()
        helper.api.http_post.return_value = [
            {"hostname": "www.example.com", "asset_id": "a1", "asset_name": "www"}
        ]

        found = hostname_lookup(helper, "inj-1")(
            ["WWW.example.com ", "api.example.com"]
        )

        self.assertEqual(found, {"www.example.com": ["a1"]})
        # One call on the inject's match, never on the inventory search.
        helper.api.http_post.assert_called_once_with(
            "/injects/inj-1/assets/hostname-match",
            post_data={"hostnames": ["www.example.com", "api.example.com"]},
        )

    def test_asset_the_launcher_cannot_see_stays_unlinked(self):
        # The platform leaves out an asset the launcher cannot see.
        helper = MagicMock()
        helper.api.http_post.return_value = []

        self.assertEqual(hostname_lookup(helper, "inj-1")(["host-x.test"]), {})

    def test_older_platform_matches_nothing_without_fallback(self):
        helper = MagicMock()
        helper.api.http_post.side_effect = RuntimeError("404")

        self.assertEqual(hostname_lookup(helper, "inj-1")(["a.test"]), {})
        helper.injector_logger.warning.assert_called_once()
        self.assertEqual(helper.api.http_post.call_count, 1)

    def test_no_host_or_no_inject_never_calls_the_platform(self):
        helper = MagicMock()

        self.assertEqual(hostname_lookup(helper, "inj-1")([" ", ""]), {})
        self.assertEqual(hostname_lookup(helper, "")(["a.test"]), {})
        helper.api.http_post.assert_not_called()

    def test_several_assets_of_one_host_are_kept_once_each(self):
        helper = MagicMock()
        helper.api.http_post.return_value = [
            {"hostname": "a.test", "asset_id": "a1"},
            {"hostname": "a.test", "asset_id": "a2"},
            {"hostname": "a.test", "asset_id": "a1"},
            {"hostname": "other.test", "asset_id": "a3"},
        ]

        self.assertEqual(
            hostname_lookup(helper, "inj-1")(["a.test"]), {"a.test": ["a1", "a2"]}
        )

    def test_asset_ids_by_ip_uses_the_lookup(self):
        records = [{"ip": "192.0.2.1", "names": ["a.test"]}]

        by_ip = asset_ids_by_ip(
            records, lambda r: r["names"], lambda hosts: {"a.test": ["a1"]}
        )

        self.assertEqual(by_ip, {"192.0.2.1": ["a1"]})


if __name__ == "__main__":
    unittest.main()
