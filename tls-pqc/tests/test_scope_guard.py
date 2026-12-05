import json
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from tls_pqc import openaev_tls_pqc as module
from tls_pqc.contracts.tls_pqc_contracts import TlsPqcContracts
from tls_pqc.helpers.endpoints import Endpoint
from tls_pqc.helpers.scope_guard import ScopeGuard, parse_hosts
from tls_pqc.models import data as data_module


def message(content, assets=None):
    return {
        "injection": {
            "inject_id": "inject-1",
            "inject_injector_contract": {"injector_contract_id": "contract-1"},
            "inject_content": content,
        },
        "assets": assets or [],
    }


def target_results(targets, ip_map=None):
    return SimpleNamespace(
        targets=targets,
        ip_to_asset_id_map=ip_map or {},
        skipped=[],
        describe_skipped=lambda: "",
    )


class TestScopeGuard(unittest.TestCase):
    def test_off_without_scope_domains(self):
        guard = ScopeGuard.from_values("", "")
        self.assertFalse(guard.active)
        self.assertTrue(guard.allows(Endpoint("anything.net", 443)))

    def test_seed_and_subdomains_only(self):
        guard = ScopeGuard.from_values("example.com", "")
        self.assertTrue(guard.allows(Endpoint("example.com", 443)))
        self.assertTrue(guard.allows(Endpoint("API.Example.com.", 443)))
        self.assertFalse(guard.allows(Endpoint("example.com.evil.io", 443)))
        self.assertFalse(guard.allows(Endpoint("notexample.com", 443)))
        self.assertFalse(guard.allows(Endpoint("1.2.3.4", 443)))

    def test_ip_of_an_in_scope_asset(self):
        guard = ScopeGuard.from_values(
            "example.com",
            "",
            [
                {"asset_id": "a1", "asset_hostname": "www.example.com"},
                {"asset_id": "a2", "asset_hostname": "cdn.other.net"},
            ],
        )
        self.assertTrue(guard.allows(Endpoint("1.2.3.4", 443, asset_id="a1")))
        self.assertFalse(guard.allows(Endpoint("9.9.9.9", 443, asset_id="a2")))

    def test_confirmed_hosts(self):
        guard = ScopeGuard.from_values("example.com", "cdn.other.net, 9.9.9.9")
        self.assertTrue(guard.allows(Endpoint("cdn.other.net", 443)))
        self.assertTrue(guard.allows(Endpoint("9.9.9.9", 443)))
        self.assertFalse(guard.allows(Endpoint("img.other.net", 443)))
        self.assertEqual(
            parse_hosts("A.net, [2001:db8::1] b.net"), ["a.net", "2001:db8::1", "b.net"]
        )

    def test_invalid_scope_domain(self):
        with self.assertRaises(ValueError):
            ScopeGuard.from_values("not a/domain", "")


class TestContractFields(unittest.TestCase):
    def test_scope_fields_optional(self):
        fields = {f.key: f for f in TlsPqcContracts.build_fields()}
        self.assertFalse(fields["scope_domains"].mandatory)
        self.assertFalse(fields["confirmed_out_of_scope_hosts"].mandatory)


class TestMessageDataScope(unittest.TestCase):
    @patch.object(data_module.Targets, "extract_target_meta")
    @patch.object(data_module.Targets, "extract_targets")
    def test_out_of_scope_held_back(self, m_targets, m_meta):
        m_targets.return_value = target_results(["www.example.com", "cdn.other.net"])
        msg = data_module.MessageData(
            message({"target_selector": "manual", "scope_domains": "example.com"}),
            MagicMock(),
        )
        self.assertEqual(
            [(e.host, e.port) for e in msg.get_endpoints()],
            [("www.example.com", 443)],
        )
        self.assertEqual([e.host for e in msg.out_of_scope], ["cdn.other.net"])

    @patch.object(data_module.Targets, "extract_target_meta")
    @patch.object(data_module.Targets, "extract_targets")
    def test_everything_out_of_scope_raises(self, m_targets, m_meta):
        m_targets.return_value = target_results(["cdn.other.net"])
        msg = data_module.MessageData(
            message({"target_selector": "manual", "scope_domains": "example.com"}),
            MagicMock(),
        )
        with self.assertRaises(ValueError) as ctx:
            msg.get_endpoints()
        self.assertIn("outside the scope domains example.com", str(ctx.exception))

    @patch.object(data_module.Targets, "extract_target_meta")
    @patch.object(data_module.Targets, "extract_targets")
    def test_no_scope_keeps_every_target(self, m_targets, m_meta):
        m_targets.return_value = target_results(["a.test", "b.net"])
        msg = data_module.MessageData(
            message({"target_selector": "manual"}), MagicMock()
        )
        self.assertEqual(len(msg.get_endpoints()), 2)
        self.assertEqual(msg.out_of_scope, [])


class TestAddOutOfScope(unittest.TestCase):
    def test_message_and_report(self):
        result = module.build_result([], [])
        count = module.add_out_of_scope(result, [Endpoint("cdn.other.net", 443)])
        self.assertEqual(count, 1)
        self.assertIn(
            "1 held back out of scope (not probed): cdn.other.net:443",
            result["message"],
        )
        report = json.loads(result["outputs"][module.ACTION_OUTPUT_FIELD])
        self.assertEqual(report["out_of_scope"], ["cdn.other.net:443"])

    def test_nothing_held_back(self):
        result = module.build_result([], [])
        before = dict(result)
        self.assertEqual(module.add_out_of_scope(result, []), 0)
        self.assertEqual(result["message"], before["message"])


if __name__ == "__main__":
    unittest.main()
