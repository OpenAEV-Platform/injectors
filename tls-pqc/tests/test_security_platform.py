import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import tls_pqc.openaev_tls_pqc as module
from tls_pqc.contracts.tls_pqc_constants import (
    SECURITY_PLATFORM_NAME,
    SECURITY_PLATFORM_TYPE,
    TYPE,
)
from tls_pqc.contracts.tls_pqc_contracts import TlsPqcContracts
from tls_pqc.helpers.endpoints import Endpoint
from tls_pqc.helpers.manual_assets import (
    MatchedAsset,
    attach_matched_assets,
    match_manual_hosts,
)

from injector_common.targets import TargetMeta


def injector():
    instance = module.OpenAEVTlsPqc.__new__(module.OpenAEVTlsPqc)
    instance.helper = MagicMock()
    instance.config = MagicMock()
    instance.config.get_conf.return_value = TYPE
    return instance


class TestRegisterSecurityPlatform(unittest.TestCase):
    def test_registers_a_vulnerability_scanner(self):
        instance = injector()
        instance.helper.api.document.upsert.return_value = {"document_id": "doc-1"}

        instance._register_security_platform()

        payload = instance.helper.api.security_platform.upsert.call_args.args[0]
        self.assertEqual(payload["asset_name"], SECURITY_PLATFORM_NAME)
        self.assertEqual(payload["security_platform_type"], "VULNERABILITY_SCANNER")
        self.assertEqual(payload["asset_external_reference"], "openaev_tls_pqc")
        self.assertEqual(payload["security_platform_logo_light"], "doc-1")
        self.assertEqual(payload["security_platform_logo_dark"], "doc-1")

    def test_older_platform_only_warns(self):
        instance = injector()
        instance.helper.api.security_platform.upsert.side_effect = RuntimeError(
            "unknown type"
        )

        instance._register_security_platform()

        instance.helper.injector_logger.warning.assert_called_once()

    def test_start_registers_before_listening(self):
        instance = injector()
        calls = []
        instance._register_security_platform = lambda: calls.append("register")
        instance.helper.listen.side_effect = lambda **_: calls.append("listen")

        instance.start()

        self.assertEqual(calls, ["register", "listen"])


class TestExpectedPlatformType(unittest.TestCase):
    def test_vulnerability_expectation_expects_a_scanner(self):
        fields = TlsPqcContracts.build_fields()
        expectations = [f for f in fields if f.key == "expectations"][0]
        expectation = expectations.availableExpectations[0]
        self.assertEqual(
            expectation.expectation_expected_security_platform_types,
            [SECURITY_PLATFORM_TYPE],
        )


def msg(selector="asset-groups", metas=None, targets=None):
    return SimpleNamespace(
        inject_id="inject-1",
        selector_key=selector,
        targets_meta=metas if metas is not None else [],
        expectation_types=["VULNERABILITY"],
        get_targets=lambda: targets or [],
    )


class TestSignatures(unittest.TestCase):
    @patch.object(module, "SignatureManager")
    def test_sends_vulnerability_signatures_per_asset(self, m_manager):
        instance = injector()
        manager = m_manager.return_value
        manager.build_payload.return_value = {"targets": []}
        manager.build_execution_signatures.return_value = [MagicMock(), MagicMock()]
        data = msg(
            metas=[TargetMeta(asset_id="a1"), TargetMeta(asset_id="a2")],
            targets=["a.test", "b.test"],
        )

        signatures = instance._start_signatures(data)
        instance._send_signatures(data, signatures, False, {"a1", "a2"})

        configs = manager.build_execution_signatures.call_args.kwargs["config"]
        self.assertEqual([c.target_hostname for c in configs], ["a.test", "b.test"])
        kwargs = manager.build_payload.call_args.kwargs
        self.assertEqual(kwargs["targets_meta"], data.targets_meta)
        self.assertEqual(kwargs["expectation_types"], ["VULNERABILITY"])
        self.assertEqual(
            kwargs["extra_signatures"].vulnerability,
            {"cves_tested": [], "cves_found_vulnerable": []},
        )
        self.assertEqual(
            manager.post_execution_updates.call_args.kwargs["tool_output"], {}
        )
        manager.send_signatures.assert_called_once()
        self.assertEqual(
            manager.send_signatures.call_args.kwargs["inject_id"], "inject-1"
        )

    @patch.object(module, "SignatureManager")
    def test_failed_check_reports_an_error(self, m_manager):
        instance = injector()
        data = msg(metas=[TargetMeta(asset_id="a1")], targets=["a.test"])

        instance._send_signatures(data, instance._start_signatures(data), True, {"a1"})

        self.assertEqual(
            m_manager.return_value.post_execution_updates.call_args.kwargs[
                "tool_output"
            ],
            {"error_info": {"exit_code": 1}},
        )

    @patch.object(module, "SignatureManager")
    def test_manual_targets_send_no_signature(self, m_manager):
        instance = injector()
        data = msg(selector="manual", metas=[], targets=["a.test"])

        signatures = instance._start_signatures(data)
        instance._send_signatures(data, signatures, False, set())

        self.assertIsNone(signatures)
        m_manager.return_value.send_signatures.assert_not_called()

    @patch.object(module, "SignatureManager")
    def test_send_failure_is_logged_not_raised(self, m_manager):
        instance = injector()
        m_manager.return_value.send_signatures.side_effect = RuntimeError("down")
        data = msg(metas=[TargetMeta(asset_id="a1")], targets=["a.test"])

        instance._send_signatures(data, instance._start_signatures(data), False, {"a1"})

        instance.helper.injector_logger.warning.assert_called()

    @patch.object(module, "SignatureManager")
    def test_asset_without_verdict_gets_no_signature(self, m_manager):
        # An empty VULNERABILITY signature reads as Not vulnerable: an asset
        # whose handshakes all failed must get none.
        instance = injector()
        manager = m_manager.return_value
        sig_a1, sig_a2 = MagicMock(name="a1"), MagicMock(name="a2")
        manager.build_execution_signatures.return_value = [sig_a1, sig_a2]
        data = msg(
            metas=[TargetMeta(asset_id="a1"), TargetMeta(asset_id="a2")],
            targets=["a.test", "b.test"],
        )

        instance._send_signatures(data, instance._start_signatures(data), False, {"a2"})

        kwargs = manager.build_payload.call_args.kwargs
        self.assertEqual(kwargs["execution_signatures"], [sig_a2])
        self.assertEqual(kwargs["targets_meta"], [data.targets_meta[1]])
        manager.send_signatures.assert_called_once()

    @patch.object(module, "SignatureManager")
    def test_signature_count_mismatch_sends_nothing(self, m_manager):
        # Pairing by position: one signature for two assets must not give the
        # first asset's signature to the second, nor drop it silently.
        instance = injector()
        manager = m_manager.return_value
        manager.build_execution_signatures.return_value = [MagicMock()]
        data = msg(
            metas=[TargetMeta(asset_id="a1"), TargetMeta(asset_id="a2")],
            targets=["a.test", "b.test"],
        )

        instance._send_signatures(
            data, instance._start_signatures(data), False, {"a1", "a2"}
        )

        manager.send_signatures.assert_not_called()
        instance.helper.injector_logger.warning.assert_called()

    @patch.object(module, "SignatureManager")
    def test_no_assessed_asset_sends_nothing(self, m_manager):
        instance = injector()
        manager = m_manager.return_value
        manager.build_execution_signatures.return_value = MagicMock()
        data = msg(metas=[TargetMeta(asset_id="a1")], targets=["a.test"])

        instance._send_signatures(data, instance._start_signatures(data), True, set())

        manager.build_payload.assert_not_called()
        manager.send_signatures.assert_not_called()


class TestManualAssets(unittest.TestCase):
    def test_exact_hostname_matches_one_asset(self):
        helper = MagicMock()
        helper.api.http_post.return_value = [
            {"hostname": "www.test", "asset_id": "a1", "asset_name": "web"}
        ]

        matches = match_manual_hosts(helper, "inj-1", ["WWW.test", "192.0.2.1"])

        self.assertEqual(matches, {"www.test": MatchedAsset("a1", "web")})
        # One call, on the inject's match (the launcher's access), never on
        # the inventory search; an IP address is never sent as a hostname.
        helper.api.http_post.assert_called_once_with(
            "/injects/inj-1/assets/hostname-match",
            post_data={"hostnames": ["www.test"]},
        )

    def test_asset_the_launcher_cannot_see_is_not_matched(self):
        # The platform leaves out an asset the launcher cannot see: the host
        # stays a manual target.
        helper = MagicMock()
        helper.api.http_post.return_value = []

        self.assertEqual(match_manual_hosts(helper, "inj-1", ["host-x.test"]), {})

    def test_ambiguous_or_unknown_host_stays_manual(self):
        helper = MagicMock()
        helper.api.http_post.return_value = [
            {"hostname": "dup.test", "asset_id": "a1"},
            {"hostname": "dup.test", "asset_id": "a2"},
        ]

        self.assertEqual(
            match_manual_hosts(helper, "inj-1", ["dup.test", "none.test"]), {}
        )

    def test_older_platform_leaves_hosts_unmatched_without_fallback(self):
        helper = MagicMock()
        helper.api.http_post.side_effect = RuntimeError("404")

        self.assertEqual(match_manual_hosts(helper, "inj-1", ["a.test"]), {})
        helper.injector_logger.warning.assert_called_once()
        # No second call: never a search of the inventory with the injector's
        # own account.
        self.assertEqual(helper.api.http_post.call_count, 1)

    def test_only_ips_or_no_inject_never_calls_the_platform(self):
        helper = MagicMock()

        self.assertEqual(match_manual_hosts(helper, "inj-1", ["192.0.2.1"]), {})
        self.assertEqual(match_manual_hosts(helper, "", ["a.test"]), {})
        helper.api.http_post.assert_not_called()

    def test_attach(self):
        endpoints = [Endpoint("a.test", 443), Endpoint("b.test", 443)]
        attached = attach_matched_assets(endpoints, {"a.test": MatchedAsset("a1")})
        self.assertEqual([e.asset_id for e in attached], ["a1", None])

    @patch.object(module, "match_manual_hosts")
    def test_trace_names_the_matches_and_the_recommendation(self, m_match):
        instance = injector()
        m_match.return_value = {"a.test": MatchedAsset("a1", "web")}

        attached = instance._attach_manual_assets(
            msg(selector="manual"), [Endpoint("a.test", 443)], 0.0
        )

        self.assertEqual(attached[0].asset_id, "a1")
        data = instance.helper.api.inject.execution_callback.call_args.kwargs["data"]
        self.assertEqual(data["execution_status"], module.ExecutionStatus.WARNING)
        self.assertIn("no per-target expectation", data["execution_message"])
        self.assertIn("asset group", data["execution_message"])
        self.assertIn("a.test (asset web)", data["execution_message"])


if __name__ == "__main__":
    unittest.main()
