import json
import subprocess
import threading
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import tls_pqc.helpers.openssl_runner as runner_module
import tls_pqc.models.data as data_module
import tls_pqc.openaev_tls_pqc as module
from tls_pqc.configuration.tls_pqc_configs import ConfigLoaderTlsPqc
from tls_pqc.helpers.endpoints import Endpoint
from tls_pqc.helpers.tls_probe import EndpointReport

from injector_common.outcomes import MAX_TRACE_MESSAGE_LENGTH
from injector_common.targets import (
    SkippedAsset,
    TargetExtractionResult,
    TargetResolution,
)

run_checks = module.run_checks


def ready_report(host):
    return EndpointReport(
        host=host,
        port=443,
        reachable=True,
        hybrid_pqc=True,
        negotiated_group="X25519MLKEM768",
        negotiated_version="TLSv1.3",
        accepted_versions=["TLSv1.3"],
    )


class TestRunSClient(unittest.TestCase):
    @patch.object(runner_module.subprocess, "run")
    def test_completed(self, m_run):
        m_run.return_value = SimpleNamespace(returncode=0, stdout=b"out", stderr=None)
        result = runner_module.run_s_client(["openssl"], 5)
        self.assertEqual(
            (result.returncode, result.stdout, result.stderr), (0, "out", "")
        )
        self.assertFalse(result.timed_out)
        self.assertGreater(m_run.call_args.kwargs["timeout"], 4)
        self.assertLessEqual(m_run.call_args.kwargs["timeout"], 5)
        self.assertEqual(m_run.call_args.kwargs["stdin"], subprocess.DEVNULL)

    @patch.object(runner_module.subprocess, "run")
    def test_no_free_slot_within_the_timeout(self, m_run):
        slots = threading.BoundedSemaphore(1)
        slots.acquire()
        with patch.object(runner_module, "_HANDSHAKE_SLOTS", slots):
            result = runner_module.run_s_client(["openssl"], 0.01)
        self.assertTrue(result.timed_out)
        m_run.assert_not_called()

    @patch.object(runner_module.subprocess, "run")
    def test_timeout(self, m_run):
        m_run.side_effect = subprocess.TimeoutExpired("openssl", 5, output=b"partial")
        result = runner_module.run_s_client(["openssl"], 5)
        self.assertTrue(result.timed_out)
        self.assertEqual(result.stdout, "partial")

    def test_sni_flags(self):
        self.assertIn(
            "-servername", runner_module.s_client_args("a.test", 443, "a.test", [])
        )
        self.assertIn(
            "-noservername", runner_module.s_client_args("192.0.2.1", 443, None, [])
        )


def message(content):
    return {
        "injection": {
            "inject_id": "inject-1",
            "inject_injector_contract": {"injector_contract_id": "contract-1"},
            "inject_content": content,
        }
    }


def target_results(targets, skipped=None):
    return SimpleNamespace(
        targets=targets,
        ip_to_asset_id_map={},
        skipped=skipped or [],
        describe_skipped=lambda: "",
    )


class TestMessageData(unittest.TestCase):
    @patch.object(data_module.Targets, "extract_target_meta")
    @patch.object(data_module.Targets, "extract_targets")
    def test_endpoints(self, m_targets, m_meta):
        m_targets.return_value = target_results(["a.test", "b.test:9443"])
        data = message(
            {
                "target_selector": "manual",
                "ports": "443,8443",
                "probe_timeout_seconds": "4",
                "expectations": [{"expectation_type": "MANUAL"}],
            }
        )
        msg = data_module.MessageData(data, MagicMock())
        self.assertEqual(msg.probe_timeout, 4)
        self.assertEqual(msg.expectation_types, ["MANUAL"])
        self.assertEqual(
            [(e.host, e.port) for e in msg.get_endpoints()],
            [("a.test", 443), ("a.test", 8443), ("b.test", 9443)],
        )

    @patch.object(data_module.Targets, "skipped_of", return_value=[])
    @patch.object(data_module.Targets, "extract_target_meta")
    @patch.object(data_module.Targets, "extract_targets")
    def test_no_target(self, m_targets, m_meta, m_skipped):
        m_targets.return_value = target_results([])
        msg = data_module.MessageData(
            message({"target_selector": "manual"}), MagicMock()
        )
        self.assertIsNone(msg.probe_timeout)
        with self.assertRaises(ValueError):
            msg.get_endpoints()


class TestConfig(unittest.TestCase):
    def test_empty_values_keep_defaults(self):
        config = ConfigLoaderTlsPqc(default_probe_timeout_seconds="", scan_timeout="")
        self.assertEqual(config.default_probe_timeout_seconds, 10)
        self.assertIsNone(config.scan_timeout)


def injector():
    instance = module.OpenAEVTlsPqc.__new__(module.OpenAEVTlsPqc)
    instance.helper = MagicMock()
    instance.config_loader = SimpleNamespace(
        tls_pqc=ConfigLoaderTlsPqc(default_probe_timeout_seconds=7)
    )
    return instance


class TestProcessMessage(unittest.TestCase):
    @patch.object(module, "send_scan_time_limit_trace")
    @patch.object(module, "resolve_scan_timeout")
    @patch.object(module, "run_checks")
    @patch.object(module.Targets, "skipped_of", return_value=[])
    @patch.object(module, "MessageData")
    def test_complete(self, m_data, m_skipped, m_checks, m_limit, m_trace):
        instance = injector()
        msg = m_data.return_value
        msg.inject_id = "inject-1"
        msg.probe_timeout = None
        msg.get_endpoints.return_value = ["endpoint"]
        m_limit.return_value = SimpleNamespace(seconds=100)
        m_checks.return_value = {
            "message": "done",
            "status": module.ExecutionStatus.EXECUTED,
            "outputs": {"findings": []},
        }

        instance.process_message(message({}))

        self.assertEqual(m_checks.call_args.kwargs["probe_timeout"], 7)
        data = instance.helper.api.inject.execution_callback.call_args.kwargs["data"]
        self.assertEqual(data["execution_status"], module.ExecutionStatus.EXECUTED)
        self.assertEqual(data["execution_action"], "complete")
        self.assertEqual(
            json.loads(data["execution_output_structured"]), {"findings": []}
        )

    @patch.object(module, "send_scan_time_limit_trace")
    @patch.object(module, "resolve_scan_timeout")
    @patch.object(module, "run_checks", side_effect=RuntimeError("boom"))
    @patch.object(module.Targets, "skipped_of", return_value=[])
    @patch.object(module, "MessageData")
    def test_check_error(self, m_data, m_skipped, m_checks, m_limit, m_trace):
        instance = injector()
        m_data.return_value.inject_id = "inject-1"
        m_data.return_value.probe_timeout = 3
        m_limit.return_value = SimpleNamespace(seconds=100)

        instance.process_message(message({}))

        data = instance.helper.api.inject.execution_callback.call_args.kwargs["data"]
        self.assertEqual(data["execution_status"], module.ExecutionStatus.ERROR)
        self.assertIn("boom", data["execution_message"])

    @patch.object(module, "MessageData", side_effect=KeyError("target_selector"))
    def test_pre_execution_failure(self, m_data):
        instance = injector()

        instance.process_message(message({}))

        data = instance.helper.api.inject.execution_callback.call_args.kwargs["data"]
        self.assertEqual(data["execution_status"], module.ExecutionStatus.ERROR)
        self.assertIn("Pre-execution failure", data["execution_message"])

    @patch.object(module, "MessageData", side_effect=KeyError("injection"))
    def test_pre_execution_failure_without_inject_id(self, m_data):
        instance = injector()
        instance.process_message({})
        instance.helper.api.inject.execution_callback.assert_not_called()

    @patch.object(module, "send_scan_time_limit_trace")
    @patch.object(module, "resolve_scan_timeout")
    @patch.object(module, "run_checks")
    @patch.object(module, "MessageData")
    def test_one_trace_per_tested_asset(self, m_data, m_checks, m_limit, m_trace):
        instance = injector()
        msg = m_data.return_value
        msg.inject_id = "inject-1"
        msg.probe_timeout = None
        msg.target_results = TargetExtractionResult(
            targets=["web.test", "192.0.2.2", "manual.test"],
            ip_to_asset_id_map={"web.test": "asset-web", "192.0.2.2": "asset-db"},
            resolutions=[
                TargetResolution("web.test", "asset-web", "web-01", "hostname"),
                TargetResolution("192.0.2.2", "asset-db", "db-02", "seen_ip"),
            ],
            skipped=[SkippedAsset("asset-off", "off-03", "seen_ip", "no seen IP")],
        )
        msg.get_endpoints.return_value = [
            Endpoint("web.test", 443, "asset-web"),
            Endpoint("192.0.2.2", 443, "asset-db"),
            Endpoint("manual.test", 443),
        ]
        m_limit.return_value = SimpleNamespace(seconds=100)

        def probe(host, port, server_name, asset_id, timeout, **_):
            r = ready_report(host) if host != "192.0.2.2" else EndpointReport(host, 443)
            r.asset_id = asset_id
            return r

        m_checks.side_effect = lambda endpoints, **kwargs: run_checks(
            endpoints, probe=probe, clock=lambda: 0, **kwargs
        )
        instance._send_signatures = MagicMock()

        instance.process_message(message({}))

        # The unreachable asset gets no verdict, hence no signature.
        self.assertEqual(instance._send_signatures.call_args.args[3], {"asset-web"})

        traces = [
            c.kwargs["data"]
            for c in instance.helper.api.inject.execution_callback.call_args_list
        ]
        self.assertEqual(
            [
                (t["execution_action"], t["execution_status"])
                + tuple(t.get("execution_context_identifiers") or [])
                for t in traces
            ],
            [
                # No verdict for asset-off and asset-db: a WARNING would read as a
                # completed test, so their trace and their complete are ERROR.
                ("command_execution", module.ExecutionStatus.ERROR, "asset-off"),
                ("command_execution", module.ExecutionStatus.INFO),
                ("command_execution", module.ExecutionStatus.EXECUTED, "asset-web"),
                ("command_execution", module.ExecutionStatus.ERROR, "asset-db"),
                ("command_execution", module.ExecutionStatus.WARNING),
                ("complete", module.ExecutionStatus.ERROR, "asset-db"),
                ("complete", module.ExecutionStatus.ERROR, "asset-off"),
                ("complete", module.ExecutionStatus.EXECUTED, "asset-web"),
            ],
        )
        self.assertEqual(
            traces[0]["execution_message"],
            "off-03: not scanned, no seen IP (target property seen_ip)",
        )
        self.assertEqual(
            traces[2]["execution_message"],
            "web.test (asset web-01): post-quantum ready (web.test:443); "
            "verdict: not vulnerable; web.test:443 TLSv1.3, "
            "group X25519MLKEM768, chain none",
        )
        self.assertTrue(
            traces[3]["execution_message"].startswith(
                "192.0.2.2 (asset db-02): not post-quantum ready (192.0.2.2:443); "
                "verdict: not assessed (TLS handshake failed); 192.0.2.2:443 "
            ),
            traces[3]["execution_message"],
        )

    def test_asset_outcomes(self):
        by_asset = {
            "": {"ready": ["manual.test:443"], "not_ready": [], "not_checked": []},
            "asset-1": {
                "ready": ["a.test:443"],
                "not_ready": [],
                "not_checked": ["a.test:8443"],
            },
            "asset-2": {"ready": [], "not_ready": [], "not_checked": ["b.test:443"]},
        }
        outcomes = module.asset_outcomes(
            by_asset, TargetExtractionResult(targets=[], ip_to_asset_id_map={})
        )
        self.assertEqual(
            [(o.resolution.asset_id, o.status, o.scanned) for o in outcomes],
            [
                ("asset-1", module.ExecutionStatus.WARNING, True),
                ("asset-2", module.ExecutionStatus.ERROR, False),
            ],
        )
        self.assertEqual(
            outcomes[0].describe(),
            "a.test:443 (asset asset-1): post-quantum ready (a.test:443), "
            "not checked, scan time limit reached (a.test:8443); "
            "verdict: not vulnerable",
        )

    def test_assessed(self):
        def outcome(**entry):
            base = {"ready": [], "not_ready": [], "not_checked": []}
            return module.AssetReadiness.of(
                TargetResolution("h.test", "asset-1"), {**base, **entry}
            )

        unreachable = ["h.test:443"]
        cases = [
            (outcome(ready=["h.test:443"]), True),
            (outcome(not_ready=unreachable, unreachable=unreachable), False),
            (
                outcome(
                    not_ready=unreachable,
                    unreachable=unreachable,
                    vulnerable=unreachable,
                ),
                True,
            ),
            (
                outcome(
                    ready=["h.test:8443"],
                    not_ready=unreachable,
                    unreachable=unreachable,
                ),
                True,
            ),
            # A reachable port that is not ready, with no exposure (hybrid
            # group, P-256 CA), next to an unreachable one: still a verdict.
            (
                outcome(
                    not_ready=["h.test:8443", *unreachable],
                    unreachable=unreachable,
                ),
                True,
            ),
            (outcome(not_checked=["h.test:443"]), False),
        ]
        for readiness, expected in cases:
            with self.subTest(readiness=readiness):
                self.assertEqual(readiness.assessed, expected)

    def test_long_asset_trace_is_capped(self):
        endpoints = [f"host-{i}.test:443" for i in range(50)]
        outcome = module.AssetReadiness.of(
            TargetResolution("host.test", "asset-1"),
            {"ready": endpoints, "not_ready": [], "not_checked": []},
        )
        self.assertEqual(len(outcome.describe()), MAX_TRACE_MESSAGE_LENGTH)
        self.assertEqual(outcome.status, module.ExecutionStatus.EXECUTED)

    def test_unreachable_report_message(self):
        result = module.build_result(
            [EndpointReport("x.test", 443)], [Endpoint("y.test", 443)]
        )
        self.assertIn("1 unreachable", result["message"])
        self.assertIn("1 not checked", result["message"])
