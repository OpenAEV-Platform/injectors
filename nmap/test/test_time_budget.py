"""Safe defaults for empty timing fields and the whole-run scan time limit (#572)."""

import subprocess
import unittest
from unittest.mock import MagicMock, patch

from pyoaev.signatures.types import ExecutionStatus

import nmap.openaev_nmap as module
from injector_common.outcomes import NOT_SCANNED
from injector_common.scan_budget import DEFAULT_SCAN_TIMEOUT, THRESHOLD_SETTING_KEY
from injector_common.targets import Targets
from nmap.configuration.nmap_configs import ConfigLoaderNmap
from nmap.contracts.nmap_constants import (
    HOST_TIMEOUT_KEY,
    MAX_RETRIES_KEY,
    MIN_RATE_KEY,
    TCP_SYN_SCAN_CONTRACT,
    TIMING_KEY,
    UDP_CONTRACTS,
)
from nmap.helpers.nmap_command_builder import NmapCommandBuilder
from nmap.helpers.nmap_output_parser import TIME_LIMIT_REASON, NmapOutputParser

SAFE_DEFAULTS = {HOST_TIMEOUT_KEY: 300, MAX_RETRIES_KEY: 2, MIN_RATE_KEY: 500}


def _flag(args, flag):
    return args[args.index(flag) + 1] if flag in args else None


class TestSafeDefaults(unittest.TestCase):
    def test_empty_fields_get_the_safe_defaults(self):
        for empty in ({}, {HOST_TIMEOUT_KEY: None, MAX_RETRIES_KEY: ""}, None):
            args = NmapCommandBuilder.build_args(
                TCP_SYN_SCAN_CONTRACT, ["10.0.0.1"], empty, defaults=SAFE_DEFAULTS
            )
            self.assertEqual(_flag(args, "--host-timeout"), "300s")
            self.assertEqual(_flag(args, "--max-retries"), "2")

    def test_explicit_values_win_zero_included(self):
        args = NmapCommandBuilder.build_args(
            TCP_SYN_SCAN_CONTRACT,
            ["10.0.0.1"],
            {HOST_TIMEOUT_KEY: "0", MAX_RETRIES_KEY: "5"},
            defaults=SAFE_DEFAULTS,
        )
        self.assertEqual(_flag(args, "--host-timeout"), "0s")
        self.assertEqual(_flag(args, "--max-retries"), "5")

    def test_timing_template_keeps_nmap_default(self):
        args = NmapCommandBuilder.build_args(
            TCP_SYN_SCAN_CONTRACT, ["10.0.0.1"], {}, defaults=SAFE_DEFAULTS
        )
        self.assertFalse(any(a in args for a in ("-T0", "-T3", "-T4", "-T5")))

    def test_a_zero_default_adds_nothing(self):
        args = NmapCommandBuilder.build_args(
            TCP_SYN_SCAN_CONTRACT,
            ["10.0.0.1"],
            {},
            defaults={HOST_TIMEOUT_KEY: 0, MAX_RETRIES_KEY: 0},
        )
        self.assertNotIn("--host-timeout", args)
        self.assertNotIn("--max-retries", args)

    def _min_rate(self, options, contract=TCP_SYN_SCAN_CONTRACT, default=500):
        args = NmapCommandBuilder.build_args(
            contract,
            ["10.0.0.1"],
            options,
            defaults={**SAFE_DEFAULTS, MIN_RATE_KEY: default},
        )
        return _flag(args, "--min-rate")

    def test_default_min_rate(self):
        # #676: nmap slows down when nothing answers and cuts the hosts.
        for empty in ({}, {MIN_RATE_KEY: ""}, {TIMING_KEY: ["default"]}, None):
            self.assertEqual(self._min_rate(empty), "500")
        self.assertEqual(self._min_rate({MIN_RATE_KEY: "50"}), "50")
        self.assertIsNone(self._min_rate({}, default=0))

    def test_zero_min_rate_is_no_minimum(self):
        # nmap refuses "--min-rate 0": the flag is left out, default included.
        self.assertIsNone(self._min_rate({MIN_RATE_KEY: "0"}))
        self.assertIsNone(self._min_rate({MIN_RATE_KEY: "0"}, default=0))

    def test_slow_timing_templates_get_no_default_min_rate(self):
        for template in ("T0", "T1", "T2"):
            with self.subTest(template=template):
                self.assertIsNone(self._min_rate({TIMING_KEY: [template]}))
                self.assertEqual(
                    self._min_rate({TIMING_KEY: [template], MIN_RATE_KEY: "20"}), "20"
                )
        for template in ("T3", "T4", "T5"):
            with self.subTest(template=template):
                self.assertEqual(self._min_rate({TIMING_KEY: [template]}), "500")

    def test_udp_contracts_get_no_default_min_rate(self):
        for contract in UDP_CONTRACTS:
            with self.subTest(contract=contract):
                self.assertIsNone(self._min_rate({}, contract))
                self.assertEqual(self._min_rate({MIN_RATE_KEY: "20"}, contract), "20")

    def test_default_rate_and_host_timeout_fit_a_silent_batch(self):
        # 64 hosts x 1,000 ports x 2 probes, all inside one host timeout.
        config = ConfigLoaderNmap()
        self.assertLess(
            64 * 1000 * 2,
            config.default_min_rate * config.default_host_timeout_seconds,
        )

    def test_deployment_config_defaults_and_empty_env(self):
        config = ConfigLoaderNmap()
        self.assertEqual(config.default_host_timeout_seconds, 300)
        self.assertEqual(config.default_max_retries, 2)
        self.assertEqual(config.default_min_rate, 500)
        self.assertIsNone(config.scan_timeout)
        config = ConfigLoaderNmap(
            default_host_timeout_seconds="",
            default_max_retries="",
            default_min_rate="",
            scan_timeout="",
        )
        self.assertEqual(config.default_min_rate, 500)
        self.assertEqual(config.default_host_timeout_seconds, 300)
        self.assertEqual(config.default_max_retries, 2)
        self.assertIsNone(config.scan_timeout)
        config = ConfigLoaderNmap(
            default_host_timeout_seconds="120", default_max_retries="1"
        )
        self.assertEqual(config.default_host_timeout_seconds, 120)
        self.assertEqual(config.default_max_retries, 1)


_HOST_1 = (
    b'<host><status state="up"/><address addr="10.0.0.1" addrtype="ipv4"/>'
    b'<hostnames/><ports><port protocol="tcp" portid="22">'
    b'<state state="open"/><service name="ssh"/></port></ports></host>'
)
# nmap gave up on this host at its host timeout: no <ports>.
_CUT_HOST_2 = (
    b'<host timedout="true"><status state="up" reason="user-set"/>'
    b'<address addr="10.0.0.2" addrtype="ipv4"/><hostnames/></host>'
)
_HEADER = b'<?xml version="1.0"?><nmaprun scanner="nmap" args="nmap">'
# A run killed while nmap was working on the second host: its <host> is cut.
_KILLED = _HEADER + _HOST_1 + b'<host><status state="up"/><address addr="10.0'


def _three_targets():
    assets = [
        {"asset_id": f"a{i}", "asset_name": f"web-0{i}", "asset_seen_ip": ip}
        for i, ip in enumerate(["10.0.0.1", "10.0.0.2", "10.0.0.3"], start=1)
    ]
    data = {"injection": {"inject_content": {}}, "assets": assets}
    return Targets.extract_targets("asset-groups", "seen_ip", data, MagicMock())


class TestSalvagePartial(unittest.TestCase):
    def test_keeps_the_completed_hosts(self):
        report = NmapOutputParser.salvage_partial(_KILLED)
        self.assertEqual(report, _HEADER + _HOST_1 + b"</nmaprun>")

    def test_no_host_finished(self):
        report = NmapOutputParser.salvage_partial(_HEADER + b"<host><status")
        self.assertEqual(report, _HEADER + b"</nmaprun>")

    def test_nothing_written(self):
        for stdout in (None, b"", b"<?xml version"):
            report = NmapOutputParser.salvage_partial(stdout)
            self.assertIn(b"<nmaprun", report)

    def test_partial_scan_is_warning_with_the_rest_not_scanned(self):
        result = NmapOutputParser.xmlparse(
            NmapOutputParser.salvage_partial(_KILLED),
            "asset-groups",
            _three_targets(),
            time_limit_seconds=540,
        )
        self.assertEqual(result["status"], ExecutionStatus.WARNING)
        self.assertEqual(result["outputs"]["ports"], [22])
        states = {o.resolution.target: o for o in result["outcomes"]}
        self.assertTrue(states["10.0.0.1"].scanned)
        for target in ("10.0.0.2", "10.0.0.3"):
            self.assertEqual(states[target].state, NOT_SCANNED)
            self.assertEqual(states[target].reason, TIME_LIMIT_REASON)
        self.assertTrue(result["message"].startswith("nmap terminated at its 540 s"))
        self.assertIn("scan_timeout_seconds", result["message"])

    def _killed_after(self, *hosts):
        return NmapOutputParser.xmlparse(
            NmapOutputParser.salvage_partial(_HEADER + b"".join(hosts) + b"<host><sta"),
            "asset-groups",
            _three_targets(),
            time_limit_seconds=540,
            host_timeout_seconds=300,
        )

    def test_killed_run_with_only_cut_hosts_is_error(self):
        # #676: the only finished host was cut by the host timeout: nothing scanned.
        result = self._killed_after(_CUT_HOST_2)
        self.assertEqual(result["status"], ExecutionStatus.ERROR)
        self.assertIn("0/3 targets scanned", result["message"])
        reasons = {o.resolution.target: o.reason for o in result["outcomes"]}
        self.assertEqual(
            reasons,
            {
                "10.0.0.1": TIME_LIMIT_REASON,
                "10.0.0.2": "host timeout of 300 s reached before the scan finished",
                "10.0.0.3": TIME_LIMIT_REASON,
            },
        )

    def test_killed_run_with_a_scanned_and_a_cut_host_is_warning(self):
        result = self._killed_after(_HOST_1, _CUT_HOST_2)
        self.assertEqual(result["status"], ExecutionStatus.WARNING)
        self.assertIn("1/3 targets scanned", result["message"])

    def test_nothing_scanned_is_error(self):
        result = NmapOutputParser.xmlparse(
            NmapOutputParser.salvage_partial(b""),
            "asset-groups",
            _three_targets(),
            time_limit_seconds=60,
        )
        self.assertEqual(result["status"], ExecutionStatus.ERROR)
        self.assertTrue(all(not o.scanned for o in result["outcomes"]))


@patch.object(module, "intercept_dump_argument")
@patch.object(module, "OpenAEVInjectorHelper", autospec=True)
@patch.object(module, "ConfigLoader")
class TestScanTimeLimit(unittest.TestCase):
    def _injector(self, m_configloader, m_helper, scan_timeout=None, threshold=None):
        m_configloader.return_value.nmap = ConfigLoaderNmap(scan_timeout=scan_timeout)
        helper = m_helper.return_value
        helper.api = MagicMock()
        helper.injector_logger = MagicMock()
        settings = {}
        if threshold is not None:
            settings = {
                "runtime_settings": [
                    {"key": THRESHOLD_SETTING_KEY, "value": str(threshold)}
                ]
            }
        helper.api.http_get.return_value = settings
        return module.OpenAEVNmap()

    def test_ceiling_resolution(self, m_configloader, m_helper, _):
        injector = self._injector(m_configloader, m_helper)
        self.assertEqual(injector.scan_timeout_for(None), DEFAULT_SCAN_TIMEOUT)
        self.assertEqual(injector.scan_timeout_for("120"), 120)
        injector = self._injector(m_configloader, m_helper, threshold=15)
        self.assertEqual(injector.scan_timeout_for(""), 840)
        self.assertEqual(injector.scan_timeout_for("7200"), 840)
        injector = self._injector(m_configloader, m_helper, scan_timeout=300)
        self.assertEqual(injector.scan_timeout_for(None), 300)
        self.assertEqual(injector.scan_timeout_for("200"), 200)

    def test_tuning_defaults_follow_the_deployment(self, m_configloader, m_helper, _):
        injector = self._injector(m_configloader, m_helper)
        self.assertEqual(injector.tuning_defaults(), SAFE_DEFAULTS)

    @patch.object(module, "run_nmap")
    def test_timeout_keeps_partial_results_and_sends_traces(
        self, m_run, m_configloader, m_helper, _
    ):
        injector = self._injector(m_configloader, m_helper, scan_timeout=60)
        target_results = _three_targets()
        message_data = MagicMock()
        message_data.inject_id = "inject-id"
        message_data.contract_id = TCP_SYN_SCAN_CONTRACT
        message_data.selector_key = "asset-groups"
        message_data.target_results = target_results
        message_data.get_targets.return_value = target_results.targets
        message_data.scan_options = {}
        message_data.scan_timeout = None
        m_run.side_effect = subprocess.TimeoutExpired(
            cmd="nmap", timeout=60, output=_KILLED, stderr=b""
        )

        result = injector.nmap_execution(1, message_data)

        args, kwargs = m_run.call_args
        self.assertEqual(kwargs["timeout"], 60)
        self.assertEqual(_flag(args[0], "--host-timeout"), "300s")
        self.assertEqual(_flag(args[0], "--max-retries"), "2")
        self.assertEqual(result["status"], ExecutionStatus.WARNING)
        # #575: the TIMEOUT message and the start trace name the source.
        self.assertIn(
            "60 s scan time limit (source: deployment variable NMAP_SCAN_TIMEOUT)",
            result["message"],
        )
        traces = [
            c.kwargs["data"]
            for c in m_helper.return_value.api.inject.execution_callback.call_args_list
        ]
        per_target = {
            tuple(t.get("execution_context_identifiers") or ()): t for t in traces
        }
        self.assertIn("host up", per_target[("a1",)]["execution_message"])
        for asset in ("a2", "a3"):
            self.assertIn(TIME_LIMIT_REASON, per_target[(asset,)]["execution_message"])
        self.assertIn(
            "scan time limit: 60 s (source: deployment variable NMAP_SCAN_TIMEOUT)",
            [t["execution_message"] for t in traces],
        )

    @patch.object(module, "run_nmap")
    def test_cut_host_names_the_host_timeout_in_force(
        self, m_run, m_configloader, m_helper, _
    ):
        # #676: the inject value, else the deployment default, in the trace sent
        # while nmap runs and in the final result.
        report = _HEADER + _CUT_HOST_2 + b"</nmaprun>"

        def run(args, timeout, on_host):
            on_host(_CUT_HOST_2)
            return MagicMock(stdout=report, stderr=b"", returncode=0)

        m_run.side_effect = run
        for options, seconds in (({}, 300), ({HOST_TIMEOUT_KEY: "900"}, 900)):
            with self.subTest(options=options):
                injector = self._injector(m_configloader, m_helper, scan_timeout=60)
                target_results = _three_targets()
                message_data = MagicMock()
                message_data.inject_id = "inject-id"
                message_data.contract_id = TCP_SYN_SCAN_CONTRACT
                message_data.selector_key = "asset-groups"
                message_data.target_results = target_results
                message_data.get_targets.return_value = target_results.targets
                message_data.scan_options = options
                message_data.scan_timeout = None

                result = injector.nmap_execution(1, message_data)

                expected = f"not scanned, host timeout of {seconds} s reached"
                traces = [
                    c.kwargs["data"]
                    for c in injector.helper.api.inject.execution_callback.call_args_list
                    if c.kwargs["data"].get("execution_context_identifiers") == ["a2"]
                ]
                self.assertEqual(len(traces), 1)
                self.assertEqual(traces[0]["execution_status"], ExecutionStatus.WARNING)
                self.assertIn(expected, traces[0]["execution_message"])
                self.assertIn(expected, result["message"])

    def test_tenant_injector_resolves_the_platform_threshold(
        self, m_configloader, m_helper, _
    ):
        # #575: OPENAEV_TENANT_ID set; the threshold is read on /api/settings.
        injector = self._injector(m_configloader, m_helper, threshold=120)
        injector.helper.api.url = "https://openaev.test/"
        injector.helper.api.tenant_id = "tenant-1"
        limit = injector.scan_time_limit_for(None)
        self.assertEqual(limit.seconds, 7140)
        self.assertIn("platform inject execution threshold", limit.source)
        injector.helper.api.http_get.assert_called_with(
            "https://openaev.test/api/settings"
        )


if __name__ == "__main__":
    unittest.main()
