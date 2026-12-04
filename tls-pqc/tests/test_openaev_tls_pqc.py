import json
import unittest

import tls_pqc.openaev_tls_pqc as module
from tls_pqc.contracts.tls_pqc_contracts import TlsPqcContracts
from tls_pqc.helpers.endpoints import Endpoint
from tls_pqc.helpers.tls_probe import EndpointReport


def report(host, ready):
    r = EndpointReport(host=host, port=443, reachable=True)
    if ready:
        r.hybrid_pqc = True
        r.negotiated_group = "X25519MLKEM768"
        r.negotiated_version = "TLSv1.3"
        r.accepted_versions = ["TLSv1.3"]
    else:
        r.negotiated_group = "X25519"
        r.accepted_versions = ["TLSv1.2", "TLSv1.3"]
    return r


class TestRunChecks(unittest.TestCase):
    def test_all_checked(self):
        calls = []

        def probe(host, port, server_name, asset_id, timeout):
            calls.append((host, port, server_name, asset_id, timeout))
            r = report(host, ready=host == "ready.test")
            r.asset_id = asset_id
            return r

        result = module.run_checks(
            [Endpoint("ready.test", 443), Endpoint("192.0.2.1", 443, "asset-1")],
            probe_timeout=7,
            deadline=100,
            probe=probe,
            clock=lambda: 0,
        )

        self.assertEqual(
            calls,
            [
                ("ready.test", 443, "ready.test", None, 7),
                ("192.0.2.1", 443, None, "asset-1", 7),
            ],
        )
        self.assertEqual(result["status"], module.EXECUTED)
        outputs = result["outputs"]
        self.assertEqual(outputs["pqc_ready_endpoints"], ["ready.test:443"])
        self.assertEqual(len(outputs["findings"]), 1)
        finding = outputs["findings"][0]
        self.assertEqual(finding["asset_id"], "asset-1")
        self.assertEqual(finding["host"], "192.0.2.1")
        self.assertEqual(finding["status"], "no hybrid key exchange")
        self.assertIn("not negotiated", finding["name"])
        self.assertIn("group X25519", finding["details"])
        full = json.loads(outputs["action_output"])
        self.assertEqual(len(full["endpoints"]), 2)
        self.assertEqual(
            full["by_asset"],
            {
                "": {"ready": ["ready.test:443"], "not_ready": [], "not_checked": []},
                "asset-1": {
                    "ready": [],
                    "not_ready": ["192.0.2.1:443"],
                    "not_checked": [],
                },
            },
        )
        self.assertEqual(
            result["message"],
            "TLS and post-quantum readiness: 2 endpoint(s) checked, "
            "1 post-quantum ready, 1 finding(s)",
        )

    def test_deadline_leaves_endpoints_not_checked(self):
        ticks = iter([0, 200])
        result = module.run_checks(
            [Endpoint("a.test", 443), Endpoint("b.test", 443)],
            probe_timeout=5,
            deadline=100,
            probe=lambda host, port, **_: report(host, ready=True),
            clock=lambda: next(ticks),
        )
        self.assertEqual(result["status"], module.WARNING)
        self.assertIn(
            {
                "asset_id": None,
                "host": "b.test",
                "name": "b.test:443: not checked (scan time limit reached)",
                "status": "not checked",
                "details": "",
            },
            result["outputs"]["findings"],
        )

    def test_ready_endpoint_is_no_finding_but_stays_on_its_asset(self):
        ready = report("192.0.2.9", ready=True)
        ready.asset_id = "asset-9"
        result = module.build_result([ready], [])
        outputs = result["outputs"]
        self.assertEqual(outputs["findings"], [])
        self.assertEqual(outputs["pqc_ready_endpoints"], ["192.0.2.9:443"])
        full = json.loads(outputs["action_output"])
        self.assertEqual(full["by_asset"]["asset-9"]["ready"], ["192.0.2.9:443"])

    def test_findings_output_is_a_vulnerability(self):
        outputs = TlsPqcContracts.build_outputs()
        findings = [o for o in outputs if o.field == "findings"][0]
        self.assertEqual(findings.type, "vulnerability")
        self.assertTrue(findings.isFindingCompatible)

    def test_nothing_reachable_is_an_error(self):
        result = module.build_result([EndpointReport("x.test", 443)], [])
        self.assertEqual(result["status"], module.ERROR)


class TestContracts(unittest.TestCase):
    def test_one_contract(self):
        contracts = TlsPqcContracts.build_contract()
        self.assertEqual(len(contracts), 1)
