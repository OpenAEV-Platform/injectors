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
            return report(host, ready=host == "ready.test")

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
        self.assertIn("not negotiated", outputs["findings"][0])
        full = json.loads(outputs["action_output"])
        self.assertEqual(len(full["endpoints"]), 2)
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
            "b.test:443: not checked (scan time limit reached)",
            result["outputs"]["findings"],
        )

    def test_nothing_reachable_is_an_error(self):
        result = module.build_result([EndpointReport("x.test", 443)], [])
        self.assertEqual(result["status"], module.ERROR)


class TestContracts(unittest.TestCase):
    def test_one_contract(self):
        contracts = TlsPqcContracts.build_contract()
        self.assertEqual(len(contracts), 1)
