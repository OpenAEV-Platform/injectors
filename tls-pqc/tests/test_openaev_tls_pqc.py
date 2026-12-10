import json
import unittest

import tls_pqc.openaev_tls_pqc as module
from pyoaev.contracts.contract_config import ExpectationType
from tls_pqc.contracts.tls_pqc_contracts import TlsPqcContracts
from tls_pqc.helpers.certificate_analyzer import CertificateInfo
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


def cert(
    algorithm,
    size,
    is_ca=False,
    ca_on_p256=False,
    expired=False,
    signature="sha256WithRSAEncryption",
):
    fields = {f: None for f in CertificateInfo.__dataclass_fields__}
    fields.update(
        subject="CN=test",
        is_ca=is_ca,
        not_after="2025-01-01T00:00:00Z",
        signature_algorithm=signature,
        public_key_algorithm=algorithm,
        public_key_size=size,
        ca_on_p256=ca_on_p256,
        below_transition_size=algorithm == "RSA" and size < 3072,
        expired=expired,
        weak_signature=signature.startswith("sha1"),
        weak_key=algorithm == "RSA" and size < 2048,
    )
    return CertificateInfo(**fields)


class TestRunChecks(unittest.TestCase):
    def test_all_checked(self):
        calls = []

        def probe(host, port, server_name, asset_id, timeout, **_):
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
        self.assertEqual(result["status"], module.ExecutionStatus.EXECUTED)
        outputs = result["outputs"]
        self.assertEqual(outputs["pqc_ready_endpoints"], ["ready.test:443"])
        # The classical-only key exchange is an exposure (high, CVE output),
        # never also a note or a weakness.
        self.assertEqual(outputs["findings"], [])
        self.assertEqual(outputs["weaknesses"], [])
        self.assertEqual(
            outputs["exposures"],
            [
                {
                    "id": "TLS-PQC-CLASSICAL-KEY-EXCHANGE",
                    "host": "192.0.2.1:443",
                    "severity": "high",
                    "asset_id": "asset-1",
                }
            ],
        )
        full = json.loads(outputs["action_output"])
        self.assertEqual(len(full["endpoints"]), 2)
        asset = full["by_asset"]["asset-1"]
        self.assertEqual(asset["not_ready"], ["192.0.2.1:443"])
        self.assertEqual(asset["vulnerable"], ["192.0.2.1:443"])
        self.assertEqual(full["by_asset"][""]["vulnerable"], [])
        self.assertEqual(
            result["message"],
            "TLS and post-quantum readiness: 2 endpoint(s) checked, "
            "1 post-quantum ready, 1 vulnerable, 1 exposure(s), 0 weakness(es), "
            "0 note(s)",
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
        self.assertEqual(result["status"], module.ExecutionStatus.WARNING)
        self.assertIn(
            "b.test:443: not checked (scan time limit reached)",
            [note["name"] for note in result["outputs"]["findings"]],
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

    def test_findings_output_is_text_and_weaknesses_a_weakness(self):
        outputs = TlsPqcContracts.build_outputs()
        by_field = {o.field: o for o in outputs}
        self.assertEqual(by_field["findings"].type, "text")
        self.assertEqual(by_field["weaknesses"].type, "weakness")
        self.assertTrue(by_field["weaknesses"].isFindingCompatible)

    def test_no_output_uses_the_vulnerability_type(self):
        outputs = TlsPqcContracts.build_outputs()
        self.assertNotIn("vulnerability", [o.type for o in outputs])

    def test_nothing_reachable_is_an_error(self):
        result = module.build_result([EndpointReport("x.test", 443)], [])
        self.assertEqual(result["status"], module.ExecutionStatus.ERROR)
        # Not reached: no verdict, so no exposures output for OpenAEV to score.
        self.assertNotIn("exposures", result["outputs"])

    def test_one_endpoint_reached_keeps_the_exposures_output(self):
        result = module.build_result(
            [EndpointReport("x.test", 443), report("192.0.2.5", ready=True)], []
        )
        self.assertEqual(result["status"], module.ExecutionStatus.WARNING)
        self.assertEqual(result["outputs"]["exposures"], [])

    def test_exposures_output_is_a_finding_compatible_cve(self):
        outputs = TlsPqcContracts.build_outputs()
        exposures = [o for o in outputs if o.field == "exposures"][0]
        self.assertEqual(exposures.type, "cve")
        self.assertTrue(exposures.isFindingCompatible)


class TestVerdict(unittest.TestCase):
    def test_hybrid_kex_with_rsa_2048_is_green_with_a_text_note_only(self):
        r = report("192.0.2.5", ready=True)
        r.asset_id = "asset-5"
        r.certificates = [cert("RSA", 2048)]
        result = module.build_result([r], [])
        outputs = result["outputs"]
        self.assertEqual(result["status"], module.ExecutionStatus.EXECUTED)
        self.assertEqual(outputs["exposures"], [])
        self.assertEqual(outputs["weaknesses"], [])
        self.assertEqual(len(outputs["findings"]), 1)
        note = outputs["findings"][0]
        self.assertIn("below the RSA 3072 transition floor", note["name"])
        # The note is attached to the asset it was observed on.
        self.assertEqual(note["asset_id"], "asset-5")
        self.assertEqual(note["host"], "192.0.2.5")

    def test_expired_certificate_is_a_medium_weakness_and_stays_green(self):
        r = report("192.0.2.10", ready=True)
        r.asset_id = "asset-10"
        r.certificates = [cert("RSA", 3072, expired=True)]
        outputs = module.build_result([r], [])["outputs"]
        self.assertEqual(outputs["exposures"], [])
        self.assertEqual(len(outputs["weaknesses"]), 1)
        weakness = outputs["weaknesses"][0]
        self.assertEqual(weakness["severity"], "medium")
        self.assertEqual(weakness["asset_id"], "asset-10")
        self.assertIn("expired on 2025-01-01T00:00:00Z", weakness["name"])

    def test_sha1_signature_is_a_weakness(self):
        r = report("192.0.2.11", ready=True)
        r.certificates = [cert("RSA", 3072, signature="sha1WithRSAEncryption")]
        outputs = module.build_result([r], [])["outputs"]
        self.assertEqual(len(outputs["weaknesses"]), 1)
        self.assertIn(
            "signed with sha1WithRSAEncryption", outputs["weaknesses"][0]["name"]
        )

    def test_rsa_1024_is_a_weakness_not_also_a_transition_note(self):
        r = report("192.0.2.12", ready=True)
        r.certificates = [cert("RSA", 1024)]
        outputs = module.build_result([r], [])["outputs"]
        self.assertEqual(len(outputs["weaknesses"]), 1)
        self.assertIn(
            "key RSA 1024 bits is too small", outputs["weaknesses"][0]["name"]
        )
        self.assertEqual(outputs["findings"], [])

    def test_classical_only_kex_is_vulnerable_high(self):
        r = report("192.0.2.6", ready=False)
        r.asset_id = "asset-6"
        outputs = module.build_result([r], [])["outputs"]
        self.assertEqual(len(outputs["exposures"]), 1)
        self.assertEqual(
            outputs["exposures"][0]["id"], "TLS-PQC-CLASSICAL-KEY-EXCHANGE"
        )
        self.assertEqual(outputs["exposures"][0]["severity"], "high")

    def test_tls_1_0_accepted_is_vulnerable_even_with_hybrid_kex(self):
        r = report("192.0.2.7", ready=True)
        r.asset_id = "asset-7"
        r.accepted_versions = ["TLSv1.0", "TLSv1.1", "TLSv1.3"]
        outputs = module.build_result([r], [])["outputs"]
        # Two legacy versions are one legacy protocol exposure.
        self.assertEqual(
            [e["id"] for e in outputs["exposures"]], ["TLS-PQC-LEGACY-PROTOCOL"]
        )
        # The legacy lines are reported as the exposure, never as findings.
        self.assertEqual(outputs["findings"], [])

    def test_ca_on_p256_does_not_fail_the_expectation(self):
        r = report("192.0.2.8", ready=True)
        r.asset_id = "asset-8"
        r.certificates = [cert("EC", 256, is_ca=True, ca_on_p256=True)]
        outputs = module.build_result([r], [])["outputs"]
        self.assertEqual(outputs["exposures"], [])
        self.assertEqual(outputs["weaknesses"], [])
        self.assertTrue(
            any("ECDSA P-256" in note["name"] for note in outputs["findings"])
        )
        self.assertTrue(
            all(note["asset_id"] == "asset-8" for note in outputs["findings"])
        )


class TestExpectation(unittest.TestCase):
    def test_vulnerability_expectation_by_default_and_no_manual(self):
        fields = TlsPqcContracts.build_fields()
        expectations = [f for f in fields if f.key == "expectations"][0]
        available = expectations.availableExpectations
        self.assertEqual(
            [e.expectation_type for e in available], [ExpectationType.vulnerability]
        )
        self.assertEqual(expectations.predefinedExpectations, available)
        self.assertTrue(available[0].expectation_is_predefined)

    def test_description_matches_the_emitted_output_types(self):
        # Key-floor and CA notes are the Text output "findings" and the weak
        # certificates the Weakness output "weaknesses" (medium): the
        # description says so and never calls the notes medium findings.
        fields = TlsPqcContracts.build_fields()
        expectations = [f for f in fields if f.key == "expectations"][0]
        description = expectations.availableExpectations[0].expectation_description
        self.assertNotIn("medium findings", description)
        self.assertIn("migration notes (text, no severity)", description)
        self.assertIn("medium weaknesses", description)
        self.assertIn("Neither fails it", description)


class TestContracts(unittest.TestCase):
    def test_one_contract(self):
        contracts = TlsPqcContracts.build_contract()
        self.assertEqual(len(contracts), 1)
