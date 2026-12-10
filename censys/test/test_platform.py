"""The Censys Platform API client and the TLS posture, on recorded responses."""

import json
from unittest import TestCase
from unittest.mock import MagicMock, patch

from censys_injector.client.censys_client import PLATFORM_BASE_URL, CensysClient
from censys_injector.configuration.censys_config import CensysConfig
from censys_injector.contracts_censys import (
    DOMAIN_DISCOVERY_CONTRACT,
    HOST_SEARCH_CONTRACT,
    CensysContracts,
)
from censys_injector.discovery import build_query
from censys_injector.openaev_censys import (
    build_client,
    run_domain_discovery,
    run_host_search,
)
from censys_injector.tls_posture import assess, posture

# A Platform API search answer, shaped as /v3/global/search/query returns it.
HYBRID_SERVICE = {
    "port": 443,
    "transport_protocol": "tcp",
    "protocol": "HTTP",
    "tls": {
        "versions": [{"version": "tls_1_2"}, {"version": "tls_1_3"}],
        "key_exchange_group": "X25519MLKEM768",
        "pqc_groups": ["X25519MLKEM768"],
    },
    "cert": {
        "fingerprint_sha256": "aa11",
        "names": ["www.example.com"],
        "parsed": {
            "issuer_dn": "C=US, O=Let's Encrypt, CN=R11",
            "subject": {"common_name": ["www.example.com"]},
            "signature": {"signature_algorithm": {"name": "SHA256-RSA"}},
            "subject_key_info": {
                "key_algorithm": {"name": "RSA"},
                "rsa": {"length": 2048},
            },
        },
    },
}
CLASSICAL_SERVICE = {
    "port": 8443,
    "tls": {
        "versions": [{"version": "tls_1_0"}, {"version": "tls_1_2"}],
        "key_exchange_group": "x25519",
        "pqc_groups": [],
    },
    "cert": {
        "fingerprint_sha256": "bb22",
        "names": ["api.example.com"],
        "parsed": {
            "subject_key_info": {
                "key_algorithm": {"name": "ECDSA"},
                "ecdsa": {"length": 256},
            }
        },
    },
}
PAGE_1 = {
    "result": {
        "total_hits": 3,
        "next_page_token": "P2",
        "hits": [
            {
                "host_v1": {
                    "resource": {
                        "ip": "192.0.2.10",
                        "dns": {"names": ["www.example.com"]},
                        "services": [HYBRID_SERVICE],
                    }
                }
            },
            {
                "host_v1": {
                    "resource": {
                        "ip": "192.0.2.11",
                        "dns": {"names": ["api.example.com"]},
                        "services": [CLASSICAL_SERVICE, {"port": 22}],
                    }
                }
            },
        ],
    }
}
PAGE_2 = {
    "result": {
        "total_hits": 3,
        "next_page_token": "",
        "hits": [
            {
                "host_v1": {
                    "resource": {
                        "ip": "198.51.100.7",
                        "dns": {"names": ["other.test"]},
                        "services": [{"port": 80}],
                    }
                }
            }
        ],
    }
}


def _response(body):
    response = MagicMock()
    response.json.return_value = body
    return response


class PlatformClientTest(TestCase):
    def _client(self, **kwargs):
        return CensysClient(api_token="censys_pat", **kwargs)

    @patch("censys_injector.client.censys_client.requests.post")
    def test_search_posts_with_bearer_and_follows_page_token(self, mock_post):
        mock_post.side_effect = [_response(PAGE_1), _response(PAGE_2)]
        client = self._client(organization_id="org-1")
        result = client.search_hosts("host.services.port: 443")

        self.assertTrue(result.success)
        self.assertEqual(
            result.outputs["hosts"], ["192.0.2.10", "192.0.2.11", "198.51.100.7"]
        )
        self.assertNotIn("ports", result.outputs)
        self.assertIn("4 open service(s)", result.message)
        first = mock_post.call_args_list[0]
        self.assertEqual(first.args[0], f"{PLATFORM_BASE_URL}/v3/global/search/query")
        self.assertEqual(first.kwargs["headers"]["Authorization"], "Bearer censys_pat")
        self.assertEqual(first.kwargs["params"], {"organization_id": "org-1"})
        self.assertEqual(first.kwargs["json"]["query"], "host.services.port: 443")
        self.assertNotIn("page_token", first.kwargs["json"])
        self.assertEqual(mock_post.call_args_list[1].kwargs["json"]["page_token"], "P2")

    @patch("censys_injector.client.censys_client.requests.post")
    def test_host_search_outputs_the_tls_posture(self, mock_post):
        mock_post.side_effect = [_response(PAGE_1), _response(PAGE_2)]
        result = run_host_search(self._client(), "host.services.port: 443")
        self.assertEqual(len(result.outputs["tls_posture"]), 2)
        self.assertEqual(len(result.outputs["exposures"]), 2)
        self.assertEqual(len(result.outputs["tls_findings"]), 1)

    @patch("censys_injector.client.censys_client.requests.post")
    def test_host_search_links_the_findings_to_the_assets_of_the_host(self, mock_post):
        mock_post.side_effect = [_response(PAGE_1), _response(PAGE_2)]
        asked = []

        def lookup(hosts):
            hosts = list(hosts)
            asked.extend(hosts)
            return {"www.example.com": ["asset-www"]}

        result = run_host_search(self._client(), "host.services.port: 443", lookup)
        self.assertIn("www.example.com", asked)
        note = result.outputs["tls_findings"][0]
        self.assertEqual(note["asset_id"], ["asset-www"])
        self.assertIn("leaf key RSA 2048", note["name"])
        self.assertEqual(
            result.outputs["ports_scan"],
            [
                {
                    "host": "192.0.2.10",
                    "port": 443,
                    "service": "http",
                    "observation": "passive",
                    "asset_id": ["asset-www"],
                },
                {
                    "host": "192.0.2.11",
                    "port": 8443,
                    "service": "unknown",
                    "observation": "passive",
                },
                {
                    "host": "192.0.2.11",
                    "port": 22,
                    "service": "unknown",
                    "observation": "passive",
                },
                {
                    "host": "198.51.100.7",
                    "port": 80,
                    "service": "unknown",
                    "observation": "passive",
                },
            ],
        )

    @patch("censys_injector.client.censys_client.requests.post")
    def test_no_organization_sends_no_parameter(self, mock_post):
        mock_post.return_value = _response(PAGE_2)
        self._client().search_hosts("q")
        self.assertEqual(mock_post.call_args.kwargs["params"], {})

    @patch("censys_injector.client.censys_client.requests.post")
    def test_certificate_search_reads_certificate_records(self, mock_post):
        mock_post.return_value = _response(
            {
                "result": {
                    "hits": [
                        {"certificate_v1": {"resource": {"fingerprint_sha256": "cc33"}}}
                    ]
                }
            }
        )
        result = self._client().search_certificates("cert.names: example.com")
        self.assertEqual(result.outputs["certificates"], ["cc33"])

    def test_no_credential_is_refused(self):
        with self.assertRaises(ValueError):
            CensysClient()

    def test_token_wins_over_the_legacy_pair(self):
        client = CensysClient(api_token="t", api_id="id", api_secret="s")
        self.assertTrue(client.platform)
        self.assertEqual(client.base_url, PLATFORM_BASE_URL)

    def test_legacy_pair_is_the_deprecated_fallback(self):
        logger = MagicMock()
        client = CensysClient(api_id="id", api_secret="s", logger=logger)
        self.assertFalse(client.platform)
        self.assertEqual(client.base_url, "https://search.censys.io")
        logger.warning.assert_called_once()


class ConfigTest(TestCase):
    def test_token_only_configuration_builds_a_platform_client(self):
        conf = CensysConfig(api_token="censys_pat", organization_id="org-1")
        client = build_client(conf)
        self.assertTrue(client.platform)
        self.assertEqual(client.organization_id, "org-1")


class TlsPostureTest(TestCase):
    def test_hybrid_kex_with_rsa_2048_is_not_vulnerable_with_a_text_note(self):
        state = posture(HYBRID_SERVICE)
        self.assertEqual(state["key_exchange"], "post-quantum hybrid")
        self.assertEqual(state["versions"], ["TLS 1.2", "TLS 1.3"])
        out = assess(
            [{"ip": "192.0.2.10", "services": [HYBRID_SERVICE]}],
            {"192.0.2.10": "asset-10"},
        )
        self.assertEqual(out["exposures"], [])
        self.assertEqual(
            out["tls_findings"],
            [
                {
                    "name": "192.0.2.10:443: leaf key RSA 2048 below the RSA 3072 "
                    "transition floor",
                    "asset_id": "asset-10",
                    "host": "192.0.2.10",
                }
            ],
        )
        self.assertEqual(
            out["tls_posture"],
            [
                "192.0.2.10:443, TLS 1.2/TLS 1.3, kex X25519MLKEM768 "
                "(post-quantum hybrid), leaf RSA 2048"
            ],
        )

    def test_classical_kex_and_tls_1_0_are_two_high_exposures(self):
        out = assess([{"ip": "192.0.2.11", "services": [CLASSICAL_SERVICE]}])
        self.assertEqual(
            out["exposures"],
            [
                {
                    "id": "TLS-PQC-CLASSICAL-KEY-EXCHANGE",
                    "host": "192.0.2.11:8443",
                    "severity": "high",
                    "asset_id": None,
                },
                {
                    "id": "TLS-PQC-LEGACY-PROTOCOL",
                    "host": "192.0.2.11:8443",
                    "severity": "high",
                    "asset_id": None,
                },
            ],
        )
        self.assertEqual(out["tls_findings"], [])

    def test_unstated_key_exchange_has_no_verdict(self):
        service = {"port": 443, "tls": {"versions": [{"version": "tls_1_3"}]}}
        self.assertEqual(posture(service)["key_exchange"], "unknown")
        self.assertEqual(
            assess([{"ip": "1.2.3.4", "services": [service]}])["exposures"], []
        )

    def test_service_without_tls_is_skipped(self):
        self.assertIsNone(posture({"port": 22}))


class DomainDiscoveryPlatformTest(TestCase):
    def test_platform_query_uses_host_fields(self):
        query = build_query(["example.com"], "Example", platform=True)
        self.assertIn('host.dns.names: "example.com"', query)
        self.assertIn('host.services.cert.names: "example.com"', query)
        self.assertIn(
            'host.services.cert.parsed.subject.organization: "Example"', query
        )

    @patch("censys_injector.client.censys_client.requests.post")
    def test_discovery_with_only_a_token_creates_in_scope_assets_and_tls_posture(
        self, mock_post
    ):
        mock_post.side_effect = [_response(PAGE_1), _response(PAGE_2)]
        client = CensysClient(api_token="censys_pat")
        result = run_domain_discovery(
            client, {"domain": "example.com", "auto_create_assets": True}
        )
        self.assertTrue(result.success)
        names = [a["name"] for a in result.outputs["found_assets"]]
        self.assertEqual(names, ["api.example.com", "www.example.com"])
        self.assertEqual(result.outputs["out_of_scope"], ["198.51.100.7 (other.test)"])
        # The TLS posture covers the in-scope hosts only, one line per port.
        self.assertEqual(len(result.outputs["tls_posture"]), 2)
        self.assertEqual(
            {e["id"] for e in result.outputs["exposures"]},
            {"TLS-PQC-CLASSICAL-KEY-EXCHANGE", "TLS-PQC-LEGACY-PROTOCOL"},
        )
        self.assertTrue(
            any("key RSA 2048" in c for c in result.outputs["certificates"]),
            result.outputs["certificates"],
        )
        self.assertIn("TLS posture of 2 service(s)", result.message)
        json.dumps(result.outputs)  # the callback serializes it


class ContractsPlatformTest(TestCase):
    def test_host_search_and_discovery_output_the_tls_posture(self):
        contracts = {c["contract_id"]: c for c in CensysContracts.build_contract()}
        for contract_id in (HOST_SEARCH_CONTRACT, DOMAIN_DISCOVERY_CONTRACT):
            outputs = json.loads(contracts[contract_id]["contract_content"])["outputs"]
            by_field = {o["field"]: o for o in outputs}
            self.assertEqual(by_field["exposures"]["type"], "cve")
            self.assertTrue(by_field["exposures"]["isFindingCompatible"])
            # The key-size notes are text notes, as on tls-pqc: no TLS output
            # of the Censys contracts is a vulnerability.
            self.assertEqual(by_field["tls_findings"]["type"], "text")
            self.assertTrue(by_field["tls_findings"]["isFindingCompatible"])
            self.assertEqual(by_field["tls_posture"]["type"], "text")
            self.assertNotIn("vulnerability", [o["type"] for o in outputs])

    def test_expectation_calls_the_key_floor_findings_text_notes(self):
        # The key-floor findings are emitted as text (tls_findings above):
        # the "Not vulnerable" description must not call them medium findings.
        checked = 0
        for contract in CensysContracts.build_contract():
            content = contract["contract_content"]
            if "Not vulnerable when no TLS service" not in content:
                continue
            checked += 1
            self.assertNotIn("medium findings", content)
            self.assertIn("migration notes (text, no severity)", content)
            self.assertIn("never fail it", content)
        self.assertGreater(checked, 0)
