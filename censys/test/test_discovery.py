import json
from unittest import TestCase
from unittest.mock import MagicMock

import requests
from censys_injector.client.censys_client import CensysClient
from censys_injector.contracts_censys import (
    CERT_SEARCH_CONTRACT,
    DOMAIN_DISCOVERY_CONTRACT,
    HOST_SEARCH_CONTRACT,
    CensysContracts,
)
from censys_injector.discovery import (
    IN_SCOPE_TAG,
    SOURCE_TAG,
    TO_CONFIRM_TAG,
    build_query,
    certificate_entries,
    discover,
    host_names,
)
from censys_injector.openaev_censys import is_checked, run_domain_discovery


def tls_service(port, names, fp="fp1", key=("RSA", 2048), sig="SHA256-RSA"):
    algorithm, size = key
    public_key = {"key_algorithm": algorithm}
    public_key["rsa" if algorithm == "RSA" else "ecdsa"] = {"length": size}
    return {
        "port": port,
        "certificate": fp,
        "tls": {
            "version_selected": "TLSv1_3",
            "certificates": {
                "leaf_data": {
                    "names": names,
                    "subject": {"common_name": [names[0]]},
                    "issuer_dn": "C=US, O=Let's Encrypt, CN=R11",
                    "public_key": public_key,
                    "signature": {"signature_algorithm": {"name": sig}},
                }
            },
        },
    }


HITS = [
    {
        "ip": "1.2.3.4",
        "dns": {"names": ["www.example.com"]},
        "services": [tls_service(443, ["www.example.com", "example.com"])],
    },
    {
        "ip": "1.2.3.5",
        "dns": {"reverse_dns": {"names": ["api.EXAMPLE.com."]}},
        "services": [{"port": 8443}],
    },
    {
        # A shared host whose names are all outside the seed domain.
        "ip": "9.9.9.9",
        "dns": {"names": ["cdn.other.net"]},
        "services": [tls_service(443, ["*.other.net"], fp="fp2")],
    },
    {
        # A look-alike domain is out of scope.
        "ip": "8.8.8.8",
        "dns": {"names": ["example.com.evil.io", "notexample.com"]},
        "services": [],
    },
]


class ContractTest(TestCase):
    def test_existing_contracts_kept_and_discovery_added(self):
        contracts = {c["contract_id"]: c for c in CensysContracts.build_contract()}
        self.assertEqual(
            set(contracts),
            {HOST_SEARCH_CONTRACT, CERT_SEARCH_CONTRACT, DOMAIN_DISCOVERY_CONTRACT},
        )
        content = json.loads(contracts[DOMAIN_DISCOVERY_CONTRACT]["contract_content"])
        fields = {f["key"]: f for f in content["fields"]}
        self.assertTrue(fields["domain"]["mandatory"])
        # Off by default: nothing is created unless the user ticks the box.
        self.assertFalse(fields["auto_create_assets"]["defaultValue"])
        self.assertFalse(fields["create_out_of_scope_assets"]["defaultValue"])
        outputs = {o["field"]: o for o in content["outputs"]}
        self.assertEqual(outputs["found_assets"]["type"], "asset")
        self.assertTrue(outputs["found_assets"]["isMultiple"])
        self.assertIn("certificates", outputs)
        self.assertIn("out_of_scope", outputs)

    def test_host_contract_unchanged(self):
        contracts = {c["contract_id"]: c for c in CensysContracts.build_contract()}
        content = json.loads(contracts[HOST_SEARCH_CONTRACT]["contract_content"])
        self.assertEqual(
            [f["key"] for f in content["fields"]], ["query", "expectations"]
        )
        self.assertEqual(
            [o["field"] for o in content["outputs"]],
            ["hosts", "ports", "tls_posture", "exposures", "tls_findings"],
        )


class DiscoveryTest(TestCase):
    def test_query_covers_dns_and_certificate_names(self):
        query = build_query(["example.com"], 'Example "Inc"')
        self.assertIn('dns.names: "example.com"', query)
        self.assertIn('services.tls.certificates.leaf_data.names: "example.com"', query)
        self.assertIn(
            'services.tls.certificates.leaf_data.subject.organization: "Example Inc"',
            query,
        )

    def test_host_names_normalized(self):
        self.assertEqual(
            host_names(HITS[1]),
            ["api.example.com"],
        )
        self.assertEqual(host_names(HITS[2]), ["cdn.other.net", "other.net"])

    def test_host_names_drop_names_that_are_not_host_names(self):
        hit = {
            "ip": "203.0.113.9",
            "dns": {"names": ["vpn.example.de"], "reverse_dns": {"names": ["a b"]}},
            "services": [
                {
                    "tls": {
                        "certificates": {
                            "leaf_data": {
                                "names": ["red_server", "*.example.de"],
                                "subject": {"common_name": ["tc_appserver"]},
                            }
                        }
                    }
                }
            ],
        }
        self.assertEqual(host_names(hit), ["vpn.example.de", "example.de"])
        outputs, _ = discover([hit], ["example.com"], True)
        self.assertCountEqual(
            [a["extended_attributes"]["hostname"] for a in outputs["found_assets"]],
            ["vpn.example.de", "example.de"],
        )

    def test_certificate_fields_kept(self):
        entry = certificate_entries(HITS[0])[0]
        self.assertEqual(entry["fingerprint_sha256"], "fp1")
        self.assertEqual(entry["signature_algorithm"], "SHA256-RSA")
        self.assertEqual(entry["key_algorithm"], "RSA")
        self.assertEqual(entry["key_size"], 2048)
        self.assertEqual(entry["issuer"], "C=US, O=Let's Encrypt, CN=R11")
        self.assertEqual(entry["tls_version"], "TLSv1_3")

    def test_scope_split(self):
        outputs, names = discover(HITS, ["example.com"])
        self.assertEqual(names, ["api.example.com", "example.com", "www.example.com"])
        self.assertEqual(outputs["hosts"], ["1.2.3.4", "1.2.3.5"])
        self.assertEqual(outputs["ports"], [443, 8443])
        self.assertEqual(
            [a["name"] for a in outputs["found_assets"]],
            ["api.example.com", "example.com", "www.example.com"],
        )
        asset = outputs["found_assets"][2]
        self.assertEqual(asset["type"], "Endpoint")
        self.assertEqual(asset["tags"], [SOURCE_TAG, IN_SCOPE_TAG])
        self.assertEqual(asset["extended_attributes"]["ip_addresses"], ["1.2.3.4"])
        # AssetOutputProcessor requires these to create an endpoint.
        self.assertIn("external_reference", asset)
        self.assertEqual(asset["extended_attributes"]["platform"], "Unknown")
        self.assertEqual(asset["extended_attributes"]["arch"], "Unknown")
        self.assertEqual(
            outputs["out_of_scope"],
            [
                "9.9.9.9 (cdn.other.net, other.net)",
                "8.8.8.8 (example.com.evil.io, notexample.com)",
            ],
        )
        self.assertTrue(outputs["certificates"][0].startswith("1.2.3.4:443 sha256 fp1"))
        self.assertIn("key RSA 2048", outputs["certificates"][0])

    def test_out_of_scope_assets_only_on_request_and_tagged(self):
        outputs, _ = discover(HITS, ["example.com"], create_out_of_scope=True)
        to_confirm = [a for a in outputs["found_assets"] if TO_CONFIRM_TAG in a["tags"]]
        self.assertEqual(
            sorted(a["name"] for a in to_confirm),
            ["cdn.other.net", "example.com.evil.io", "notexample.com", "other.net"],
        )
        self.assertFalse(any(IN_SCOPE_TAG in a["tags"] for a in to_confirm))


class RunDomainDiscoveryTest(TestCase):
    def client(self, hits=None, error=None):
        client = MagicMock(spec=CensysClient)
        if error:
            client.search_host_hits.side_effect = error
        else:
            client.search_host_hits.return_value = hits or []
        return client

    def test_auto_create_off_sends_no_asset(self):
        result = run_domain_discovery(self.client(HITS), {"domain": "example.com"})
        self.assertTrue(result.success)
        self.assertNotIn("found_assets", result.outputs)
        self.assertIn("no asset created", result.message)

    def test_auto_create_on_sends_in_scope_assets_only(self):
        result = run_domain_discovery(
            self.client(HITS),
            {"domain": "example.com", "auto_create_assets": True},
        )
        self.assertEqual(len(result.outputs["found_assets"]), 3)
        self.assertIn("out-of-scope hosts not created", result.message)

    def test_out_of_scope_box_needs_auto_create(self):
        result = run_domain_discovery(
            self.client(HITS),
            {"domain": "example.com", "create_out_of_scope_assets": True},
        )
        self.assertNotIn("found_assets", result.outputs)

    def test_invalid_domain_raises(self):
        with self.assertRaises(ValueError):
            run_domain_discovery(self.client(), {"domain": "not a/domain"})

    def test_api_error_is_a_failed_result(self):
        result = run_domain_discovery(
            self.client(error=requests.HTTPError("403")), {"domain": "example.com"}
        )
        self.assertFalse(result.success)
        self.assertIn("domain discovery failed", result.message)

    def test_checkbox_values(self):
        self.assertTrue(is_checked(True))
        self.assertTrue(is_checked("true"))
        self.assertFalse(is_checked(""))
        self.assertFalse(is_checked("false"))
        self.assertFalse(is_checked(None))
