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
    ports_scan,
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
        # Optional: empty, the seed domains come from the targets.
        self.assertFalse(fields["domain"]["mandatory"])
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
            ["hosts", "ports_scan", "tls_posture", "exposures", "tls_findings"],
        )

    def test_open_ports_are_ports_scan_never_bare_ports(self):
        for contract in CensysContracts.build_contract():
            content = json.loads(contract["contract_content"])
            types = {o["field"]: o["type"] for o in content["outputs"]}
            self.assertNotIn("ports", types)
            self.assertNotIn("port", types.values())
            if contract["contract_id"] != CERT_SEARCH_CONTRACT:
                self.assertEqual(types["ports_scan"], "portscan")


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
        self.assertNotIn("ports", outputs)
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

    def test_two_hosts_on_22_give_two_findings_each_on_its_asset(self):
        records = [
            {"ip": "192.0.2.1", "services": [{"port": 22, "protocol": "SSH"}]},
            {
                "ip": "192.0.2.2",
                "services": [
                    {"port": 22, "service_name": "SSH"},
                    {"port": 22, "protocol": "SSH"},
                    {"port": "not a port"},
                ],
            },
            {"ip": "not an ip", "services": [{"port": 80}]},
        ]
        findings = ports_scan(records, {"192.0.2.1": ["a1"], "192.0.2.2": ["a2"]})
        self.assertEqual(
            findings,
            [
                {
                    "host": "192.0.2.1",
                    "port": 22,
                    "service": "ssh",
                    "observation": "passive",
                    "asset_id": ["a1"],
                },
                {
                    "host": "192.0.2.2",
                    "port": 22,
                    "service": "ssh",
                    "observation": "passive",
                    "asset_id": ["a2"],
                },
            ],
        )

    def test_ports_scan_without_asset_leaves_asset_id_out(self):
        findings = ports_scan([{"ip": "192.0.2.1", "services": [{"port": 443}]}])
        self.assertEqual(
            findings,
            [
                {
                    "host": "192.0.2.1",
                    "port": 443,
                    "service": "unknown",
                    "observation": "passive",
                }
            ],
        )

    def test_ports_scan_keeps_censys_observation_time(self):
        """A cached service keeps Censys's own scan time, never the inject time."""
        records = [
            {
                "ip": "192.0.2.1",
                "last_updated_at": "2026-11-20T10:00:00Z",
                "services": [
                    {
                        "port": 22,
                        "protocol": "SSH",
                        "scan_time": "2026-11-18T06:30:00Z",
                    },
                    {"port": 80, "protocol": "HTTP"},
                ],
            },
            {"ip": "192.0.2.2", "services": [{"port": 443}]},
        ]
        findings = ports_scan(records)
        self.assertEqual(
            [(f["port"], f.get("observed_at")) for f in findings],
            [
                (22, "2026-11-18T06:30:00Z"),
                (80, "2026-11-20T10:00:00Z"),
                (443, None),
            ],
        )
        self.assertTrue(all(f["observation"] == "passive" for f in findings))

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

    def test_ports_scan_per_in_scope_host_linked_to_its_asset(self):
        hits = HITS + [
            {
                "ip": "1.2.3.6",
                "dns": {"names": ["mail.example.com"]},
                "services": [{"port": 22, "protocol": "SSH"}],
            }
        ]
        lookup = MagicMock(
            return_value={"www.example.com": ["a-www"], "mail.example.com": ["a-mail"]}
        )
        result = run_domain_discovery(
            self.client(hits), {"domain": "example.com"}, lookup
        )
        self.assertEqual(
            result.outputs["ports_scan"],
            [
                {
                    "host": "1.2.3.4",
                    "port": 443,
                    "service": "unknown",
                    "observation": "passive",
                    "asset_id": ["a-www"],
                },
                {
                    "host": "1.2.3.5",
                    "port": 8443,
                    "service": "unknown",
                    "observation": "passive",
                },
                {
                    "host": "1.2.3.6",
                    "port": 22,
                    "service": "ssh",
                    "observation": "passive",
                    "asset_id": ["a-mail"],
                },
            ],
        )
        self.assertNotIn("ports", result.outputs)

    def test_checkbox_values(self):
        self.assertTrue(is_checked(True))
        self.assertTrue(is_checked("true"))
        self.assertFalse(is_checked(""))
        self.assertFalse(is_checked("false"))
        self.assertFalse(is_checked(None))
