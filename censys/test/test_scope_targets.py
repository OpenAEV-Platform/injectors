"""Censys domain discovery fed by the scenario targets.

A chained scenario sets the seed domain in its scope and gives it to the step
through the standard manual ``targets`` field, or switches the step to assets
when the domain matched an endpoint. The ``domain`` field stays optional and
wins when it is set, so an inject saved before the target selector existed runs
as before.
"""

import json
import os
from unittest import TestCase
from unittest.mock import MagicMock, mock_open, patch

import censys_injector.openaev_censys as mod
from censys_injector.client.censys_client import CensysClient
from censys_injector.contracts_censys import DOMAIN_DISCOVERY_CONTRACT, CensysContracts
from censys_injector.discovery import seed_domains
from censys_injector.openaev_censys import run_domain_discovery


def make_injector():
    env = {
        "OPENAEV_URL": "http://localhost:3001",
        "OPENAEV_TOKEN": "token",
        "INJECTOR_ID": "censys--test",
        "CENSYS_API_TOKEN": "token",
    }
    with patch.dict(os.environ, env, clear=False), patch.object(
        mod, "OpenAEVInjectorHelper"
    ), patch.object(mod, "OpenAEVConfigHelper"), patch.object(
        mod, "intercept_dump_argument"
    ), patch.object(
        mod, "open", mock_open(read_data=b"icon"), create=True
    ):
        injector = mod.OpenAEVCensys()
    injector.helper = MagicMock()
    return injector


def _data(contract_id, content):
    return {
        "injection": {
            "inject_id": "i1",
            "inject_injector_contract": {"injector_contract_id": contract_id},
            "inject_content": content,
        }
    }


HITS = [
    {"ip": "1.2.3.4", "dns": {"names": ["www.example.com"]}},
    {"ip": "5.6.7.8", "dns": {"names": ["www.filigran.io"]}},
]


def client(hits=None):
    censys = MagicMock(spec=CensysClient)
    censys.platform = True
    censys.search_host_hits.return_value = hits if hits is not None else HITS
    return censys


def searched_query(censys):
    return censys.search_host_hits.call_args.args[0]


class DomainDiscoveryContractTest(TestCase):
    def fields(self):
        contracts = {c["contract_id"]: c for c in CensysContracts.build_contract()}
        content = json.loads(contracts[DOMAIN_DISCOVERY_CONTRACT]["contract_content"])
        return {f["key"]: f for f in content["fields"]}

    def test_contract_is_targetable(self):
        fields = self.fields()
        selector = fields["target_selector"]
        self.assertEqual(selector["type"], "select")
        self.assertEqual(set(selector["choices"]), {"manual", "assets", "asset-groups"})
        self.assertEqual(selector["defaultValue"], ["manual"])
        # Not mandatory: an inject saved with only a domain stays ready.
        self.assertFalse(selector["mandatory"])
        targets = fields["targets"]
        self.assertEqual(targets["type"], "text")
        self.assertFalse(targets["mandatory"])
        self.assertEqual(targets["mandatoryConditionFields"], [])
        self.assertEqual(
            targets["visibleConditionValues"], {"target_selector": "manual"}
        )
        self.assertEqual(fields["assets"]["type"], "asset")
        self.assertEqual(fields["asset_groups"]["type"], "asset-group")

    def test_domain_is_optional_always_shown_and_typed(self):
        domain = self.fields()["domain"]
        self.assertEqual(domain["argumentType"], "domain")
        self.assertFalse(domain["mandatory"])
        self.assertEqual(domain["mandatoryConditionFields"], [])
        self.assertEqual(domain["visibleConditionFields"], [])


class SeedDomainsTest(TestCase):
    def test_domain_only_runs_as_before(self):
        # An inject saved before the target selector existed.
        self.assertEqual(seed_domains({"domain": "example.com"}), (["example.com"], []))

    def test_domain_wins_over_targets_and_assets(self):
        content = {
            "domain": "example.com",
            "target_selector": "assets",
            "targets": "filigran.io",
        }
        assets = [{"asset_id": "a1", "asset_hostname": "www.filigran.io"}]
        self.assertEqual(seed_domains(content, assets), (["example.com"], []))

    def test_empty_domain_takes_manual_targets(self):
        content = {"domain": "", "target_selector": "manual", "targets": "filigran.io"}
        self.assertEqual(seed_domains(content), (["filigran.io"], []))

    def test_no_selector_takes_manual_targets(self):
        self.assertEqual(
            seed_domains({"targets": "filigran.io"}), (["filigran.io"], [])
        )

    def test_selector_as_a_one_element_list(self):
        content = {"target_selector": ["manual"], "targets": "filigran.io"}
        self.assertEqual(seed_domains(content), (["filigran.io"], []))

    def test_ip_targets_are_skipped(self):
        content = {
            "target_selector": "manual",
            "targets": "filigran.io, 1.2.3.4, 2001:db8::1",
        }
        domains, skipped = seed_domains(content)
        self.assertEqual(domains, ["filigran.io"])
        self.assertEqual(skipped, ["1.2.3.4 (IP address)", "2001:db8::1 (IP address)"])

    def test_invalid_manual_target_is_skipped(self):
        domains, skipped = seed_domains(
            {"target_selector": "manual", "targets": "example.com,WIN-SRV01"}
        )
        self.assertEqual(domains, ["example.com"])
        self.assertEqual(skipped, ["WIN-SRV01 (not a domain name)"])

    def test_assets_mode_takes_asset_host_names(self):
        content = {"target_selector": "assets", "targets": "5.6.7.8"}
        assets = [
            {"asset_id": "a1", "asset_hostname": "WWW.Filigran.io."},
            {"asset_id": "a2", "asset_name": "dc01", "asset_hostname": None},
            {"asset_id": "a3", "asset_hostname": "WIN-SRV01"},
            {"asset_id": "a4", "asset_hostname": "10.0.0.1"},
        ]
        domains, skipped = seed_domains(content, assets)
        self.assertEqual(domains, ["www.filigran.io"])
        self.assertEqual(
            skipped,
            [
                "asset dc01 (no host name)",
                "win-srv01 (not a domain name)",
                "10.0.0.1 (IP address)",
            ],
        )

    def test_both_empty_raises_a_clear_error(self):
        for content in ({}, {"domain": "", "target_selector": "manual", "targets": ""}):
            with self.assertRaises(ValueError) as error:
                seed_domains(content)
            self.assertIn("seed domain is required", str(error.exception))


class RunDomainDiscoveryFromTargetsTest(TestCase):
    def test_manual_target_is_searched_and_scopes_the_hosts(self):
        censys = client()
        result = run_domain_discovery(
            censys,
            {
                "target_selector": "manual",
                "targets": "filigran.io",
                "auto_create_assets": True,
            },
        )
        self.assertTrue(result.success)
        self.assertIn('"filigran.io"', searched_query(censys))
        self.assertNotIn("1.2.3.4", searched_query(censys))
        # The scope guard uses the domain searched: example.com is out of scope.
        self.assertEqual(
            [a["name"] for a in result.outputs["found_assets"]], ["www.filigran.io"]
        )
        self.assertEqual(result.outputs["out_of_scope"], ["1.2.3.4 (www.example.com)"])
        self.assertIn("filigran.io", result.message)

    def test_ip_only_targets_search_nothing(self):
        censys = client()
        logger = MagicMock()
        result = run_domain_discovery(
            censys, {"target_selector": "manual", "targets": "1.2.3.4"}, logger=logger
        )
        self.assertTrue(result.success)
        censys.search_host_hits.assert_not_called()
        self.assertEqual(result.outputs, {})
        self.assertIn("no domain to search", result.message)
        self.assertIn("1.2.3.4 (IP address)", result.message)
        logger.info.assert_called_once()

    def test_mixed_targets_report_the_skipped_ip(self):
        censys = client()
        result = run_domain_discovery(
            censys, {"target_selector": "manual", "targets": "filigran.io,1.2.3.4"}
        )
        self.assertIn("skipped target(s): 1.2.3.4 (IP address)", result.message)
        self.assertNotIn('"1.2.3.4"', searched_query(censys))

    def test_assets_mode_searches_the_asset_host_name(self):
        censys = client()
        result = run_domain_discovery(
            censys,
            {
                "target_selector": "assets",
                "targets": "5.6.7.8",
                "auto_create_assets": True,
            },
            assets=[{"asset_id": "a1", "asset_hostname": "www.filigran.io"}],
        )
        self.assertIn('"www.filigran.io"', searched_query(censys))
        self.assertEqual(
            [a["name"] for a in result.outputs["found_assets"]], ["www.filigran.io"]
        )


class ProcessMessageScopeTargetsTest(TestCase):
    def _callback(self, injector):
        return injector.helper.api.inject.execution_callback.call_args.kwargs["data"]

    def test_engine_asset_form_uses_the_message_assets(self):
        injector = make_injector()
        injector.client = client()
        data = _data(
            DOMAIN_DISCOVERY_CONTRACT,
            {
                "target_selector": "assets",
                "targets": "5.6.7.8",
                "auto_create_assets": True,
            },
        )
        data["assets"] = [
            {
                "asset_id": "a1",
                "asset_hostname": "www.filigran.io",
                "asset_ips": ["5.6.7.8"],
                "asset_seen_ip": "5.6.7.8",
            }
        ]
        injector.process_message(data)
        callback = self._callback(injector)
        self.assertEqual(callback["execution_status"], "SUCCESS")
        self.assertIn('"www.filigran.io"', searched_query(injector.client))

    def test_engine_manual_form_with_empty_domain(self):
        injector = make_injector()
        injector.client = client()
        injector.process_message(
            _data(
                DOMAIN_DISCOVERY_CONTRACT,
                {"domain": "", "target_selector": "manual", "targets": "filigran.io"},
            )
        )
        self.assertEqual(self._callback(injector)["execution_status"], "SUCCESS")
        self.assertIn('"filigran.io"', searched_query(injector.client))

    def test_no_domain_and_no_target_reports_error(self):
        injector = make_injector()
        injector.client = client()
        injector.process_message(
            _data(
                DOMAIN_DISCOVERY_CONTRACT, {"domain": "", "target_selector": "manual"}
            )
        )
        callback = self._callback(injector)
        self.assertEqual(callback["execution_status"], "ERROR")
        self.assertIn("seed domain is required", callback["execution_message"])
        injector.client.search_host_hits.assert_not_called()
