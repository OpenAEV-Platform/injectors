from typing import TYPE_CHECKING

from pyoaev.contracts import ContractBuilder
from pyoaev.contracts.contract_config import (
    Contract,
    ContractConfig,
    ContractElement,
    ContractOutputElement,
    ContractText,
    SupportedLanguage,
)
from pyoaev.security_domain.types import SecurityDomains

from shodan.contracts.finding_outputs import ipv4_output, ports_scan_output

if TYPE_CHECKING:
    from shodan.contracts.shodan_contracts import TargetSelectorField

# The standard manual targets field (InjectorKey.TARGETS_KEY): the field a
# chained scenario fills from its scope.
TARGETS_KEY = "targets"


class DomainDiscovery:

    @staticmethod
    def output_trace_config():
        return {
            "header": {
                "title": "SHODAN - DOMAIN DISCOVERY",
                "subtitle": None,
            },
            "sections_config": {
                "header": {
                    "icon": "CONFIG",
                    "title": "[CONFIG] Summary of all configurations used for the contract.",
                },
                "keys_list_to_string": ["hostnames", "targets"],
                "keys_to_exclude": [
                    "expectations",
                    "selector_key",
                    "asset_ids",
                    "ips",
                    "seen_ips",
                    "assets",
                ],
            },
            "sections_info": {
                "header": {
                    "icon": "INFO",
                    "title": "[INFO] The Shodan information for the remaining credits and the user's plan.",
                },
                "keys_list_to_string": [],
                "keys_to_exclude": [],
            },
            "sections_external_api": {
                "header": {
                    "icon": "API",
                    "title": "[SHODAN] Call API completed",
                },
                "call_success": {
                    "icon": "SUCCESS",
                    "title": "Call Success",
                    "count_at_path": "matches",
                },
                "call_failed": {
                    "icon": "FAILED",
                    "title": "Call Failed",
                },
            },
            "tables": [
                {
                    "header": {
                        "icon": "SEARCH",
                        "title": None,
                    },
                    "config": {
                        "search_entity": None,
                        "columns": [
                            {
                                "title": "Hostnames",
                                "path": "matches.hostnames",
                            },
                            {
                                "title": "IP",
                                "path": "matches.ip_str",
                            },
                            {
                                "title": "Port",
                                "path": "matches.port",
                            },
                            {
                                "title": "Vulnerabilities (score)",
                                "path": "matches.vulns.*",
                                "use_key": True,
                                "extra": "matches.vulns.*.cvss",
                            },
                        ],
                    },
                }
            ],
            "options": {
                # "split_output": False,
                "show_header": {
                    "is_active": True,
                    "show_subtitle": True,
                },
                "show_sections": {
                    "is_active": True,
                    "sec_config": True,
                    "sec_info": True,
                    "sec_external_api": True,
                },
                "show_tables": {
                    "is_active": True,
                    "show_lines": True,
                    "max_display_by_cell": 10,
                    "show_index": {
                        "is_active": False,
                        "index_start": 1,
                    },
                },
                "show_separator": {
                    "is_active": False,
                },
                "show_json": {
                    "is_active": False,
                    "indent": 2,
                    "sort_keys": False,
                },
            },
        }

    @classmethod
    def _build_conditions(
        cls,
        source_selector: str,
        target_selector: list[str],
        mandatory: bool = True,
        visible: bool = True,
    ):
        conditions = {}
        if mandatory:
            conditions |= dict(
                mandatoryConditionFields=[source_selector],
                mandatoryConditionValues={source_selector: target_selector},
            )
        if visible:
            conditions |= dict(
                visibleConditionFields=[source_selector],
                visibleConditionValues={source_selector: target_selector},
            )
        return conditions

    @classmethod
    def contract_with_specific_fields(
        cls,
        base_fields: list[ContractElement],
        source_selector_key: str,
        target_selector_field: type["TargetSelectorField"],
    ) -> list[ContractElement]:

        manual_target_selector = [target_selector_field.MANUAL.key]

        # In manual mode the domains queried are the hostname field when it is
        # set, else the domains of the standard manual targets field. That
        # field (key "targets") is what a chained scenario fills from its scope:
        # with it the contract is targetable, and the hostname stays optional so
        # the seed domain can be set once, in the scope.
        specific_fields = [
            ContractText(
                key="hostname",
                label="Hostname (empty: the domains below)",
                **cls._build_conditions(
                    source_selector=source_selector_key,
                    target_selector=manual_target_selector,
                    mandatory=False,
                ),
            ),
            ContractText(
                key=TARGETS_KEY,
                label=(
                    "Domains, comma-separated (empty: taken from the targets "
                    "the scenario gives; IP addresses are ignored)"
                ),
                **cls._build_conditions(
                    source_selector=source_selector_key,
                    target_selector=manual_target_selector,
                    mandatory=False,
                ),
            ),
            ContractText(
                key="organization",
                label="Organization",
                **cls._build_conditions(
                    source_selector=source_selector_key,
                    target_selector=manual_target_selector,
                    mandatory=False,
                ),
            ),
        ]

        contract_fields = (
            ContractBuilder().add_fields(base_fields + specific_fields).build_fields()
        )
        return contract_fields

    @staticmethod
    def contract_with_specific_outputs(
        base_outputs: list[ContractOutputElement],
    ) -> list[ContractOutputElement]:
        specific_outputs = [ipv4_output(), ports_scan_output()]
        contract_outputs = (
            ContractBuilder()
            .add_outputs(base_outputs + specific_outputs)
            .build_outputs()
        )
        return contract_outputs

    @staticmethod
    def contract(
        contract_id: str,
        contract_config: ContractConfig,
        contract_with_specific_fields: list[ContractElement],
        contract_with_specific_outputs: list[ContractOutputElement],
    ) -> Contract:
        return Contract(
            contract_id=contract_id,
            config=contract_config,
            label={
                SupportedLanguage.en: "Shodan - Domain discovery",
                SupportedLanguage.fr: "Shodan - Découverte de domaine",
            },
            fields=contract_with_specific_fields,
            outputs=contract_with_specific_outputs,
            manual=False,
            domains=[SecurityDomains.NETWORK.value],
            contract_attack_patterns_external_ids=["T1596.005"],
        )
