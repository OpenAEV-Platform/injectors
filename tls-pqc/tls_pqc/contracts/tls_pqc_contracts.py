from typing import List

from pyoaev.contracts import ContractBuilder
from pyoaev.contracts.contract_config import (
    Contract,
    ContractAsset,
    ContractAssetGroup,
    ContractCardinality,
    ContractConfig,
    ContractElement,
    ContractExpectations,
    ContractOutputElement,
    ContractOutputType,
    ContractSelect,
    ContractText,
    Expectation,
    ExpectationType,
    SupportedLanguage,
    prepare_contracts,
)
from pyoaev.security_domain.types import SecurityDomains
from tls_pqc.contracts.tls_pqc_constants import (
    ACTION_OUTPUT_FIELD,
    CONFIRMED_HOSTS_KEY,
    DEFAULT_PORTS,
    FINDINGS_FIELD,
    OUTPUT_LABELS,
    PORTS_KEY,
    PQC_READY_FIELD,
    PROBE_TIMEOUT_KEY,
    SCOPE_DOMAINS_KEY,
    TLS_PQC_CHECK_CONTRACT,
    TYPE,
)

from injector_common.constants import (
    TARGET_PROPERTY_SELECTOR_KEY,
    TARGET_SELECTOR_KEY,
    TARGETS_KEY,
)
from injector_common.targets import TargetProperty, target_property_choices_dict


class TlsPqcContracts:

    @staticmethod
    def build_fields() -> List[ContractElement]:
        target_selector = ContractSelect(
            key=TARGET_SELECTOR_KEY,
            label="Type of targets",
            defaultValue=["asset-groups"],
            mandatory=True,
            choices={
                "assets": "Assets",
                "manual": "Manual",
                "asset-groups": "Asset groups",
            },
        )
        targets_assets = ContractAsset(
            cardinality=ContractCardinality.Multiple,
            label="Targeted assets",
            mandatory=False,
            mandatoryConditionFields=[target_selector.key],
            mandatoryConditionValues={target_selector.key: "assets"},
            visibleConditionFields=[target_selector.key],
            visibleConditionValues={target_selector.key: "assets"},
        )
        target_asset_groups = ContractAssetGroup(
            cardinality=ContractCardinality.Multiple,
            label="Targeted asset groups",
            mandatory=False,
            mandatoryConditionFields=[target_selector.key],
            mandatoryConditionValues={target_selector.key: "asset-groups"},
            visibleConditionFields=[target_selector.key],
            visibleConditionValues={target_selector.key: "asset-groups"},
        )
        target_property_selector = ContractSelect(
            key=TARGET_PROPERTY_SELECTOR_KEY,
            label="Targeted assets property",
            defaultValue=[TargetProperty.AUTOMATIC.name.lower()],
            mandatory=False,
            choices=target_property_choices_dict,
            mandatoryConditionFields=[target_selector.key],
            mandatoryConditionValues={target_selector.key: ["assets", "asset-groups"]},
            visibleConditionFields=[target_selector.key],
            visibleConditionValues={target_selector.key: ["assets", "asset-groups"]},
        )
        targets_manual = ContractText(
            key=TARGETS_KEY,
            label=(
                "Manual targets (comma-separated: host, host:port or "
                "https://host[:port])"
            ),
            mandatory=False,
            mandatoryConditionFields=[target_selector.key],
            mandatoryConditionValues={target_selector.key: "manual"},
            visibleConditionFields=[target_selector.key],
            visibleConditionValues={target_selector.key: "manual"},
        )
        ports = ContractText(
            key=PORTS_KEY,
            label="TLS ports to check (comma-separated)",
            defaultValue=DEFAULT_PORTS,
            mandatory=False,
        )
        probe_timeout = ContractText(
            key=PROBE_TIMEOUT_KEY,
            label="Timeout per handshake in seconds (empty: deployment default)",
            mandatory=False,
        )
        scope_domains = ContractText(
            key=SCOPE_DOMAINS_KEY,
            label=(
                "Scope domains, comma-separated (empty: no scope guard). Only "
                "these domains and their subdomains are probed"
            ),
            mandatory=False,
        )
        confirmed_hosts = ContractText(
            key=CONFIRMED_HOSTS_KEY,
            label=(
                "Out-of-scope hosts confirmed for probing, comma-separated "
                "(host names or IPs)"
            ),
            mandatory=False,
        )
        expectations = ContractExpectations(
            key="expectations",
            label="Expectations",
            mandatory=False,
            cardinality=ContractCardinality.Multiple,
            availableExpectations=[
                Expectation(
                    expectation_type=ExpectationType.manual,
                    expectation_name="Post-quantum ready",
                    expectation_description=(
                        "Every endpoint negotiates the hybrid key exchange "
                        "X25519MLKEM768, accepts no protocol older than TLS 1.2 "
                        "and sends no CA certificate on an ECDSA P-256 key."
                    ),
                    expectation_score=100,
                    expectation_expectation_group=False,
                ),
            ],
        )
        return [
            target_selector,
            targets_assets,
            target_asset_groups,
            target_property_selector,
            targets_manual,
            ports,
            probe_timeout,
            scope_domains,
            confirmed_hosts,
            expectations,
        ]

    @staticmethod
    def build_outputs():
        # Vulnerability entries carry asset_id: OpenAEV attaches each finding
        # to its target asset (one finding per asset and finding line).
        findings = ContractOutputElement(
            type=ContractOutputType.Vulnerability,
            field=FINDINGS_FIELD,
            isMultiple=True,
            isFindingCompatible=True,
            labels=OUTPUT_LABELS,
        )
        pqc_ready = ContractOutputElement(
            type=ContractOutputType.Text,
            field=PQC_READY_FIELD,
            isMultiple=True,
            isFindingCompatible=False,
            labels=OUTPUT_LABELS,
        )
        action_output = ContractOutputElement(
            type=ContractOutputType.ActionOutput,
            field=ACTION_OUTPUT_FIELD,
            isMultiple=False,
            isFindingCompatible=False,
            labels=OUTPUT_LABELS,
        )
        return (
            ContractBuilder()
            .add_outputs([findings, pqc_ready, action_output])
            .build_outputs()
        )

    @staticmethod
    def build_contract():
        contract_config = ContractConfig(
            type=TYPE,
            label={
                SupportedLanguage.en: "TLS and post-quantum readiness",
                SupportedLanguage.fr: "TLS et préparation post-quantique",
            },
            color_dark="#5e35b1",
            color_light="#5e35b1",
            expose=True,
        )
        check_contract = Contract(
            contract_id=TLS_PQC_CHECK_CONTRACT,
            config=contract_config,
            label={
                SupportedLanguage.en: "TLS and post-quantum readiness check",
                SupportedLanguage.fr: "Contrôle TLS et préparation post-quantique",
            },
            fields=ContractBuilder()
            .add_fields(TlsPqcContracts.build_fields())
            .build_fields(),
            outputs=TlsPqcContracts.build_outputs(),
            manual=False,
            domains=[SecurityDomains.NETWORK.value],
            # T1595: Active Scanning (TLS handshakes against the endpoints).
            contract_attack_patterns_external_ids=["T1595"],
        )
        return prepare_contracts([check_contract])
