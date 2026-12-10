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
    EXPOSURES_FIELD,
    FINDINGS_FIELD,
    OUTPUT_LABELS,
    PORTS_KEY,
    PQC_READY_FIELD,
    PROBE_TIMEOUT_KEY,
    SCOPE_DOMAINS_KEY,
    SECURITY_PLATFORM_TYPE,
    TLS_PQC_CHECK_CONTRACT,
    TYPE,
    WEAKNESSES_FIELD,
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
        # A weak TLS posture is a vulnerability proven by a probe: one
        # VULNERABILITY expectation per target, selected by default, scored by
        # the injector's exposures output (success = not vulnerable).
        expectation_items = [
            Expectation(
                expectation_type=ExpectationType.vulnerability,
                expectation_name="Post-quantum ready",
                expectation_description=(
                    "Not vulnerable when every endpoint of the target "
                    "negotiates the hybrid key exchange X25519MLKEM768 and "
                    "accepts no protocol older than TLS 1.2. Key-floor and CA "
                    "findings (keys below RSA 3072, CA on ECDSA P-256) are "
                    "migration notes (text, no severity); certificates weak "
                    "today (expired, SHA-1 or MD5 signature, RSA below 2048, "
                    "EC below 256) are medium weaknesses. Neither fails it."
                ),
                expectation_score=100,
                expectation_expectation_group=False,
                expectation_is_predefined=True,
                # The injector declares itself a VULNERABILITY_SCANNER security
                # platform and scores the result: focus the verdict on that
                # type. A plain string: pyoaev's SecurityPlatformType has no
                # vulnerability scanner member yet.
                expectation_expected_security_platform_types=[SECURITY_PLATFORM_TYPE],
            ),
        ]
        expectations = ContractExpectations(
            key="expectations",
            label="Expectations",
            mandatory=False,
            cardinality=ContractCardinality.Multiple,
            availableExpectations=expectation_items,
            predefinedExpectations=expectation_items,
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
        # Migration notes: one Text line each, no severity, never a failure.
        findings = ContractOutputElement(
            type=ContractOutputType.Text,
            field=FINDINGS_FIELD,
            isMultiple=True,
            isFindingCompatible=True,
            labels=OUTPUT_LABELS,
        )
        # Certificates weak today: Weakness items carrying asset_id, so OpenAEV
        # attaches each finding to its target asset; medium, never a failure.
        weaknesses = ContractOutputElement(
            type=ContractOutputType.Weakness,
            field=WEAKNESSES_FIELD,
            isMultiple=True,
            isFindingCompatible=True,
            labels=OUTPUT_LABELS,
        )
        # Exposures (classical-only key exchange, protocol older than TLS 1.2)
        # as CVE items {id, host, severity, asset_id}: OpenAEV makes them high
        # findings and fails the VULNERABILITY expectation of their asset.
        exposures = ContractOutputElement(
            type=ContractOutputType.CVE,
            field=EXPOSURES_FIELD,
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
            .add_outputs([findings, weaknesses, exposures, pqc_ready, action_output])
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
