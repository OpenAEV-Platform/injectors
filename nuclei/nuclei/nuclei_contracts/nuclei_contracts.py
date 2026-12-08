from pyoaev.contracts import ContractBuilder
from pyoaev.contracts.contract_config import (
    Contract,
    ContractAsset,
    ContractAssetGroup,
    ContractCardinality,
    ContractConfig,
    ContractExpectations,
    ContractOutputElement,
    ContractOutputType,
    ContractSelect,
    ContractText,
    Expectation,
    ExpectationType,
    SecurityPlatformType,
    SupportedLanguage,
    prepare_contracts,
)

from injector_common.constants import (
    TARGET_PROPERTY_SELECTOR_KEY,
    TARGET_SELECTOR_KEY,
    TARGETS_KEY,
)
from injector_common.targets import TargetProperty, target_property_choices_dict
from nuclei.nuclei_contracts.nuclei_constants import CONTRACT_LABELS, TYPE


class NucleiContracts:

    @staticmethod
    def base_contract_config():
        return ContractConfig(
            type=TYPE,
            label={
                SupportedLanguage.en: "Nuclei Scan",
                SupportedLanguage.fr: "Nuclei Scan",
            },
            color_dark="#ff5722",
            color_light="#ff5722",
            expose=True,
        )

    @staticmethod
    def core_contract_fields():
        # -- FIELDS --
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
            label="Manual targets (comma-separated)",
            mandatory=False,
            mandatoryConditionFields=[target_selector.key],
            mandatoryConditionValues={target_selector.key: "manual"},
            visibleConditionFields=[target_selector.key],
            visibleConditionValues={target_selector.key: "manual"},
        )

        expectation_items = [
            Expectation(
                expectation_type=ExpectationType.detection,
                expectation_name="Detection",
                expectation_description="",
                expectation_score=100,
                expectation_expectation_group=False,
                expectation_is_predefined=True,
                expectation_expected_security_platform_types=[
                    SecurityPlatformType.XDR,
                    SecurityPlatformType.SIEM,
                    SecurityPlatformType.NDR,
                ],
            ),
            Expectation(
                expectation_type=ExpectationType.prevention,
                expectation_name="Prevention",
                expectation_description="",
                expectation_score=100,
                expectation_expectation_group=False,
                expectation_is_predefined=True,
                expectation_expected_security_platform_types=[
                    SecurityPlatformType.XDR,
                    SecurityPlatformType.NDR,
                ],
            ),
            Expectation(
                expectation_type=ExpectationType.logging,
                expectation_name="Logging",
                expectation_description="",
                expectation_score=100,
                expectation_expectation_group=False,
                expectation_is_predefined=True,
                expectation_expected_security_platform_types=[
                    SecurityPlatformType.XDR,
                    SecurityPlatformType.SIEM,
                    SecurityPlatformType.NDR,
                ],
            ),
            Expectation(
                expectation_type=ExpectationType.vulnerability,
                expectation_name="Not vulnerable",
                expectation_description="",
                expectation_score=100,
                expectation_expectation_group=False,
                expectation_is_predefined=True,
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
            expectations,
        ]

    @staticmethod
    def scan_timeout_field():
        # Per-inject whole-scan ceiling (seconds). Empty: the deployment value
        # (NUCLEI_SCAN_TIMEOUT), else derived from the platform inject execution
        # threshold. Key mirrored by openaev_nuclei.SCAN_TIMEOUT_FIELD.
        return ContractText(
            key="scan_timeout_seconds",
            label="Scan time limit in seconds (empty: deployment default)",
            mandatory=False,
        )

    @staticmethod
    def core_outputs():
        output_expectation_signatures = ContractOutputElement(
            type=ContractOutputType.ExpectationSignature,
            field="expectation_signatures",
            isMultiple=True,
            isFindingCompatible=True,
            labels=["nuclei"],
        )
        output_vulns = ContractOutputElement(
            type=ContractOutputType.CVE,
            field="cve",
            isMultiple=True,
            isFindingCompatible=True,
            labels=["nuclei"],
        )
        output_others = ContractOutputElement(
            type=ContractOutputType.Text,
            field="others",
            isMultiple=True,
            isFindingCompatible=True,
            labels=["nuclei"],
        )
        # The raw stdout, additive alongside "others" (which keeps behaving
        # exactly as it does today, unlike netexec's dead catch-all): never a
        # visible Finding, but stays usable as a chaining/event filter.
        output_action_output = ContractOutputElement(
            type=ContractOutputType.ActionOutput,
            field="action_output",
            isMultiple=False,
            isFindingCompatible=False,
            labels=["nuclei"],
        )
        return [
            output_expectation_signatures,
            output_vulns,
            output_others,
            output_action_output,
        ]

    @staticmethod
    def build_contract(
        contract_id,
        external_id,
        contract_config,
        contract_fields,
        contract_outputs,
        label_en,
        label_fr,
        domains,
    ):
        return Contract(
            contract_id=contract_id,
            external_id=external_id,
            config=contract_config,
            label={
                SupportedLanguage.en: label_en,
                SupportedLanguage.fr: label_fr,
            },
            fields=ContractBuilder().add_fields(contract_fields).build_fields(),
            outputs=ContractBuilder().add_outputs(contract_outputs).build_outputs(),
            manual=False,
            domains=domains,
            contract_attack_patterns_external_ids=["T1595.002"],
        )

    @staticmethod
    def build_static_contracts():
        return prepare_contracts(
            [
                NucleiContracts.build_contract(
                    cid,
                    None,
                    NucleiContracts.base_contract_config(),
                    NucleiContracts.core_contract_fields()
                    + [
                        ContractText(
                            key="template",
                            label="Manual template path (-t)",
                            mandatory=False,
                        )
                    ]
                    + [
                        ContractText(
                            key="template_url",
                            label="Template URL (fetched to a local file)",
                            mandatory=False,
                        )
                    ]
                    + [
                        ContractText(
                            key="options",
                            label="Options",
                            mandatory=False,
                        )
                    ]
                    + [NucleiContracts.scan_timeout_field()],
                    NucleiContracts.core_outputs(),
                    f"Nuclei - {en}",
                    f"Nuclei - {fr}",
                    domains,
                )
                for cid, (en, fr, domains) in CONTRACT_LABELS.items()
            ]
        )
