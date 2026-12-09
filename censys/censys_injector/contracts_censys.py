from pyoaev.contracts import ContractBuilder
from pyoaev.contracts.contract_config import (
    Contract,
    ContractAsset,
    ContractAssetGroup,
    ContractCardinality,
    ContractCheckbox,
    ContractConfig,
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

from injector_common.constants import TARGET_SELECTOR_KEY, TARGETS_KEY

TYPE = "openaev_censys"

HOST_SEARCH_CONTRACT = "9c5d4e7f-3d44-4f51-8e60-4b5c6d7e8f90"
CERT_SEARCH_CONTRACT = "9c5d4e7f-3d44-4f51-8e60-4b5c6d7e8f91"
DOMAIN_DISCOVERY_CONTRACT = "9c5d4e7f-3d44-4f51-8e60-4b5c6d7e8f92"

# -- DOMAIN DISCOVERY FIELDS --
DOMAIN_KEY = "domain"
ORGANIZATION_KEY = "organization"
AUTO_CREATE_ASSETS_KEY = "auto_create_assets"
CREATE_OUT_OF_SCOPE_KEY = "create_out_of_scope_assets"

# -- DOMAIN DISCOVERY TARGET SELECTOR --
MANUAL_SELECTOR = "manual"
ASSETS_SELECTOR = "assets"
ASSET_GROUPS_SELECTOR = "asset-groups"


class CensysContracts:
    @staticmethod
    def build_contract():
        contract_config = ContractConfig(
            type=TYPE,
            label={
                SupportedLanguage.en: "Censys",
                SupportedLanguage.fr: "Censys",
            },
            color_dark="#0b3d91",
            color_light="#0b3d91",
            expose=True,
        )

        query = ContractText(
            key="query",
            label="Censys search query",
            mandatory=True,
        )

        expectation_items = [
            Expectation(
                expectation_type=ExpectationType.vulnerability,
                expectation_name="Not vulnerable",
                expectation_description=(
                    "Not vulnerable when no TLS service of the target uses a "
                    "classical-only key exchange or answers a protocol older "
                    "than TLS 1.2 (same rules as the TLS and post-quantum "
                    "readiness check). Leaf keys below RSA 3072 are migration "
                    "notes (text, no severity) and never fail it."
                ),
                expectation_score=100,
                expectation_expectation_group=False,
                expectation_is_predefined=True,
            )
        ]
        expectations = ContractExpectations(
            key="expectations",
            label="Expectations",
            mandatory=False,
            cardinality=ContractCardinality.Multiple,
            availableExpectations=expectation_items,
        )

        output_hosts = ContractOutputElement(
            type=ContractOutputType.IPv4,
            field="hosts",
            isMultiple=True,
            isFindingCompatible=True,
            labels=["censys", "host"],
        )
        output_ports = CensysContracts.ports_scan_output(["censys", "port"])
        output_certificates = ContractOutputElement(
            type=ContractOutputType.Text,
            field="certificates",
            isMultiple=True,
            isFindingCompatible=True,
            labels=["censys", "certificate"],
        )

        tls_outputs = CensysContracts.tls_outputs(["censys", "tls"])

        base_fields = ContractBuilder().add_fields([query, expectations]).build_fields()

        host_contract = Contract(
            contract_id=HOST_SEARCH_CONTRACT,
            config=contract_config,
            label={
                SupportedLanguage.en: "Censys - Host search",
                SupportedLanguage.fr: "Censys - Recherche d'hôtes",
            },
            fields=base_fields,
            outputs=ContractBuilder()
            .add_outputs([output_hosts, output_ports] + tls_outputs)
            .build_outputs(),
            manual=False,
            domains=[SecurityDomains.NETWORK.value],
        )

        cert_contract = Contract(
            contract_id=CERT_SEARCH_CONTRACT,
            config=contract_config,
            label={
                SupportedLanguage.en: "Censys - Certificate search",
                SupportedLanguage.fr: "Censys - Recherche de certificats",
            },
            fields=base_fields,
            outputs=ContractBuilder()
            .add_outputs([output_certificates])
            .build_outputs(),
            manual=False,
            domains=[SecurityDomains.NETWORK.value],
        )

        discovery_contract = Contract(
            contract_id=DOMAIN_DISCOVERY_CONTRACT,
            config=contract_config,
            label={
                SupportedLanguage.en: "Censys - Domain discovery",
                SupportedLanguage.fr: "Censys - Découverte de domaine",
            },
            fields=ContractBuilder()
            .add_fields(CensysContracts.domain_discovery_fields(expectations))
            .build_fields(),
            outputs=ContractBuilder()
            .add_outputs(CensysContracts.domain_discovery_outputs())
            .build_outputs(),
            manual=False,
            domains=[SecurityDomains.NETWORK.value],
            # T1596: Search Open Technical Databases.
            contract_attack_patterns_external_ids=["T1596"],
        )

        return prepare_contracts([host_contract, cert_contract, discovery_contract])

    @staticmethod
    def domain_discovery_fields(expectations) -> list:
        """Seed domain, target selector, organization and the two asset options.

        The seed domain(s) are the ``domain`` field when it is set, else the
        targets: the domains of the standard manual ``targets`` field, or the
        host names of the targeted assets. A chained scenario fills ``targets``
        (or switches to assets) from its scope, so the seed domain can be set
        once, in the scope. The selector is not mandatory and defaults to
        manual: an inject saved before it existed (``domain`` only) stays ready
        and runs as before.

        Both asset options are off by default: a discovery creates nothing
        unless asked, and never an out-of-scope asset unless that second box is
        ticked too."""
        target_selector = ContractSelect(
            key=TARGET_SELECTOR_KEY,
            label="Type of targets",
            defaultValue=[MANUAL_SELECTOR],
            mandatory=False,
            choices={
                MANUAL_SELECTOR: "Manual",
                ASSETS_SELECTOR: "Assets",
                ASSET_GROUPS_SELECTOR: "Asset groups",
            },
        )
        targets_assets = ContractAsset(
            cardinality=ContractCardinality.Multiple,
            label="Targeted assets (their host names are the seed domains)",
            mandatory=False,
            mandatoryConditionFields=[TARGET_SELECTOR_KEY],
            mandatoryConditionValues={TARGET_SELECTOR_KEY: ASSETS_SELECTOR},
            visibleConditionFields=[TARGET_SELECTOR_KEY],
            visibleConditionValues={TARGET_SELECTOR_KEY: ASSETS_SELECTOR},
        )
        target_asset_groups = ContractAssetGroup(
            cardinality=ContractCardinality.Multiple,
            label="Targeted asset groups (their host names are the seed domains)",
            mandatory=False,
            mandatoryConditionFields=[TARGET_SELECTOR_KEY],
            mandatoryConditionValues={TARGET_SELECTOR_KEY: ASSET_GROUPS_SELECTOR},
            visibleConditionFields=[TARGET_SELECTOR_KEY],
            visibleConditionValues={TARGET_SELECTOR_KEY: ASSET_GROUPS_SELECTOR},
        )
        targets_manual = ContractText(
            key=TARGETS_KEY,
            label=(
                "Domains, comma-separated (empty: taken from the targets the "
                "scenario gives; IP addresses are ignored)"
            ),
            mandatory=False,
            visibleConditionFields=[TARGET_SELECTOR_KEY],
            visibleConditionValues={TARGET_SELECTOR_KEY: MANUAL_SELECTOR},
        )
        domain = ContractText(
            key=DOMAIN_KEY,
            label=(
                "Seed domain(s), comma-separated, e.g. example.com (empty: "
                "the domains of the targets)"
            ),
            mandatory=False,
        )
        organization = ContractText(
            key=ORGANIZATION_KEY,
            label="Organization in the certificate subject (optional)",
            mandatory=False,
        )
        auto_create = ContractCheckbox(
            key=AUTO_CREATE_ASSETS_KEY,
            label="Auto-Create assets",
            defaultValue=False,
            mandatory=False,
        )
        create_out_of_scope = ContractCheckbox(
            key=CREATE_OUT_OF_SCOPE_KEY,
            label=(
                "Also create out-of-scope assets, tagged 'pqc-scope:to-confirm' "
                "(off: only the seed domain and its subdomains)"
            ),
            defaultValue=False,
            mandatory=False,
        )
        return [
            domain,
            target_selector,
            targets_assets,
            target_asset_groups,
            targets_manual,
            organization,
            auto_create,
            create_out_of_scope,
            expectations,
        ]

    @staticmethod
    def ports_scan_output(labels) -> ContractOutputElement:
        """The open ports as PortsScan items {host, port, service, asset_id},
        one per host and port, as Nmap reports them: each finding is attached
        to the asset of its host, never a bare port merged across hosts."""
        return ContractOutputElement(
            type=ContractOutputType.PortsScan,
            field="ports_scan",
            isMultiple=True,
            isFindingCompatible=True,
            labels=labels,
        )

    @staticmethod
    def tls_outputs(labels) -> list:
        """The TLS posture per service (Platform API): one text line per
        service, the exposures as CVE-shaped items (high, fail the
        VULNERABILITY expectation of their asset) and the key-floor migration
        notes (leaf key below RSA 3072) as Text items {name, asset_id, host}
        (no severity, never a fail, not medium findings), the same types as
        the tls-pqc injector: nothing here is a vulnerability."""
        return [
            ContractOutputElement(
                type=ContractOutputType.Text,
                field="tls_posture",
                isMultiple=True,
                isFindingCompatible=False,
                labels=labels,
            ),
            ContractOutputElement(
                type=ContractOutputType.CVE,
                field="exposures",
                isMultiple=True,
                isFindingCompatible=True,
                labels=labels,
            ),
            ContractOutputElement(
                type=ContractOutputType.Text,
                field="tls_findings",
                isMultiple=True,
                isFindingCompatible=True,
                labels=labels,
            ),
        ]

    @staticmethod
    def domain_discovery_outputs() -> list:
        labels = ["censys", "discovery"]
        return CensysContracts.tls_outputs(labels) + [
            # Same output as Shodan Domain Discovery: OpenAEV creates the
            # endpoints when the inject ticks Auto-Create assets.
            ContractOutputElement(
                type=ContractOutputType.Asset,
                field="found_assets",
                isMultiple=True,
                isFindingCompatible=False,
                labels=labels,
            ),
            ContractOutputElement(
                type=ContractOutputType.IPv4,
                field="hosts",
                isMultiple=True,
                isFindingCompatible=True,
                labels=labels,
            ),
            CensysContracts.ports_scan_output(labels),
            ContractOutputElement(
                type=ContractOutputType.Text,
                field="certificates",
                isMultiple=True,
                isFindingCompatible=False,
                labels=labels + ["certificate"],
            ),
            ContractOutputElement(
                type=ContractOutputType.Text,
                field="out_of_scope",
                isMultiple=True,
                isFindingCompatible=False,
                labels=labels + ["to-confirm"],
            ),
        ]
