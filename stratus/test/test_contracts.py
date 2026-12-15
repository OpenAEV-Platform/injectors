import json
from unittest import TestCase

from pyoaev.contracts.contract_config import ContractFieldKey, ContractFieldType
from pyoaev.contracts.contract_utils import ContractCardinality
from pyoaev.credential.types import CredentialType

from stratus.contracts import (
    CONTRACT_REGISTRY,
    CONTRACT_TYPE,
    CUSTOM_TECHNIQUE_FIELD_KEY,
    build_all_contracts,
    technique_contract_id,
)
from stratus.contracts.platforms import PLATFORMS, PLATFORMS_BY_KEY
from stratus.contracts.techniques import TECHNIQUES

CREDENTIAL_REFERENCE_KEY = ContractFieldKey.CredentialReference.value

# entra-id and k8s have no dedicated platform credential type: a None value is
# intentional, the frontend then lists every credential and the user picks one
# suited to their installation.
EXPECTED_CREDENTIAL_TYPE_BY_PLATFORM = {
    "aws": CredentialType.CLOUD_AWS.value,
    "eks": CredentialType.CLOUD_AWS.value,
    "azure": CredentialType.CLOUD_AZURE.value,
    "entra-id": None,
    "gcp": CredentialType.CLOUD_GCP.value,
    "k8s": None,
}


class ContractsTest(TestCase):
    def setUp(self):
        self.contracts = build_all_contracts()
        self.by_id = {c["contract_id"]: c for c in self.contracts}
        self.content_by_id = {
            cid: json.loads(c["contract_content"]) for cid, c in self.by_id.items()
        }

    def test_one_contract_per_technique_plus_custom_per_platform(self):
        self.assertEqual(len(self.contracts), len(TECHNIQUES) + len(PLATFORMS))
        # Sanity: the catalog is large (99 techniques + 6 custom at time of writing).
        self.assertGreaterEqual(len(self.contracts), 100)

    def test_contract_ids_are_unique(self):
        ids = [c["contract_id"] for c in self.contracts]
        self.assertEqual(len(ids), len(set(ids)))

    def test_registry_covers_every_built_contract(self):
        self.assertEqual(set(self.by_id), set(CONTRACT_REGISTRY))
        self.assertEqual(len(CONTRACT_REGISTRY), len(TECHNIQUES) + len(PLATFORMS))

    def test_every_contract_shares_the_stratus_type(self):
        for content in self.content_by_id.values():
            self.assertEqual(content["config"]["type"], CONTRACT_TYPE)

    def test_technique_contract_id_is_deterministic(self):
        tid = TECHNIQUES[0].id
        self.assertEqual(technique_contract_id(tid), technique_contract_id(tid))

    def test_technique_contracts_have_no_free_form_technique_field(self):
        for technique in TECHNIQUES:
            content = self.content_by_id[technique_contract_id(technique.id)]
            field_keys = {f["key"] for f in content["fields"]}
            self.assertNotIn(CUSTOM_TECHNIQUE_FIELD_KEY, field_keys)
            self.assertIn("expectations", field_keys)

    def test_custom_contracts_expose_free_form_technique_field(self):
        for platform in PLATFORMS:
            content = self.content_by_id[platform.custom_contract_id]
            field_keys = {f["key"] for f in content["fields"]}
            self.assertIn(CUSTOM_TECHNIQUE_FIELD_KEY, field_keys)

    def test_attack_patterns_are_propagated(self):
        # Stratus tags this technique with the AWS threat catalog ATT&CK id.
        tid = "aws.credential-access.ec2-steal-instance-credentials"
        contract = self.by_id[technique_contract_id(tid)]
        self.assertIn("T1552.005", contract["contract_attack_patterns_external_ids"])

    def test_labels_are_platform_prefixed(self):
        for technique in TECHNIQUES:
            platform = PLATFORMS_BY_KEY[technique.platform]
            contract = self.by_id[technique_contract_id(technique.id)]
            self.assertTrue(
                contract["contract_labels"]["en"].startswith(platform.label + " - ")
            )

    def _credential_reference_field(self, content):
        fields = [f for f in content["fields"] if f["key"] == CREDENTIAL_REFERENCE_KEY]
        self.assertEqual(len(fields), 1)
        return fields[0]

    def test_every_contract_exposes_exactly_one_credential_reference(self):
        for content in self.content_by_id.values():
            field = self._credential_reference_field(content)
            self.assertEqual(field["type"], ContractFieldType.CredentialReference.value)

    def test_credential_reference_is_mandatory_and_single_valued(self):
        for content in self.content_by_id.values():
            field = self._credential_reference_field(content)
            self.assertTrue(field["mandatory"])
            self.assertEqual(field["cardinality"], ContractCardinality.One)

    def test_credential_reference_has_no_condition(self):
        # The picker is the only credential input: always shown, always required.
        for content in self.content_by_id.values():
            field = self._credential_reference_field(content)
            self.assertEqual(field["visibleConditionFields"], [])
            self.assertFalse(field["visibleConditionValues"])
            self.assertEqual(field["mandatoryConditionFields"], [])
            self.assertFalse(field["mandatoryConditionValues"])

    def test_custom_contracts_credential_reference_type_matches_platform(self):
        for platform in PLATFORMS:
            content = self.content_by_id[platform.custom_contract_id]
            field = self._credential_reference_field(content)
            self.assertEqual(
                field["credential_reference_type"],
                EXPECTED_CREDENTIAL_TYPE_BY_PLATFORM[platform.key],
            )

    def test_technique_contracts_credential_reference_type_matches_platform(self):
        for technique in TECHNIQUES:
            content = self.content_by_id[technique_contract_id(technique.id)]
            field = self._credential_reference_field(content)
            self.assertEqual(
                field["credential_reference_type"],
                EXPECTED_CREDENTIAL_TYPE_BY_PLATFORM[technique.platform],
            )

    def test_every_platform_has_an_expected_credential_type(self):
        self.assertEqual(
            {p.key for p in PLATFORMS}, set(EXPECTED_CREDENTIAL_TYPE_BY_PLATFORM)
        )

    def test_credential_reference_is_the_only_credential_input(self):
        # No legacy credential field, no credential source select: the picker
        # leads every technique contract, followed by the expectations.
        for technique in TECHNIQUES:
            content = self.content_by_id[technique_contract_id(technique.id)]
            keys = [f["key"] for f in content["fields"]]
            self.assertEqual(keys, [CREDENTIAL_REFERENCE_KEY, "expectations"])

    def test_custom_contracts_have_only_the_picker_and_the_technique_field(self):
        for platform in PLATFORMS:
            content = self.content_by_id[platform.custom_contract_id]
            keys = [f["key"] for f in content["fields"]]
            self.assertEqual(
                keys,
                [CREDENTIAL_REFERENCE_KEY, CUSTOM_TECHNIQUE_FIELD_KEY, "expectations"],
            )

    def test_every_platform_has_a_credential_provider(self):
        for platform in PLATFORMS:
            self.assertTrue(platform.credential_provider)

    def test_kubernetes_picker_is_unfiltered_and_unchecked(self):
        platform = PLATFORMS_BY_KEY["k8s"]
        self.assertFalse(platform.credential_type_checked)
        content = self.content_by_id[platform.custom_contract_id]
        field = self._credential_reference_field(content)
        self.assertIsNone(field["credential_reference_type"])
        self.assertTrue(field["mandatory"])
        for other in PLATFORMS:
            if other.key != "k8s":
                self.assertTrue(other.credential_type_checked)

    def test_custom_contracts_keep_credential_reference_before_technique_field(self):
        for platform in PLATFORMS:
            content = self.content_by_id[platform.custom_contract_id]
            keys = [f["key"] for f in content["fields"]]
            self.assertLess(
                keys.index(CREDENTIAL_REFERENCE_KEY),
                keys.index(CUSTOM_TECHNIQUE_FIELD_KEY),
            )
