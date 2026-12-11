"""Coverage for the credential-reference element declared by provider_fields."""

from __future__ import annotations

import pytest
from pyoaev.contracts.contract_config import (
    ContractFieldKey,
    ContractFieldType,
    ContractReferencedCredential,
)
from pyoaev.contracts.contract_utils import ContractCardinality
from pyoaev.credential.types import CredentialType
from tests.support import ATTACHMENT

from prowler.contracts.provider_fields import (
    CREDENTIAL_REFERENCE_KEY,
    PROVIDER_LABELS,
    ProviderName,
    build_provider_fields,
)

PROVIDERS: tuple[ProviderName, ...] = ("aws", "azure", "gcp", "kubernetes")

# kubernetes has no cloud CredentialType, so the platform applies no filter and
# the user picks the credential that fits their installation.
EXPECTED_CREDENTIAL_TYPE: dict[ProviderName, CredentialType | None] = {
    "aws": CredentialType.CLOUD_AWS,
    "azure": CredentialType.CLOUD_AZURE,
    "gcp": CredentialType.CLOUD_GCP,
    "kubernetes": None,
}


def _credential_reference(provider: ProviderName) -> ContractReferencedCredential:
    """Return the single credential-reference element for one provider."""
    elements = [
        element
        for element in build_provider_fields(provider)
        if element.key == CREDENTIAL_REFERENCE_KEY
    ]
    assert len(elements) == 1
    return elements[0]


def test_module_key_matches_the_pyoaev_immutable_key() -> None:
    """The local constant must track the key pyoaev pins on the element."""
    assert CREDENTIAL_REFERENCE_KEY == ContractFieldKey.CredentialReference.value
    assert ContractReferencedCredential().key == CREDENTIAL_REFERENCE_KEY


def test_every_provider_is_covered_by_the_expectation_table() -> None:
    """A new provider must not silently escape the credential-type assertions."""
    assert set(EXPECTED_CREDENTIAL_TYPE) == set(PROVIDER_LABELS)
    assert set(PROVIDERS) == set(PROVIDER_LABELS)


@pytest.mark.parametrize("provider", PROVIDERS)
def test_the_form_is_the_credential_picker_alone(provider: ProviderName) -> None:
    """Every provider form holds exactly one element: the credential picker."""
    elements = build_provider_fields(provider)
    assert [element.key for element in elements] == [CREDENTIAL_REFERENCE_KEY]
    assert type(elements[0]) is ContractReferencedCredential


@pytest.mark.parametrize("provider", PROVIDERS)
def test_credential_reference_is_required_and_never_conditional(
    provider: ProviderName,
) -> None:
    """The credential is the only source of access: always shown and required."""
    element = _credential_reference(provider)
    assert element.mandatory is True
    assert element.visibleConditionFields == []
    assert element.mandatoryConditionFields == []


@pytest.mark.parametrize("provider", PROVIDERS)
def test_credential_reference_declares_the_expected_wire_shape(
    provider: ProviderName,
) -> None:
    """The element is a required single-valued credential-reference field."""
    element = _credential_reference(provider)
    assert element.type == ContractFieldType.CredentialReference.value
    assert element.type == "credential-reference"
    assert element.cardinality == ContractCardinality.One
    assert element.label == "Select a credential reference"


@pytest.mark.parametrize("provider", PROVIDERS)
def test_credential_reference_type_matches_the_provider(
    provider: ProviderName,
) -> None:
    """Provider-to-CredentialType mapping stays aligned with pyoaev."""
    element = _credential_reference(provider)
    assert element.credential_reference_type == EXPECTED_CREDENTIAL_TYPE[provider]


def test_kubernetes_carries_no_credential_type_filter() -> None:
    """Kubernetes is unmapped on purpose: no type means no frontend filter."""
    assert _credential_reference("kubernetes").credential_reference_type is None


@pytest.mark.parametrize("provider", PROVIDERS)
def test_build_provider_fields_returns_independent_elements(
    provider: ProviderName,
) -> None:
    """Callers mutate conditions per call, so instances must not be shared."""
    first = _credential_reference(provider)
    second = _credential_reference(provider)
    assert first is not second
    assert first == second


# --- Parse boundary: the selector key must never reach the strict model -----


def _registry_contract(route: str) -> object:
    """Resolve one shared registry contract by route name."""
    from prowler.contracts import DEFAULT_PROWLER_CONTRACTS, stable_contract_id

    return DEFAULT_PROWLER_CONTRACTS.resolve(str(stable_contract_id(route)))


@pytest.mark.parametrize("route", ("aws", "aws/s3", "aws/select-service"))
def test_fixed_contract_parse_ignores_the_credential_reference_key(
    route: str,
) -> None:
    """With ``extra="forbid"``, a leaked key would reject every such inject."""
    contract = _registry_contract(route)
    form: dict[str, object] = {}
    if route == "aws/select-service":
        form["prowler_service"] = "s3"

    expected = contract.parse_input(  # type: ignore[attr-defined]
        form, credential_attachment=ATTACHMENT
    )
    parsed = contract.parse_input(  # type: ignore[attr-defined]
        {**form, CREDENTIAL_REFERENCE_KEY: "3f1c1e5e-0000-4000-8000-000000000001"},
        credential_attachment=ATTACHMENT,
    )

    assert parsed == expected


def test_universal_contract_parse_ignores_the_credential_reference_key() -> None:
    """The universal parser filters the key on its own candidate path."""
    contract = _registry_contract("universal")
    form = {"prowler_provider": "aws"}

    expected = contract.parse_input(  # type: ignore[attr-defined]
        form, credential_attachment=ATTACHMENT
    )
    parsed = contract.parse_input(  # type: ignore[attr-defined]
        {**form, CREDENTIAL_REFERENCE_KEY: "3f1c1e5e-0000-4000-8000-000000000001"},
        credential_attachment=ATTACHMENT,
    )

    assert parsed == expected
