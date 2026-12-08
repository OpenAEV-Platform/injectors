"""R03 parse-boundary checks for the selectable contracts."""

from __future__ import annotations

import pytest
from tests.support import ATTACHMENT

from prowler.contracts import (
    DEFAULT_PROWLER_CONTRACTS,
    BaseProwlerContract,
    ContractInputError,
    ContractInputIssue,
    stable_contract_id,
)
from prowler.models.provider_inputs import (
    AwsProviderInput,
    AzureProviderInput,
    GcpProviderInput,
)

_ROUTES = (
    ("aws/select-service", "aws", "prowler_service"),
    ("aws/select-compliance", "aws", "prowler_compliance"),
    ("azure/select-service", "azure", "prowler_service"),
    ("azure/select-compliance", "azure", "prowler_compliance"),
    ("gcp/select-service", "gcp", "prowler_service"),
    ("gcp/select-compliance", "gcp", "prowler_compliance"),
)
_IDS = [route for route, _, _ in _ROUTES]
_PROVIDER_MODELS = {
    "aws": AwsProviderInput,
    "azure": AzureProviderInput,
    "gcp": GcpProviderInput,
}


def _contract(route: str) -> BaseProwlerContract:
    """Resolve one shared registry instance by route name."""
    return DEFAULT_PROWLER_CONTRACTS.resolve(str(stable_contract_id(route)))


def _first_choice(route: str) -> str:
    """Return the first offered choice for one selectable route."""
    return str(list(_contract(route).build_provider_fields()[-1].choices)[0])


@pytest.mark.parametrize(("route", "provider", "key"), _ROUTES, ids=_IDS)
def test_valid_single_selection_parses_to_strict_provider_model(
    route: str, provider: str, key: str
) -> None:
    """Assert a valid selection parses to the exact strict provider model."""
    contract = _contract(route)
    value = _first_choice(route)
    fixed = _contract(provider)
    expected = fixed.parse_input({}, credential_attachment=ATTACHMENT)
    for submitted in (value, [value]):
        parsed = contract.parse_input(
            {key: submitted}, credential_attachment=ATTACHMENT
        )
        assert type(parsed) is _PROVIDER_MODELS[provider]
        assert parsed == expected


@pytest.mark.parametrize(("route", "provider", "key"), _ROUTES, ids=_IDS)
def test_empty_required_select_reports_select_missing(
    route: str, provider: str, key: str
) -> None:
    """Assert every empty wire shape for a required select reports missing."""
    contract = _contract(route)
    cases = ({}, {key: []}, {key: None}, {key: ""})
    for form in cases:
        with pytest.raises(ContractInputError) as excinfo:
            contract.parse_input(form, credential_attachment=ATTACHMENT)
        assert excinfo.value.issues == (ContractInputIssue((key,), "select_missing"),)


@pytest.mark.parametrize(("route", "provider", "key"), _ROUTES, ids=_IDS)
def test_multi_element_select_reports_select_multiple(
    route: str, provider: str, key: str
) -> None:
    """Assert multi-element selects report select_multiple."""
    contract = _contract(route)
    choices = list(contract.build_provider_fields()[-1].choices)
    for submitted in (
        choices[:2],
        choices + [choices[0]],
        ["select-canary-a", "select-canary-b"],
    ):
        with pytest.raises(ContractInputError) as excinfo:
            contract.parse_input({key: submitted}, credential_attachment=ATTACHMENT)
        assert excinfo.value.issues == (ContractInputIssue((key,), "select_multiple"),)
        assert "select-canary-a" not in str(excinfo.value)


@pytest.mark.parametrize(("route", "provider", "key"), _ROUTES, ids=_IDS)
def test_unknown_single_value_reports_select_unknown_value(
    route: str, provider: str, key: str
) -> None:
    """Assert unknown single values report select_unknown_value."""
    contract = _contract(route)
    valid = _first_choice(route)
    cases = (
        "select-canary-unknown",
        valid.upper(),
        f" {valid}",
        f"{valid} ",
        valid + "-x",
        ["select-canary-unknown"],
        [valid.upper()],
        [f" {valid}"],
        [f"{valid} "],
        [valid + "-x"],
        [123],
        [None],
        [""],
    )
    for submitted in cases:
        with pytest.raises(ContractInputError) as excinfo:
            contract.parse_input({key: submitted}, credential_attachment=ATTACHMENT)
        assert excinfo.value.issues == (
            ContractInputIssue((key,), "select_unknown_value"),
        )
        message = str(excinfo.value)
        elements = submitted if isinstance(submitted, list) else [submitted]
        for element in elements:
            if isinstance(element, str) and element.strip():
                assert element.strip() not in message


@pytest.mark.parametrize(("route", "provider", "key"), _ROUTES, ids=_IDS)
def test_provider_key_rejected_first_even_with_invalid_select(
    route: str, provider: str, key: str
) -> None:
    """Assert the provider key is rejected first with an invalid select."""
    contract = _contract(route)
    form = {key: ["select-canary-bad"], "provider": provider}
    with pytest.raises(ContractInputError) as excinfo:
        contract.parse_input(form, credential_attachment=ATTACHMENT)
    assert excinfo.value.issues == (
        ContractInputIssue(("provider",), "extra_forbidden"),
    )


@pytest.mark.parametrize(("route", "provider", "key"), _ROUTES, ids=_IDS)
def test_select_issue_precedes_provider_model_issues(
    route: str, provider: str, key: str
) -> None:
    """Assert a select issue precedes provider-model and credential issues."""
    contract = _contract(route)
    form = {key: ["select-canary-bad"], "foreign_field": "select-canary-foreign"}
    for attachment in (ATTACHMENT, None):
        with pytest.raises(ContractInputError) as excinfo:
            contract.parse_input(form, credential_attachment=attachment)
        assert excinfo.value.issues == (
            ContractInputIssue((key,), "select_unknown_value"),
        )
        assert "select-canary-foreign" not in str(excinfo.value)


@pytest.mark.parametrize(("route", "provider", "key"), _ROUTES, ids=_IDS)
def test_unknown_extra_keys_keep_pydantic_structure(
    route: str, provider: str, key: str
) -> None:
    """Assert unknown extra keys keep the pydantic-safe structure."""
    contract = _contract(route)
    valid = _first_choice(route)
    fixed = _contract(provider)
    with pytest.raises(ContractInputError) as fixed_error:
        fixed.parse_input(
            {"foreign_field": "select-canary-foreign"},
            credential_attachment=ATTACHMENT,
        )
    with pytest.raises(ContractInputError) as selectable_error:
        contract.parse_input(
            {key: [valid], "foreign_field": "select-canary-foreign"},
            credential_attachment=ATTACHMENT,
        )
    assert selectable_error.value.issues == fixed_error.value.issues
    assert "select-canary-foreign" not in str(selectable_error.value)


@pytest.mark.parametrize(("route", "provider", "key"), _ROUTES, ids=_IDS)
def test_missing_credential_reference_is_reported(
    route: str, provider: str, key: str
) -> None:
    """Assert a valid selection without a credential reference is rejected."""
    contract = _contract(route)
    with pytest.raises(ContractInputError) as excinfo:
        contract.parse_input({key: [_first_choice(route)]}, credential_attachment=None)
    assert excinfo.value.issues == (
        ContractInputIssue(("credential_reference",), "missing"),
    )
