"""Executable CHK.006 contract-base behaviour specification."""

from __future__ import annotations

import importlib
import inspect
import json
from dataclasses import dataclass, field
from typing import Any

import pytest

from prowler._core.cli_engine import (
    CommandResult,
    ExecutionSpecification,
    OutputSpecification,
)
from prowler.contracts import CREDENTIAL_REFERENCE_KEY
from prowler.models.configs.config_loader import ProwlerConfig
from prowler.models.provider_inputs import (
    AwsProviderInput,
    AzureProviderInput,
    GcpProviderInput,
    KubernetesProviderInput,
)
from tests.support import ATTACHMENT


def _subject() -> Any:
    try:
        return importlib.import_module("prowler.contracts")
    except ModuleNotFoundError as error:
        pytest.fail(f"CHK.006 contract base is not implemented: {error}")


PROVIDER_CASES = {
    "aws": AwsProviderInput,
    "azure": AzureProviderInput,
    "gcp": GcpProviderInput,
    "kubernetes": KubernetesProviderInput,
}

# The form carries the credential picker only: the credential and everything it
# provides are resolved from the credential reference.
AWS_FIELD_KEYS = (CREDENTIAL_REFERENCE_KEY,)


def _contract_class(provider: str, **overrides: Any) -> type[Any]:
    subject = _subject()
    attributes = {
        "contract_id": "9d5b71f8-f36f-50ee-a896-d7ff41f541f9",
        "external_id": "CHK.006.TEST",
        "route_name": provider,
        "provider": provider,
        "family": "base",
        "label": f"Prowler {provider} test",
        "check_filters": ("first-check", "second-check"),
        **overrides,
    }
    return type(
        f"Test{provider.title()}Contract", (subject.BaseProwlerContract,), attributes
    )


def _specification() -> ExecutionSpecification:
    return ExecutionSpecification(
        executable="/usr/local/bin/prowler",
        arguments=(),
        environment=(),
        working_directory=None,
        input_bytes=b"",
        output=OutputSpecification(),
        timeout_seconds=1.0,
        maximum_accepted_output_bytes=1024,
    )


@dataclass
class _Factory:
    result: CommandResult
    calls: list[tuple[Any, Any, tuple[str, ...]]] = field(default_factory=list)

    def run(
        self, config: Any, provider: Any, *, check_filters: Any = ()
    ) -> CommandResult:
        self.calls.append((config, provider, tuple(check_filters)))
        return self.result


def test_minimal_subclass_builds_provider_specific_openaev_contract() -> None:
    """A subclass supplies IDs and receives only its provider's fields."""
    assert inspect.isabstract(_subject().BaseProwlerContract)
    contract = _contract_class("aws")().build_contract()

    assert contract.contract_id == "9d5b71f8-f36f-50ee-a896-d7ff41f541f9"
    assert contract.external_id == "CHK.006.TEST"
    fields = {item.key: item for item in contract.fields}
    assert tuple(fields) == AWS_FIELD_KEYS
    # The credential picker is the only field: always required, never conditional.
    assert fields[CREDENTIAL_REFERENCE_KEY].mandatory is True
    assert fields[CREDENTIAL_REFERENCE_KEY].visibleConditionFields == []
    assert fields[CREDENTIAL_REFERENCE_KEY].mandatoryConditionFields == []


@pytest.mark.parametrize("provider", tuple(PROVIDER_CASES))
def test_provider_input_is_converted_immediately_to_strict_model(provider: str) -> None:
    """Each provider's form data enters the exact CHK.002 model."""
    parsed = _contract_class(provider)().parse_input(
        {CREDENTIAL_REFERENCE_KEY: "ignored"}, credential_attachment=ATTACHMENT
    )

    assert type(parsed) is PROVIDER_CASES[provider]
    assert parsed.credential_attachment == ATTACHMENT


def test_input_without_a_credential_reference_is_rejected() -> None:
    """The credential reference is the only source of the provider access."""
    subject = _subject()

    with pytest.raises(subject.ContractInputError) as raised:
        _contract_class("aws")().parse_input({}, credential_attachment=None)

    assert [(i.location, i.error_type) for i in raised.value.issues] == [
        (("credential_reference",), "missing")
    ]


def test_invalid_input_error_contains_structure_but_not_raw_values() -> None:
    """Validation reports safe locations without rejected values."""
    subject = _subject()
    marker = "DO_NOT_ECHO_THIS_CREDENTIAL"
    raw = {
        "aws_secret_access_key": marker,
        "azure_client_secret": "cross-provider-placeholder",
    }

    with pytest.raises(subject.ContractInputError) as raised:
        _contract_class("aws")().parse_input(raw, credential_attachment=ATTACHMENT)

    rendered = str(raised.value)
    details = repr(raised.value.issues)
    assert "azure_client_secret" in rendered
    assert "aws_secret_access_key" in rendered
    assert marker not in rendered
    assert marker not in details
    assert "cross-provider-placeholder" not in rendered
    assert "cross-provider-placeholder" not in details


def test_execution_preserves_exact_command_error_without_mapping() -> None:
    """Expected command failure objects cross the base unchanged."""
    exact_error = RuntimeError("safe command failure")
    factory = _Factory(CommandResult(specification=_specification(), error=exact_error))
    instance = _contract_class("aws")(client_factory=factory)
    provider = instance.parse_input({}, credential_attachment=ATTACHMENT)

    outcome = instance.execute(ProwlerConfig(), provider)

    assert outcome.error is exact_error
    assert outcome.findings == ()
    assert len(factory.calls) == 1


def test_execution_maps_success_and_passes_route_filters_once(
    ocsf_record: dict[str, Any],
) -> None:
    """The captured artifact is mapped once while console output stays diagnostic."""
    artifact = json.dumps([ocsf_record]).encode()
    result = CommandResult(
        specification=_specification(),
        return_code=0,
        stdout=b"\x1b[31mProwler console output is not JSON\x1b[0m",
        parsed=artifact,
    )
    factory = _Factory(result)
    instance = _contract_class("aws")(client_factory=factory)
    provider = instance.parse_input({}, credential_attachment=ATTACHMENT)

    outcome = instance.execute(ProwlerConfig(), provider)

    assert outcome.error is None
    assert len(outcome.findings) == 1
    assert outcome.raw_record_count == 1
    assert outcome.raw_output_bytes == len(artifact)
    assert len(outcome.raw_preview) == 1
    assert outcome.raw_preview[0].finding_title == "Check title"
    assert factory.calls[0][2] == ("first-check", "second-check")
    assert len(factory.calls) == 1


EXPECTED_ROUTES = (
    ("aws", "aws", "base"),
    ("azure", "azure", "base"),
    ("gcp", "gcp", "base"),
    ("kubernetes", "kubernetes", "base"),
    ("aws/iam", "aws", "service"),
    ("aws/s3", "aws", "service"),
    ("aws/ec2", "aws", "service"),
    ("azure/iam", "azure", "service"),
    ("azure/storage", "azure", "service"),
    ("gcp/iam", "gcp", "service"),
    ("gcp/compute", "gcp", "service"),
    ("cis/aws", "aws", "compliance"),
    ("cis/azure", "azure", "compliance"),
    ("cis/gcp", "gcp", "compliance"),
    ("cis/kubernetes", "kubernetes", "compliance"),
    ("nis2/aws", "aws", "compliance"),
    ("nis2/azure", "azure", "compliance"),
    ("nis2/gcp", "gcp", "compliance"),
    ("iso27001/aws", "aws", "compliance"),
    ("iso27001/azure", "azure", "compliance"),
    ("iso27001/gcp", "gcp", "compliance"),
    ("iso27001/kubernetes", "kubernetes", "compliance"),
    ("mitre/aws", "aws", "compliance"),
    ("mitre/azure", "azure", "compliance"),
    ("mitre/gcp", "gcp", "compliance"),
    ("aws/select-service", "aws", "service"),
    ("aws/select-compliance", "aws", "compliance"),
    ("azure/select-service", "azure", "service"),
    ("azure/select-compliance", "azure", "compliance"),
    ("gcp/select-service", "gcp", "service"),
    ("gcp/select-compliance", "gcp", "compliance"),
    ("universal", "all", "universal"),
)


def test_route_catalog_is_the_immutable_canonical_catalog() -> None:
    """All 32 provider/family route descriptors stay fixed and ordered."""
    catalog = _subject().ROUTE_CATALOG
    assert type(catalog) is tuple
    assert (
        tuple((r.route_name, r.provider, r.family) for r in catalog) == EXPECTED_ROUTES
    )
    assert all(
        "/" in route.route_name
        or route.route_name in PROVIDER_CASES
        or route.route_name == "universal"
        for route in catalog
    )


def test_filtering_deduplicates_in_canonical_order() -> None:
    """Filtering uses set membership but emits catalog order."""
    dispatcher = _subject().ContractDispatcher({})
    filtered = dispatcher.filter_routes(("gcp/compute", "aws", "aws", "aws/iam"))
    assert tuple(route.route_name for route in filtered) == (
        "aws",
        "aws/iam",
        "gcp/compute",
    )


def test_dispatch_delegates_once_and_returns_exact_result() -> None:
    """A known implemented route delegates once without result wrapping."""
    expected = object()
    calls: list[tuple[str, object]] = []

    def handler(route: Any, request: object) -> object:
        calls.append((route.route_name, request))
        return expected

    request = object()
    result = _subject().ContractDispatcher({"aws": handler}).dispatch("aws", request)
    assert result is expected
    assert calls == [("aws", request)]


def test_unknown_dispatch_is_rejected_before_handler() -> None:
    """An unknown route cannot reach any injected handler."""
    subject = _subject()
    calls: list[object] = []

    def handler(route: Any, request: object) -> object:
        calls.append(request)
        return object()

    with pytest.raises(subject.RouteNotFoundError):
        subject.ContractDispatcher({"aws": handler}).dispatch("unknown/route", object())
    assert calls == []


def test_startup_remains_zero_contract_registration() -> None:
    """Declarations do not mutate the CHK.001 startup surface."""
    from unittest.mock import Mock

    from prowler.injector import ProwlerInjector

    config = Mock()
    helper = Mock()
    ProwlerInjector(config, helper).start()
    assert helper.register_contracts.call_count == 0
