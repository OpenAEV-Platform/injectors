"""Credential-reference contract input boundary: the only path of an inject."""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, ClassVar
from unittest.mock import Mock

import pytest
from tests.support import (
    ATTACHMENT,
    AUTHORISATION_CODE,
    AWS_ACCOUNT_ID,
    PROVIDER_CLASSES,
    REFERENCE,
    resolved_input,
)

from prowler._core.cli_engine import (
    CommandResult,
    ExecutionSpecification,
    OutputSpecification,
)
from prowler.contracts import (
    DEFAULT_PROWLER_CONTRACTS,
    BaseProwlerContract,
    ContractExecutionOutcome,
    ContractInputError,
    ContractInputIssue,
    ProwlerContracts,
    stable_contract_id,
)
from prowler.models.provider_inputs import (
    AwsProviderInput,
    CredentialReferenceProviderInput,
    ProviderInputError,
    validate_provider_input,
)

PROVIDERS = tuple(PROVIDER_CLASSES)
# One route of each executable shape (base, fixed service, fixed compliance,
# selectable service, selectable compliance) and its extra select inputs.
ROUTE_CASES: tuple[tuple[str, str, dict[str, str]], ...] = (
    ("aws", "aws", {}),
    ("azure/iam", "azure", {}),
    ("cis/gcp", "gcp", {}),
    ("kubernetes", "kubernetes", {}),
    ("aws/select-service", "aws", {"prowler_service": "s3"}),
    ("gcp/select-compliance", "gcp", {"prowler_compliance": "cis_3.0_gcp"}),
)
# The scope fields the credential provides, reported missing until resolved.
SCOPE_FIELDS: dict[str, tuple[str, ...]] = {
    "aws": ("aws_region",),
    "azure": ("azure_subscription_id",),
    "gcp": ("gcp_project_id",),
    "kubernetes": (),
}
# Form fields of the former manual credentials: no model accepts them anymore.
STALE_FORM_FIELDS: dict[str, dict[str, str]] = {
    "aws": {"aws_access_key_id": "STALE-ACCESS-KEY-CANARY", "aws_region": "eu-west-1"},
    "azure": {"azure_client_secret": "STALE-SECRET-CANARY"},
    "gcp": {"gcp_service_account_json": "STALE-JSON-CANARY"},
    "kubernetes": {"kubernetes_kubeconfig": "STALE-KUBECONFIG-CANARY"},
}


def _contract(route: str) -> BaseProwlerContract:
    """Resolve one shared registry instance by route name."""
    return DEFAULT_PROWLER_CONTRACTS.resolve(str(stable_contract_id(route)))


def _outputs(provider_input: Any) -> tuple[str, str, str]:
    """Return every ordinary textual rendering of a parsed provider input."""
    return (
        repr(provider_input),
        str(provider_input),
        json.dumps(provider_input.model_dump(mode="json")),
    )


def _specification() -> ExecutionSpecification:
    """Build the immutable fake execution specification."""
    return ExecutionSpecification(
        executable="/fake/prowler",
        arguments=("/fake/prowler",),
        environment=(),
        working_directory=None,
        input_bytes=b"",
        output=OutputSpecification(),
        timeout_seconds=30.0,
        maximum_accepted_output_bytes=1024,
    )


@dataclass
class _ClientFactory:
    """Record the provider input each CHK.004 client-factory call receives."""

    providers: list[Any] = field(default_factory=list)

    def run(
        self,
        config: Any,
        provider: Any,
        *,
        check_filters: Sequence[str] = (),
        service_selector: object = None,
        compliance_selector: object = None,
    ) -> CommandResult:
        """Record the provider and return an empty successful result."""
        del config, check_filters, service_selector, compliance_selector
        self.providers.append(provider)
        return CommandResult(
            specification=_specification(), return_code=0, parsed=b"[]"
        )


@pytest.mark.parametrize("provider", PROVIDERS)
def test_provider_models_are_credential_reference_inputs(provider: str) -> None:
    """Every provider model holds only its provider and its credential."""
    model = PROVIDER_CLASSES[provider]
    assert issubclass(model, CredentialReferenceProviderInput)
    assert set(model.model_fields) == {
        "provider",
        "credential_attachment",
        "resolved_secret",
    }


@pytest.mark.parametrize(("route", "provider", "selects"), ROUTE_CASES)
def test_an_inject_with_a_credential_parses_the_provider_model(
    route: str, provider: str, selects: dict[str, str]
) -> None:
    """The form holds no provider field: the credential is the whole input."""
    parsed = _contract(route).parse_input(
        {**selects, "credential_reference": REFERENCE},
        credential_attachment=ATTACHMENT,
    )

    assert type(parsed) is PROVIDER_CLASSES[provider]
    assert parsed.credential_attachment == ATTACHMENT
    assert parsed.resolved_secret is None


@pytest.mark.parametrize(("route", "provider", "selects"), ROUTE_CASES)
def test_an_inject_without_a_credential_is_rejected(
    route: str, provider: str, selects: dict[str, str]
) -> None:
    """No credential reference, no provider access: nothing else is accepted."""
    del provider
    with pytest.raises(ContractInputError) as raised:
        _contract(route).parse_input(selects, credential_attachment=None)
    assert raised.value.issues == (
        ContractInputIssue(("credential_reference",), "missing"),
    )


@pytest.mark.parametrize("provider", PROVIDERS)
def test_validate_provider_input_requires_an_attachment(provider: str) -> None:
    """The model boundary reports the missing credential without any value."""
    with pytest.raises(ProviderInputError) as raised:
        validate_provider_input({"provider": provider}, None)
    assert [(issue.location, issue.error_type) for issue in raised.value.issues] == [
        (("credential_reference",), "missing")
    ]


@pytest.mark.parametrize(("route", "provider", "selects"), ROUTE_CASES)
def test_stale_manual_credential_fields_are_rejected_without_their_value(
    route: str, provider: str, selects: dict[str, str]
) -> None:
    """A saved inject still holding manual fields fails: they are not ignored."""
    with pytest.raises(ContractInputError) as raised:
        _contract(route).parse_input(
            {**STALE_FORM_FIELDS[provider], **selects},
            credential_attachment=ATTACHMENT,
        )

    assert {issue.error_type for issue in raised.value.issues} == {"extra_forbidden"}
    assert "CANARY" not in repr(raised.value)
    assert "CANARY" not in str(raised.value)


@pytest.mark.parametrize(
    ("route", "provider", "selects"),
    [case for case in ROUTE_CASES if case[1] in ("aws", "azure", "gcp")],
)
def test_scope_comes_from_the_credential_only(
    route: str, provider: str, selects: dict[str, str]
) -> None:
    """Nothing resolved yet: the scope is reported missing."""
    parsed = _contract(route).parse_input(selects, credential_attachment=ATTACHMENT)
    assert parsed.missing_scope_fields() == SCOPE_FIELDS[provider]


@pytest.mark.parametrize("provider", PROVIDERS)
def test_a_resolved_credential_provides_every_scope_field(provider: str) -> None:
    """A complete credential leaves no scope field missing."""
    assert resolved_input(provider).missing_scope_fields() == ()


def test_the_aws_account_comes_from_the_credential() -> None:
    """The account is the one of the resolved credential, never of the form."""
    assert resolved_input("aws").effective_aws_account_id == AWS_ACCOUNT_ID
    unresolved = _contract("aws").parse_input({}, credential_attachment=ATTACHMENT)
    assert unresolved.effective_aws_account_id is None
    assert unresolved.effective_aws_endpoint_url is None


def test_form_cannot_forge_a_credential_attachment() -> None:
    """Only the job attachment reaches the model, never a form value."""
    parsed = _contract("aws").parse_input(
        {"credential_attachment": "forged"}, credential_attachment=ATTACHMENT
    )
    assert isinstance(parsed, AwsProviderInput)
    assert parsed.credential_attachment is ATTACHMENT


@pytest.mark.parametrize("provider", PROVIDERS)
def test_universal_parses_the_selected_provider_model(provider: str) -> None:
    """Universal validates the selected provider alone, with the credential."""
    factory = _ClientFactory()
    contract = type(_contract("universal"))(factory)
    parsed = contract.parse_input(
        {"prowler_provider": provider, "credential_reference": REFERENCE},
        credential_attachment=ATTACHMENT,
    )

    assert type(parsed) is PROVIDER_CLASSES[provider]
    contract.execute(Mock(), parsed)
    assert factory.providers == [parsed]
    assert contract.safe_request_info(parsed)["selected_provider"] == provider


def test_universal_without_a_credential_is_rejected() -> None:
    """Universal has no credential-less path either."""
    with pytest.raises(ContractInputError) as raised:
        _contract("universal").parse_input(
            {"prowler_provider": "gcp"}, credential_attachment=None
        )
    assert raised.value.issues == (
        ContractInputIssue(("credential_reference",), "missing"),
    )


@pytest.mark.parametrize("provider", PROVIDERS)
def test_authorisation_code_never_reaches_ordinary_output(provider: str) -> None:
    """The authorisation code is kept out of repr, str, dumps and log metadata."""
    parsed = resolved_input(provider)

    for output in (*_outputs(parsed), json.dumps(parsed.safe_log_metadata())):
        assert AUTHORISATION_CODE not in output
        assert "CANARY" not in output
    assert "credential_attachment" not in parsed.model_dump()
    assert "resolved_secret" not in parsed.model_dump()


@pytest.mark.parametrize("provider", PROVIDERS)
def test_log_metadata_names_the_reference_only(provider: str) -> None:
    """Log metadata carries the reference id and the scope of the credential."""
    metadata = resolved_input(provider).safe_log_metadata()

    assert metadata["credential_reference_present"] is True
    assert metadata["credential_reference"] == REFERENCE


@pytest.mark.parametrize(("route", "provider", "selects"), ROUTE_CASES)
def test_input_passes_the_contract_execution_type_gates(
    route: str, provider: str, selects: dict[str, str]
) -> None:
    """Every contract shape forwards the input to the CHK.004 seam."""
    del provider
    factory = _ClientFactory()
    contract = type(_contract(route))(factory)
    parsed = contract.parse_input(selects, credential_attachment=ATTACHMENT)

    outcome = contract.execute(Mock(), parsed)

    assert outcome.error is None
    assert factory.providers == [parsed]
    assert contract.safe_request_info(parsed)["route"] == route


class _RecordingContract(BaseProwlerContract):
    """Record the attachment handed to the parse boundary by the runtime."""

    contract_id: ClassVar[str] = str(stable_contract_id("aws"))
    external_id = "prowler:aws"
    route_name = "aws"
    provider = "aws"
    family = "base"
    label = "Reference runtime test"
    attachments: ClassVar[list[Any]] = []

    def parse_input(self, raw_input: Any, **kwargs: Any) -> Any:
        self.attachments.append(kwargs.get("credential_attachment"))
        return super().parse_input(raw_input, **kwargs)

    def execute(self, config: Any, provider: Any) -> ContractExecutionOutcome:
        del config, provider
        return ContractExecutionOutcome(
            command_result=CommandResult(specification=_specification(), return_code=0)
        )


def _process(attachments: object, content: dict[str, str]) -> Mock:
    """Process one job message and return the helper that received the callback."""
    from prowler.injector import ProwlerInjector

    _RecordingContract.attachments = []
    helper = Mock()
    helper.api.inject.resolve_attachment_secret.return_value = {
        "type": "AWS_ACCESS_KEY",
        "value": {
            "aws_access_key_id": "id",
            "aws_secret_access_key": "secret",
            "aws_default_region": "eu-west-1",
        },
    }
    injector = ProwlerInjector(
        Mock(), helper, registry=ProwlerContracts((_RecordingContract,))
    )
    injector.process_message(
        {
            "injection": {
                "inject_id": "inject-test",
                "injector_contract_id": _RecordingContract.contract_id,
                "inject_content": content,
            },
            "attachments": attachments,
        }
    )
    return helper


def _callback_status(helper: Mock) -> str:
    """Return the terminal execution status sent to the platform."""
    callback = helper.api.inject.execution_callback.call_args.kwargs["data"]
    return str(callback["execution_status"])


def test_runtime_forwards_the_first_reference_of_the_job_attachment() -> None:
    """The job attachment reaches the parse boundary as a CredentialAttachment."""
    helper = _process(
        {
            "credential_references": [REFERENCE, "second-reference"],
            "authorisation_code": AUTHORISATION_CODE,
        },
        {"credential_reference": REFERENCE},
    )

    assert _RecordingContract.attachments == [ATTACHMENT]
    assert _callback_status(helper) == "SUCCESS"


@pytest.mark.parametrize("attachments", (None, {}, {"credential_references": []}))
def test_runtime_without_reference_ends_in_error(attachments: object) -> None:
    """Without a reference there is no path left: the inject ends in ERROR."""
    helper = _process(attachments, {})

    assert _RecordingContract.attachments == [None]
    assert _callback_status(helper) == "ERROR"
    helper.api.inject.resolve_attachment_secret.assert_not_called()


def test_runtime_reference_without_authorisation_code_ends_in_error() -> None:
    """A reference without its authorisation code never reaches the parser."""
    helper = _process({"credential_references": [REFERENCE]}, {})

    assert _RecordingContract.attachments == []
    assert _callback_status(helper) == "ERROR"
    callback = helper.api.inject.execution_callback.call_args.kwargs["data"]
    assert "CANARY" not in json.dumps(callback, default=str)
