"""Raw pytest executable contract for CHK.013."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast, get_args

import pytest
from pyoaev.configuration import ConfigLoaderOAEV
from pyoaev.credential import (
    GcpServiceAccountSecret,
    MaterializedCredential,
    ResolvedSecret,
    parse_resolved_secret,
)
from tests.support import ATTACHMENT, parsed_input

from prowler._core.cli_engine import (
    CommandResult,
    ExecutionSpecification,
    OutputSpecification,
    ValidatedCommandRequest,
)
from prowler._core.prowler_client import (
    OUTPUT_ARTIFACT_FILENAME,
    ProwlerClientFactory,
)
from prowler.contracts import (
    CREDENTIAL_REFERENCE_KEY,
    DEFAULT_PROWLER_CONTRACTS,
    ContractInputError,
    stable_contract_id,
)
from prowler.models.configs.config_loader import (
    ConfigLoader,
    ProwlerConfig,
)
from prowler.models.configs.injector_config_override import InjectorConfigOverride

from .conftest import (
    ATTACHMENTS,
    GCP_PAYLOAD,
    PROJECT_ID,
    SERVICE_ACCOUNT_CANARY,
    RecordingLogger,
)

_ROUTES = (("gcp/iam", "iam"), ("gcp/compute", "compute"))
_CREDENTIAL_PATH = Path(
    "/tmp/TEMP-CREDENTIAL-CANARY.json"  # noqa: S108 - deliberate leak canary
)
_ASSESSMENT_RECEIVED = "[PROWLER_INJECTOR] - Assessment received"
_RECEPTION_ACKNOWLEDGED = "[PROWLER_INJECTOR] - Reception acknowledged"
_CONTRACT_RESOLVED = "[PROWLER_INJECTOR] - Contract resolved"
_ASSESSMENT_VALIDATED = "[PROWLER_INJECTOR] - Assessment input validated"
_EXECUTION_STARTED = "[PROWLER_INJECTOR] - Assessment execution starting"
_ASSESSMENT_SUCCEEDED = "[PROWLER_INJECTOR] - Assessment completed"
_ASSESSMENT_FAILED = "[PROWLER_INJECTOR] - Assessment failed"
_CALLBACK_COMPLETED = "[PROWLER_INJECTOR] - Assessment callback completed"
_CREDENTIAL_RESOLVED = "[PROWLER_INJECTOR] - Referenced credential resolved"


def _specification(arguments: tuple[str, ...] = ()) -> ExecutionSpecification:
    return ExecutionSpecification(
        executable="/fake/prowler",
        arguments=arguments,
        environment=(),
        working_directory=None,
        input_bytes=b"",
        output=OutputSpecification(parser="raw"),
        timeout_seconds=1.0,
        maximum_accepted_output_bytes=1024,
    )


@dataclass
class _ClientFactory:
    result: CommandResult
    calls: list[tuple[Any, Any, tuple[str, ...], object]] = field(default_factory=list)

    def run(
        self,
        config: Any,
        provider: Any,
        *,
        check_filters: Any = (),
        service_selector: object = None,
    ) -> CommandResult:
        self.calls.append((config, provider, tuple(check_filters), service_selector))
        return self.result


def _contract(route: str) -> Any:
    return DEFAULT_PROWLER_CONTRACTS.resolve(str(stable_contract_id(route)))


def _resolved_gcp(contract: Any, form: dict[str, object]) -> Any:
    """Parse the GCP form, then attach its resolved service account."""
    secret = parse_resolved_secret(GCP_PAYLOAD)
    provider = contract.parse_input(form, credential_attachment=ATTACHMENT)
    return provider.with_resolved_secret(secret)


@pytest.mark.parametrize(("route", "service"), _ROUTES)
def test_route_selects_exact_typed_service_once(
    route: str, service: str, gcp_form: dict[str, object]
) -> None:
    """A route-owned typed selector crosses the client seam once without filters."""
    factory = _ClientFactory(CommandResult(specification=_specification()))
    contract = _contract(route)
    contract._client_factory = factory

    contract.execute(
        ProwlerConfig(),
        contract.parse_input(gcp_form, credential_attachment=ATTACHMENT),
    )

    assert len(factory.calls) == 1
    assert factory.calls[0][2:] == ((), service)


def test_selector_type_is_exactly_iam_or_compute() -> None:
    """The internal GCP selector type cannot admit another service spelling."""
    import prowler._core.prowler_client as client_api

    selector_type = client_api.__dict__["GcpServiceSelector"]

    assert get_args(selector_type) == ("iam", "compute")


def test_registry_has_32_canonical_contracts_with_exact_provider_fields() -> None:
    """The public surface is ordered, stable, labelled, and exact on fields."""
    serialized = DEFAULT_PROWLER_CONTRACTS.contracts()
    routes = (
        "aws",
        "azure",
        "gcp",
        "kubernetes",
        "aws/iam",
        "aws/s3",
        "aws/ec2",
        "azure/iam",
        "azure/storage",
        *(item[0] for item in _ROUTES),
        "cis/aws",
        "cis/azure",
        "cis/gcp",
        "cis/kubernetes",
        "nis2/aws",
        "nis2/azure",
        "nis2/gcp",
        "iso27001/aws",
        "iso27001/azure",
        "iso27001/gcp",
        "iso27001/kubernetes",
        "mitre/aws",
        "mitre/azure",
        "mitre/gcp",
        "aws/select-service",
        "aws/select-compliance",
        "azure/select-service",
        "azure/select-compliance",
        "gcp/select-service",
        "gcp/select-compliance",
        "universal",
    )

    assert [item["contract_id"] for item in serialized] == [
        str(stable_contract_id(route)) for route in routes
    ]
    for item, (route, service) in zip(serialized[9:11], _ROUTES, strict=True):
        content = json.loads(item["contract_content"])
        assert service.casefold() in content["label"]["en"].casefold()
        assert tuple(field["key"] for field in content["fields"]) == (
            CREDENTIAL_REFERENCE_KEY,
        )
        assert all(route in output["labels"] for output in content["outputs"])


def test_unsupported_contract_selector_is_rejected_pre_client(
    gcp_form: dict[str, object],
) -> None:
    """Invalid route metadata cannot consume the CHK.004 seam."""
    import prowler.contracts as contract_api

    service_contract = cast(Any, contract_api.__dict__["GcpServiceContract"])

    class InvalidServiceContract(service_contract):
        contract_id = str(stable_contract_id("gcp/iam"))
        external_id = "prowler:gcp/iam"
        route_name = "gcp/iam"
        label = "Invalid"
        service_selector = "storage"

    factory = _ClientFactory(CommandResult(specification=_specification()))
    contract = InvalidServiceContract(factory)

    with pytest.raises(ValueError, match="unsupported GCP service selector"):
        contract.execute(
            ProwlerConfig(),
            contract.parse_input(gcp_form, credential_attachment=ATTACHMENT),
        )

    assert factory.calls == []


@pytest.mark.parametrize(("route", "_service"), _ROUTES)
def test_missing_credential_is_rejected_pre_client(
    gcp_form: dict[str, object], route: str, _service: str
) -> None:
    """Service routes require the credential reference before execution."""
    factory = _ClientFactory(CommandResult(specification=_specification()))
    contract = _contract(route)
    contract._client_factory = factory

    with pytest.raises(ContractInputError) as caught:
        contract.parse_input(gcp_form, credential_attachment=None)

    assert [(issue.location, issue.error_type) for issue in caught.value.issues] == [
        (("credential_reference",), "missing")
    ]
    assert factory.calls == []


def test_mapping_preserves_duplicates_order_shared_outputs_and_dynamic_trace(
    gcp_form: dict[str, object], gcp_ocsf_record_factory: Any
) -> None:
    """Keep duplicate ordered CHK.005 output while tracing the same findings."""
    duplicate = gcp_ocsf_record_factory("duplicate", status="FAIL")
    records = [
        gcp_ocsf_record_factory("first", provider="GCP", status="PASS"),
        duplicate,
        duplicate.copy(),
        gcp_ocsf_record_factory("excluded", provider="aws", status="FAIL"),
        gcp_ocsf_record_factory("last", status="PASS"),
    ]
    artifact = json.dumps(records).encode()
    factory = _ClientFactory(
        CommandResult(
            specification=_specification(),
            return_code=0,
            stdout=b"\x1b[32mconsole output is not OCSF JSON\x1b[0m",
            parsed=artifact,
        )
    )
    contract = _contract("gcp/compute")
    contract._client_factory = factory
    provider = _resolved_gcp(contract, gcp_form)

    outcome = contract.execute(ProwlerConfig(), provider)
    payload = contract.output_payload(outcome.findings)
    trace = contract.render_trace(
        provider,
        outcome.findings,
        1,
        raw_record_count=outcome.raw_record_count,
        raw_output_bytes=outcome.raw_output_bytes,
        raw_preview=outcome.raw_preview,
    )

    expected = ("first", "duplicate", "duplicate", "last")
    assert tuple(item.value for item in outcome.findings) == expected
    assert tuple(json.loads(item)["value"] for item in payload["findings"]) == expected
    assert tuple(item["name"] for item in payload["vulnerabilities"]) == (
        "duplicate",
        "duplicate",
    )
    raw_section_index = trace.index("[PROWLER] Raw OCSF evidence (bounded preview)")
    rendered_rows = tuple(
        line
        for line in trace[:raw_section_index].splitlines()
        if any(name in line for name in ("first", "duplicate", "last"))
    )
    assert (
        tuple(next(name for name in expected if name in line) for line in rendered_rows)
        == expected
    )
    assert "excluded" not in trace[:raw_section_index]
    assert trace.index("Prowler Findings") < raw_section_index
    assert outcome.raw_record_count == 5
    assert outcome.raw_output_bytes == len(artifact)
    assert "gcp/compute" in trace
    assert "service=compute" in trace
    assert SERVICE_ACCOUNT_CANARY not in trace


@dataclass
class _Engine:
    payload: bytes
    lifecycle: list[str]
    requests: list[ValidatedCommandRequest] = field(default_factory=list)

    def run(self, request: ValidatedCommandRequest) -> CommandResult:
        assert self.lifecycle == ["materialize"]
        self.lifecycle.append("engine")
        self.requests.append(request)
        arguments = tuple(request.arguments)
        output_directory = Path(arguments[arguments.index("--output-directory") + 1])
        (output_directory / OUTPUT_ARTIFACT_FILENAME).write_bytes(self.payload)
        specification = ExecutionSpecification.from_request(request)
        return CommandResult(
            specification=ExecutionSpecification(
                executable=specification.executable,
                arguments=(*specification.arguments, "PROCESS-ARGV-CANARY"),
                environment=(
                    *specification.environment,
                    ("PROCESS-ENV-NAME-CANARY", "PROCESS-ENV-VALUE-CANARY"),
                ),
                working_directory="/tmp/PROCESS-WORKDIR-CANARY",  # noqa: S108
                input_bytes=specification.input_bytes,
                output=specification.output,
                timeout_seconds=specification.timeout_seconds,
                maximum_accepted_output_bytes=(
                    specification.maximum_accepted_output_bytes
                ),
            ),
            return_code=0,
            stdout=b"\x1b[31mPROCESS-STDOUT-CANARY\x1b[0m",
            stderr=b"PROCESS-STDERR-CANARY",
        )


@dataclass
class _EngineFactory:
    engine: _Engine
    calls: int = 0

    def create(self) -> _Engine:
        self.calls += 1
        return self.engine


@dataclass
class _CredentialLease:
    lifecycle: list[str]
    credential: MaterializedCredential

    def cleanup(self) -> None:
        self.lifecycle.append("cleanup")


@dataclass
class _CredentialLeaseFactory:
    lifecycle: list[str]
    calls: list[tuple[ResolvedSecret, str | None]] = field(default_factory=list)

    def materialize(
        self, resolved_secret: ResolvedSecret, *, reference: str | None = None
    ) -> _CredentialLease:
        self.calls.append((resolved_secret, reference))
        self.lifecycle.append("materialize")
        credential = MaterializedCredential(
            secret_type=resolved_secret.secret_type,
            env={"GOOGLE_APPLICATION_CREDENTIALS": str(_CREDENTIAL_PATH)},
            files=[],
        )
        return _CredentialLease(self.lifecycle, credential)


class _InjectApi:
    def __init__(self) -> None:
        self.events: list[tuple[str, str, dict[str, Any]]] = []

    def resolve_attachment_secret(
        self, inject_id: str, reference: str, authorisation_code: str
    ) -> dict[str, Any]:
        del inject_id, authorisation_code
        assert reference == ATTACHMENT.reference
        return GCP_PAYLOAD

    def execution_reception(self, *, inject_id: str, data: dict[str, Any]) -> None:
        self.events.append(("reception", inject_id, data))

    def execution_callback(self, *, inject_id: str, data: dict[str, Any]) -> None:
        self.events.append(("callback", inject_id, data))


class _Helper:
    def __init__(self) -> None:
        self.api = type("Api", (), {})()
        self.api.inject = _InjectApi()
        self.injector_logger = RecordingLogger()


def _config() -> ConfigLoader:
    return ConfigLoader.model_construct(
        openaev=ConfigLoaderOAEV(
            url="http://127.0.0.1:8080", token="runtime-placeholder"
        ),
        injector=InjectorConfigOverride(id="injector-test"),
        prowler=ProwlerConfig(executable_path="/fake/prowler"),
    )


def _message(route: str, service: str, content: dict[str, object]) -> dict[str, object]:
    return {
        "injection": {
            "inject_id": f"inject-{service}",
            "injector_contract_id": str(stable_contract_id(route)),
            "inject_content": content,
        },
        "attachments": ATTACHMENTS,
    }


@pytest.mark.parametrize(("route", "service"), _ROUTES)
def test_runtime_one_call_exact_service_argv_lease_outputs_and_canaries(
    route: str,
    service: str,
    gcp_form: dict[str, object],
    gcp_ocsf_record_factory: Any,
) -> None:
    """The full runtime uses one fake execution and cleans credential resources."""
    from prowler.injector import ProwlerInjector

    callback_name = f"CALLBACK-CANARY-{service}"
    finding_name = f"FINDING-CANARY-{service}"
    records = [
        gcp_ocsf_record_factory(callback_name, status="PASS"),
        gcp_ocsf_record_factory(finding_name, status="FAIL"),
        gcp_ocsf_record_factory("excluded", provider="aws", status="FAIL"),
    ]
    lifecycle: list[str] = []
    engine = _Engine(json.dumps(records).encode(), lifecycle)
    engine_factory = _EngineFactory(engine)
    leases = _CredentialLeaseFactory(lifecycle)
    contract = _contract(route)
    contract._client_factory = ProwlerClientFactory(engine_factory, leases)
    helper = _Helper()
    ProwlerInjector(_config(), helper).process_message(
        _message(route, service, gcp_form)
    )

    assert engine_factory.calls == 1
    assert len(engine.requests) == 1
    assert tuple(engine.requests[0].arguments) == (
        "gcp",
        "--credentials-file",
        str(_CREDENTIAL_PATH),
        "--project-id",
        PROJECT_ID,
        "--services",
        service,
        "--output-directory",
        engine.requests[0].arguments[
            engine.requests[0].arguments.index("--output-directory") + 1
        ],
        "--output-filename",
        "findings",
        "-z",
        "-b",
        "--no-color",
        "-M",
        "json-ocsf",
    )
    assert "-c" not in engine.requests[0].arguments
    assert len(leases.calls) == 1
    assert isinstance(leases.calls[0][0], GcpServiceAccountSecret)
    assert leases.calls[0][1] == ATTACHMENT.reference
    assert lifecycle == ["materialize", "engine", "cleanup"]
    assert tuple(event[0] for event in helper.api.inject.events) == (
        "reception",
        "callback",
    )
    callback = helper.api.inject.events[1][2]
    assert callback["execution_status"] == "SUCCESS"
    mapped_names = (callback_name, finding_name)
    structured = json.loads(callback["execution_output_structured"])
    assert tuple(json.loads(item)["value"] for item in structured["findings"]) == (
        mapped_names
    )
    assert tuple(item["name"] for item in structured["vulnerabilities"]) == (
        finding_name,
    )
    assert all(name in callback["execution_message"] for name in mapped_names)
    raw_section_index = callback["execution_message"].index(
        "[PROWLER] Raw OCSF evidence (bounded preview)"
    )
    assert "excluded" not in callback["execution_message"][:raw_section_index]
    assert PROJECT_ID in callback["execution_message"]
    callback_excluded_canaries = (
        SERVICE_ACCOUNT_CANARY,
        "PROCESS-ARGV-CANARY",
        "PROCESS-ENV-NAME-CANARY",
        "PROCESS-ENV-VALUE-CANARY",
        "PROCESS-STDOUT-CANARY",
        "PROCESS-STDERR-CANARY",
        "/tmp/PROCESS-WORKDIR-CANARY",  # noqa: S108 - deliberate leak canary
        str(_CREDENTIAL_PATH),
        "EXCEPTION-FIELD-CANARY",
        "EXCEPTION-VALUE-CANARY",
    )
    assert all(
        str(marker) not in json.dumps(callback) for marker in callback_excluded_canaries
    )

    logs = helper.injector_logger.events
    assert tuple((event.level, event.message) for event in logs) == (
        ("info", _ASSESSMENT_RECEIVED),
        ("debug", _RECEPTION_ACKNOWLEDGED),
        ("debug", _CONTRACT_RESOLVED),
        ("debug", _ASSESSMENT_VALIDATED),
        ("info", _CREDENTIAL_RESOLVED),
        ("info", _EXECUTION_STARTED),
        ("info", _ASSESSMENT_SUCCEEDED),
        ("debug", _CALLBACK_COMPLETED),
    )
    assert [event.metadata["stage"] for event in logs if event.metadata] == [
        "message_reception",
        "reception_acknowledged",
        "contract_resolution",
        "input_validation",
        "credential_resolution",
        "assessment_execution",
        "assessment_completion",
        "callback",
    ]
    assert all(event.metadata is not None for event in logs)
    assert all(
        event.metadata["inject_id"] == f"inject-{service}"
        for event in logs
        if event.metadata
    )
    assert all(
        0 <= event.metadata["elapsed_ms"] <= 86_400_000
        for event in logs
        if event.metadata
    )
    identifier = str(stable_contract_id(route))
    for event in logs[2:]:
        assert event.metadata is not None
        assert event.metadata["contract_id"] == identifier
        assert event.metadata["route"] == route
        assert event.metadata["provider"] == "gcp"
    validated = logs[3].metadata
    assert validated is not None
    assert validated["credential_reference_present"] is True
    for event in logs[4:]:
        assert event.metadata is not None
        assert event.metadata["gcp_project_id"] == PROJECT_ID
        assert event.metadata["credential_secret_type"] == "GCP_SERVICE_ACCOUNT"
    success_metadata = logs[6].metadata
    assert success_metadata is not None
    assert success_metadata["status"] == "SUCCESS"
    assert success_metadata["finding_count"] == 2
    assert success_metadata["vulnerability_count"] == 1
    assert success_metadata["raw_record_count"] == 3
    assert success_metadata["raw_output_bytes"] == len(engine.payload)
    callback_metadata = logs[7].metadata
    assert callback_metadata is not None
    assert callback_metadata["assessment_status"] == "SUCCESS"
    assert callback_metadata["delivery_status"] == "SUCCESS"
    assert "status" not in callback_metadata
    assert "attempted_status" not in callback_metadata
    log_excluded_canaries = (
        *callback_excluded_canaries,
        callback_name,
        finding_name,
    )
    assert all(str(marker) not in repr(logs) for marker in log_excluded_canaries)

    invalid_helper = _Helper()
    ProwlerInjector(_config(), invalid_helper).process_message(
        _message(
            route,
            service,
            {
                **gcp_form,
                "EXCEPTION-FIELD-CANARY": "EXCEPTION-VALUE-CANARY",
            },
        )
    )

    assert tuple(event[0] for event in invalid_helper.api.inject.events) == (
        "reception",
        "callback",
    )
    invalid_callback = invalid_helper.api.inject.events[1][2]
    assert invalid_callback["execution_status"] == "ERROR"
    assert all(
        str(marker) not in json.dumps(invalid_callback)
        for marker in log_excluded_canaries
    )
    assert engine_factory.calls == 1
    assert lifecycle == ["materialize", "engine", "cleanup"]

    invalid_logs = invalid_helper.injector_logger.events
    assert tuple((event.level, event.message) for event in invalid_logs) == (
        ("info", _ASSESSMENT_RECEIVED),
        ("debug", _RECEPTION_ACKNOWLEDGED),
        ("debug", _CONTRACT_RESOLVED),
        ("error", _ASSESSMENT_FAILED),
        ("debug", _CALLBACK_COMPLETED),
    )
    assert [event.metadata["stage"] for event in invalid_logs if event.metadata] == [
        "message_reception",
        "reception_acknowledged",
        "contract_resolution",
        "input_validation",
        "callback",
    ]
    assert all(event.metadata is not None for event in invalid_logs)
    assert all(
        event.metadata["inject_id"] == f"inject-{service}"
        for event in invalid_logs
        if event.metadata
    )
    assert all(
        0 <= event.metadata["elapsed_ms"] <= 86_400_000
        for event in invalid_logs
        if event.metadata
    )
    for event in invalid_logs[2:]:
        assert event.metadata is not None
        assert event.metadata["contract_id"] == identifier
        assert event.metadata["route"] == route
        assert event.metadata["provider"] == "gcp"
    failure_metadata = invalid_logs[3].metadata
    assert failure_metadata is not None
    assert failure_metadata["status"] == "ERROR"
    assert failure_metadata["stage"] == "input_validation"
    assert failure_metadata["failure_kind"] == "invalid_input"
    assert failure_metadata["failure_summary"] == "The assessment input was invalid."
    assert failure_metadata["operator_guidance"] == (
        "Correct the listed assessment fields and retry."
    )
    assert failure_metadata["issues"] == [
        {
            "location": ["gcp", "unrecognized_field"],
            "type": "extra_forbidden",
        },
    ]
    assert failure_metadata["issues_truncated"] is True
    assert invalid_logs[3].exc_info is False
    invalid_callback_metadata = invalid_logs[4].metadata
    assert invalid_callback_metadata is not None
    assert invalid_callback_metadata["assessment_status"] == "ERROR"
    assert invalid_callback_metadata["delivery_status"] == "SUCCESS"
    assert "status" not in invalid_callback_metadata
    assert "attempted_status" not in invalid_callback_metadata
    assert all(
        str(marker) not in repr(invalid_logs) for marker in log_excluded_canaries
    )


def test_existing_check_filter_argv_is_unchanged(
    gcp_form: dict[str, object], gcp_ocsf_record_factory: Any
) -> None:
    """The selector seam does not repurpose or remove CHK.004 check filtering."""
    lifecycle: list[str] = []
    engine = _Engine(
        json.dumps([gcp_ocsf_record_factory("existing")]).encode(), lifecycle
    )
    leases = _CredentialLeaseFactory(lifecycle)
    factory = ProwlerClientFactory(_EngineFactory(engine), leases)
    provider = _resolved_gcp(_contract("gcp"), gcp_form)

    factory.run(
        ProwlerConfig(executable_path="/fake/prowler"),
        provider,
        check_filters=("check-one",),
    )

    check_index = engine.requests[0].arguments.index("-c")
    assert tuple(engine.requests[0].arguments[check_index : check_index + 2]) == (
        "-c",
        "check-one",
    )
    assert "--services" not in engine.requests[0].arguments
    assert lifecycle == ["materialize", "engine", "cleanup"]


def test_gcp_service_selector_rejects_aws_before_credential_or_engine() -> None:
    """Provider/selector combinations are validated before credentials or CLI use."""
    lifecycle: list[str] = []
    engine = _Engine(b"[]", lifecycle)
    leases = _CredentialLeaseFactory(lifecycle)
    factory = ProwlerClientFactory(_EngineFactory(engine), leases)
    provider = parsed_input("aws")

    with pytest.raises(ValueError, match="GCP service selector"):
        factory.run(ProwlerConfig(), provider, service_selector=cast(Any, "compute"))

    assert leases.calls == []
    assert engine.requests == []
    assert lifecycle == []
