"""Strict, secret-safe provider inputs of the OpenAEV form contracts.

Every provider input holds a credential reference: the credential itself, and
the account, region, subscription, project, and endpoint it carries, are
resolved just in time from the reference and never come from the form.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Annotated, Any, Literal, NoReturn, Self
from urllib.parse import urlsplit

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    InstanceOf,
    TypeAdapter,
    ValidationError,
)
from pyoaev.credential import CredentialAttachment, ResolvedSecret

# pyoaev fixes this key on every credential reference element: it is the
# location reported when an inject carries no credential.
_CREDENTIAL_REFERENCE_LOCATION = "credential_reference"


def _aws_endpoint_origin(value: str) -> str | None:
    """Reduce an AWS endpoint override to scheme and authority."""
    from prowler.injector.failure_taxonomy import _safe_text

    try:
        endpoint = urlsplit(value)
        host = endpoint.hostname
        if endpoint.scheme.lower() not in {"http", "https"} or host is None:
            return None
        normalized_host = host.lower()
        if ":" in normalized_host:
            normalized_host = f"[{normalized_host}]"
        authority = normalized_host
        if endpoint.port is not None:
            authority = f"{authority}:{endpoint.port}"
        return _safe_text(f"{endpoint.scheme.lower()}://{authority}")
    except Exception:
        return None


def _aws_scope_log_metadata(
    aws_account_id: object, aws_region: object, aws_endpoint_url: str | None
) -> dict[str, object]:
    """Return the log-safe AWS account, region, and endpoint facts."""
    from prowler.injector.failure_taxonomy import _safe_text

    metadata: dict[str, object] = {}
    if isinstance(aws_account_id, str):
        metadata["aws_account_id"] = _safe_text(aws_account_id)
    if isinstance(aws_region, str):
        metadata["aws_region"] = _safe_text(aws_region)
    if aws_endpoint_url is None:
        metadata["aws_endpoint_override_present"] = False
        return metadata
    endpoint = _safe_text(aws_endpoint_url)
    metadata["aws_endpoint_override_present"] = True
    origin = _aws_endpoint_origin(endpoint)
    if origin is not None:
        metadata["aws_endpoint_origin"] = origin
    return metadata


class ImmutableProviderInput(BaseModel):
    """Provider boundary that rejects assignment without retaining its value."""

    model_config = ConfigDict(
        extra="forbid", strict=True, hide_input_in_errors=True, frozen=True
    )

    def __setattr__(self, name: str, value: Any) -> NoReturn:
        """Reject all post-construction assignment with a value-free error."""
        raise TypeError("Provider inputs are immutable")


class CredentialReferenceProviderInput(ImmutableProviderInput):
    """Provider input whose credential is resolved from an inject reference.

    The credential is resolved just in time from ``credential_attachment``,
    then held in ``resolved_secret`` for the duration of the execution only.
    Neither is ever serialized, and pyoaev keeps the authorisation code and the
    secret values out of their ``repr``.
    """

    credential_attachment: Annotated[CredentialAttachment, Field(exclude=True)]
    resolved_secret: Annotated[
        InstanceOf[ResolvedSecret] | None, Field(exclude=True, repr=False)
    ] = None

    def with_resolved_secret(self, resolved_secret: ResolvedSecret) -> Self:
        """Return a copy holding the secret resolved for this execution."""
        return self.model_copy(update={"resolved_secret": resolved_secret})

    def scope_value(self, secret_field: str) -> str | None:
        """Return one scope value of the credential: region, subscription..."""
        value = getattr(self.resolved_secret, secret_field, None)
        return value if isinstance(value, str) and value else None

    def missing_scope_fields(self) -> tuple[str, ...]:
        """Return the scope fields the resolved credential does not provide.

        The region, subscription, and project come from the credential only.
        """
        return ()

    def reference_log_metadata(self) -> dict[str, object]:
        """Return the log-safe facts about the credential reference."""
        from prowler.injector.failure_taxonomy import _safe_text

        metadata: dict[str, object] = {
            "credential_reference_present": True,
            "credential_reference": _safe_text(self.credential_attachment.reference),
        }
        if self.resolved_secret is not None:
            metadata["credential_secret_type"] = self.resolved_secret.secret_type.value
        return metadata

    def safe_log_metadata(self) -> dict[str, object]:
        """Return the log-safe metadata facts for this provider input."""
        return self.reference_log_metadata()


class AwsProviderInput(CredentialReferenceProviderInput):
    """AWS provider input: the account and the endpoint come from the credential."""

    provider: Literal["aws"]

    @property
    def effective_aws_account_id(self) -> str | None:
        """Return the account of the credential, when it names one."""
        return self.scope_value("aws_account_id")

    @property
    def effective_aws_endpoint_url(self) -> str | None:
        """Return the endpoint override of the credential, when it has one."""
        return self.scope_value("aws_endpoint_url")

    def missing_scope_fields(self) -> tuple[str, ...]:
        """Return ``aws_region`` when the credential has no region."""
        return () if self.scope_value("aws_default_region") else ("aws_region",)

    def safe_log_metadata(self) -> dict[str, object]:
        """Return the log-safe metadata facts for this AWS input."""
        metadata = _aws_scope_log_metadata(
            self.effective_aws_account_id,
            self.scope_value("aws_default_region"),
            self.effective_aws_endpoint_url,
        )
        metadata.update(self.reference_log_metadata())
        return metadata


class AzureProviderInput(CredentialReferenceProviderInput):
    """Azure provider input: the cloud environment comes from the credential."""

    provider: Literal["azure"]

    def missing_scope_fields(self) -> tuple[str, ...]:
        """Return ``azure_subscription_id`` when the credential has none."""
        if self.scope_value("azure_subscription_id"):
            return ()
        return ("azure_subscription_id",)

    def safe_log_metadata(self) -> dict[str, object]:
        """Return the log-safe metadata facts for this Azure input."""
        from prowler.injector.failure_taxonomy import _safe_text

        metadata = self.reference_log_metadata()
        subscription = self.scope_value("azure_subscription_id")
        if subscription is not None:
            metadata["azure_subscription_id"] = _safe_text(subscription)
        environment = getattr(self.resolved_secret, "azure_environment", None)
        if isinstance(environment, str):
            metadata["azure_provider"] = _safe_text(environment)
        return metadata


class GcpProviderInput(CredentialReferenceProviderInput):
    """GCP provider input: the project comes from the credential."""

    provider: Literal["gcp"]

    def missing_scope_fields(self) -> tuple[str, ...]:
        """Return ``gcp_project_id`` when the credential has no project."""
        return () if self.scope_value("gcp_project_id") else ("gcp_project_id",)

    def safe_log_metadata(self) -> dict[str, object]:
        """Return the log-safe metadata facts for this GCP input."""
        from prowler.injector.failure_taxonomy import _safe_text

        metadata = self.reference_log_metadata()
        project = self.scope_value("gcp_project_id")
        if project is not None:
            metadata["gcp_project_id"] = _safe_text(project)
        return metadata


class KubernetesProviderInput(CredentialReferenceProviderInput):
    """Kubernetes provider input: the kubeconfig comes from the credential.

    The context is the ``current-context`` of that kubeconfig.
    """

    provider: Literal["kubernetes"]


ProviderInput = Annotated[
    AwsProviderInput | AzureProviderInput | GcpProviderInput | KubernetesProviderInput,
    Field(discriminator="provider"),
]

PROVIDER_INPUT_ADAPTER: TypeAdapter[ProviderInput] = TypeAdapter(
    ProviderInput,
    config=ConfigDict(hide_input_in_errors=True),
)


@dataclass(frozen=True)
class ProviderInputIssue:
    """Value-free location and category of one rejected provider input."""

    location: tuple[str, ...]
    error_type: str


class ProviderInputError(ValueError):
    """Provider input rejection that never retains submitted values."""

    def __init__(self, issues: tuple[ProviderInputIssue, ...]) -> None:
        """Retain only the structural location and category of each issue."""
        self.issues = issues
        summary = ", ".join(
            f"{'.'.join(issue.location)}:{issue.error_type}" for issue in issues
        )
        super().__init__(f"Invalid provider input ({summary})")


def validate_provider_input(
    candidate: Mapping[str, object],
    credential_attachment: CredentialAttachment | None,
) -> ProviderInput:
    """Validate one form candidate against the provider model of its credential.

    An inject without a credential reference is rejected: the credential is
    the only source of the provider access. A candidate that does not match
    the model raises a value-free ``ProviderInputError``.

    Pydantic's structured errors keep rejected inputs even when they are hidden
    from the rendered message, so they never leave this boundary. The error is
    raised outside the handler so it does not chain the original exception.
    """
    if credential_attachment is None:
        raise ProviderInputError(
            (ProviderInputIssue((_CREDENTIAL_REFERENCE_LOCATION,), "missing"),)
        )
    try:
        return PROVIDER_INPUT_ADAPTER.validate_python(
            {**candidate, "credential_attachment": credential_attachment}
        )
    except ValidationError as error:
        issues = tuple(
            ProviderInputIssue(
                tuple(str(part) for part in item["loc"]),
                item["type"],
            )
            for item in error.errors(
                include_url=False, include_context=False, include_input=False
            )
        )
    raise ProviderInputError(issues)
