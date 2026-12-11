"""Shared fixtures of the compliance behaviour suites (CHK.014 to CHK.016).

Every provider input carries a credential reference. The credential, and the
account, region, subscription, and project it provides, are resolved at run
time: the form only carries the credential picker.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from pyoaev.credential import (  # type: ignore[import-untyped]
    ResolvedSecret,
    parse_resolved_secret,
)
from tests.support import ATTACHMENT

from prowler._core.prowler_client import TemporaryCredentialLeaseFactory

ATTACHMENTS = {
    "credential_references": [ATTACHMENT.reference],
    "authorisation_code": ATTACHMENT.authorisation_code,
}

# One resolution payload per provider. No secret type carries a Kubernetes
# kubeconfig: a Kubernetes inject can only be given another type of credential.
PAYLOADS: dict[str, dict[str, Any]] = {
    "aws": {
        "type": "AWS_ACCESS_KEY",
        "value": {
            "aws_access_key_id": "CANARY-AWS-ACCESS",
            "aws_secret_access_key": "CANARY-AWS-SECRET",
            "aws_session_token": "CANARY-AWS-SESSION",
            "aws_default_region": "eu-west-1",
            "aws_account_id": "123456789012",
        },
    },
    "azure": {
        "type": "AZURE_SERVICE_PRINCIPAL",
        "value": {
            "azure_environment": "AzureCloud",
            "azure_client_id": "CANARY-AZURE-CLIENT",
            "azure_client_secret": "CANARY-AZURE-SECRET",
            "azure_tenant_id": "CANARY-AZURE-TENANT",
            "azure_subscription_id": "subscription-123",
        },
    },
    "gcp": {
        "type": "GCP_SERVICE_ACCOUNT",
        "value": {
            "gcp_scope": "googleapis.com",
            "gcp_project_id": "acme-prod",
            # base64 of {"private_key": "CANARY-GCP-SERVICE-ACCOUNT"}
            "gcp_private_key_json": (
                "eyJwcml2YXRlX2tleSI6ICJDQU5BUlktR0NQLVNFUlZJQ0UtQUNDT1VOVCJ9"
            ),
        },
    },
    "kubernetes": {
        "type": "USERNAME_PASSWORD",
        "value": {"username": "CANARY-KUBE-USER", "password": "CANARY-KUBE-PASSWORD"},
    },
}

# The credential values that must never reach a callback, a trace, or a log.
CANARIES: dict[str, tuple[str, ...]] = {
    "aws": ("CANARY-AWS-ACCESS", "CANARY-AWS-SECRET", "CANARY-AWS-SESSION"),
    "azure": ("CANARY-AZURE-CLIENT", "CANARY-AZURE-SECRET", "CANARY-AZURE-TENANT"),
    "gcp": ("CANARY-GCP-SERVICE-ACCOUNT",),
    "kubernetes": ("CANARY-KUBE-USER", "CANARY-KUBE-PASSWORD"),
}

# The scope of the credential that the callback trace names.
TRACE_IDENTIFIERS: dict[str, tuple[str, ...]] = {
    "aws": ("123456789012", "eu-west-1"),
    "azure": ("subscription-123", "AzureCloud"),
    "gcp": ("acme-prod",),
}

# The log-safe scope of the resolved credential, per provider.
SAFE_CONTEXT: dict[str, dict[str, object]] = {
    "aws": {
        "aws_account_id": "123456789012",
        "aws_region": "eu-west-1",
        "aws_endpoint_override_present": False,
        "credential_secret_type": "AWS_ACCESS_KEY",
    },
    "azure": {
        "azure_subscription_id": "subscription-123",
        "azure_provider": "AzureCloud",
        "credential_secret_type": "AZURE_SERVICE_PRINCIPAL",
    },
    "gcp": {
        "gcp_project_id": "acme-prod",
        "credential_secret_type": "GCP_SERVICE_ACCOUNT",
    },
}


def provider_forms() -> dict[str, dict[str, object]]:
    """Return the forms of all four providers: the credential picker is the only field."""
    return {name: {} for name in PAYLOADS}


def resolved_secret(provider_name: str) -> ResolvedSecret:
    """Return the resolved credential of the provider."""
    return parse_resolved_secret(
        PAYLOADS[provider_name], reference=ATTACHMENT.reference
    )


def resolved_provider(contract: Any, provider_name: str) -> Any:
    """Parse the form of the provider, then attach its resolved credential."""
    provider = contract.parse_input({}, credential_attachment=ATTACHMENT)
    return provider.with_resolved_secret(resolved_secret(provider_name))


class _TrackedLease:
    """Record the cleanup of a real materialized credential."""

    def __init__(self, lifecycle: list[str], lease: Any) -> None:
        self._lifecycle = lifecycle
        self._lease = lease
        self.credential = lease.credential

    def cleanup(self) -> None:
        self._lease.cleanup()
        self._lifecycle.append("cleanup")


class TrackingLeaseFactory(TemporaryCredentialLeaseFactory):
    """Materialize credentials for real, and record their lifecycle."""

    def __init__(self, lifecycle: list[str]) -> None:
        super().__init__()
        object.__setattr__(self, "lifecycle", lifecycle)
        object.__setattr__(self, "calls", [])
        object.__setattr__(self, "paths", [])

    def materialize(
        self, resolved_secret: ResolvedSecret, *, reference: str | None = None
    ) -> _TrackedLease:
        lease = super().materialize(resolved_secret, reference=reference)
        self.calls.append((resolved_secret, reference))
        self.paths.extend(str(Path(path)) for path in lease.credential.files)
        self.lifecycle.append("materialize")
        return _TrackedLease(self.lifecycle, lease)
