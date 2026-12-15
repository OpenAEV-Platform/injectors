"""Shared test builders for credential-reference provider inputs.

Every provider input carries a credential reference: the credential, and the
account, region, subscription, project, and endpoint it provides, are never
form values. Tests that need a provider input use these builders instead of
spelling out a form.
"""

from __future__ import annotations

from pyoaev.credential import (  # type: ignore[import-untyped]
    AwsAccessKeySecret,
    AzureServicePrincipalSecret,
    CredentialAttachment,
    GcpServiceAccountSecret,
    ResolvedSecret,
)

from prowler.models.provider_inputs import (
    AwsProviderInput,
    AzureProviderInput,
    GcpProviderInput,
    KubernetesProviderInput,
    ProviderInput,
    validate_provider_input,
)

REFERENCE = "3f1c1e5e-0000-4000-8000-000000000001"
AUTHORISATION_CODE = "AUTHORISATION-CODE-CANARY"
ATTACHMENT = CredentialAttachment(REFERENCE, AUTHORISATION_CODE)

AWS_ACCOUNT_ID = "123456789012"
AWS_REGION = "eu-west-1"
AZURE_SUBSCRIPTION_ID = "subscription-id"
GCP_PROJECT_ID = "project-id"

PROVIDER_CLASSES: dict[str, type[ProviderInput]] = {
    "aws": AwsProviderInput,
    "azure": AzureProviderInput,
    "gcp": GcpProviderInput,
    "kubernetes": KubernetesProviderInput,
}


def resolved_secret(provider: str) -> ResolvedSecret | None:
    """Return a complete resolved credential of the provider (None: Kubernetes)."""
    if provider == "aws":
        return AwsAccessKeySecret(
            aws_access_key_id="ACCESS-KEY-CANARY",
            aws_secret_access_key="SECRET-KEY-CANARY",
            aws_default_region=AWS_REGION,
            aws_account_id=AWS_ACCOUNT_ID,
        )
    if provider == "azure":
        return AzureServicePrincipalSecret(
            azure_environment="AzureCloud",
            azure_client_id="CLIENT-ID-CANARY",
            azure_client_secret="CLIENT-SECRET-CANARY",
            azure_tenant_id="TENANT-ID-CANARY",
            azure_subscription_id=AZURE_SUBSCRIPTION_ID,
        )
    if provider == "gcp":
        return GcpServiceAccountSecret(
            gcp_scope="https://www.googleapis.com/auth/cloud-platform",
            gcp_private_key_json=b'{"type": "service_account"}',
            gcp_project_id=GCP_PROJECT_ID,
        )
    return None


def parsed_input(provider: str) -> ProviderInput:
    """Return the validated, still unresolved input of the provider."""
    return validate_provider_input({"provider": provider}, ATTACHMENT)


def resolved_input(provider: str) -> ProviderInput:
    """Return the input of the provider holding its resolved credential."""
    parsed = parsed_input(provider)
    secret = resolved_secret(provider)
    return parsed if secret is None else parsed.with_resolved_secret(secret)
