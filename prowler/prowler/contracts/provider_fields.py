"""Internal provider form-field declarations for Prowler contracts."""

from typing import Literal

from pyoaev.contracts.contract_config import ContractElement
from pyoaev.credential.utils import build_single_referenced_credential_element

ProviderName = Literal["aws", "azure", "gcp", "kubernetes"]
# Route identity also admits the universal route's "all" meta-provider,
# which selects a credential provider at parse time and has no fields itself.
RouteProviderName = Literal["aws", "azure", "gcp", "kubernetes", "all"]

# pyoaev fixes this key on every ContractReferencedCredential element, so the
# parse boundary can strip it by name without trusting the submitted form.
CREDENTIAL_REFERENCE_KEY = "credential_reference"

PROVIDER_LABELS: dict[ProviderName, str] = {
    "aws": "AWS",
    "azure": "Azure",
    "gcp": "GCP",
    "kubernetes": "Kubernetes",
}


def build_provider_fields(provider: ProviderName) -> list[ContractElement]:
    """Declare the form fields of a provider: its credential picker only.

    The picker is filtered on the platform credential type of the provider.
    Kubernetes has none: its picker lists every credential, and the user picks
    the one that fits their installation. The region, subscription, project,
    account, and endpoint all come from the credential.
    """
    reference = build_single_referenced_credential_element(provider)
    return [reference]
