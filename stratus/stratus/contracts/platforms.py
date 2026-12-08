"""Platform definitions for the Stratus Red Team injector.

Each :class:`PlatformSpec` is the single source of truth for one Stratus
platform: its label, the credential provider its contracts ask a credential
for, and the scope values (region, subscription, project) the credential may
omit.

Technique -> platform is keyed on ``PlatformSpec.key``, which matches the
Stratus platform prefix of a technique id (``aws``, ``azure``, ``entra-id``,
``gcp``, ``k8s``, ``eks``).
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

# Stable identifiers for the per-platform "custom technique" contracts. Keep
# these constant across releases so a stored inject stays matched to its
# contract. The per-technique contracts derive their ids deterministically from
# the technique id (see ``technique_contract_id`` in the contracts package).
AWS_CUSTOM_CONTRACT = "5ca462c2-9f39-47e2-9a23-94f39dd725e4"
AZURE_CUSTOM_CONTRACT = "ff8faa94-d46f-4a81-be17-c39d9a0a7902"
ENTRA_CUSTOM_CONTRACT = "f147f501-7763-4a0f-8df2-a57fe61afa74"
GCP_CUSTOM_CONTRACT = "14d97434-2986-4432-af05-f7b8dcb7470b"
K8S_CUSTOM_CONTRACT = "6a1b57df-491f-4729-bcf3-e476b58f9381"
EKS_CUSTOM_CONTRACT = "cf21d35a-d2ea-4a96-8660-ebedc56cd625"


@dataclass(frozen=True)
class ScopeField:
    """A non-secret scope value a resolved credential may carry.

    The value is read from the credential, as this attribute. When the
    credential omits it, the ``default`` is exported to ``env_vars``; without a
    default, a ``mandatory`` one ends the execution and an optional one is left
    unset.
    """

    attribute: str
    label: str
    mandatory: bool = True
    env_vars: Tuple[str, ...] = ()
    default: Optional[str] = None


@dataclass(frozen=True)
class PlatformSpec:
    key: str
    custom_contract_id: str
    label: str
    # Provider whose credential type a credential reference must resolve to, in
    # the pyoaev mapping shared with the contract field. A provider with no
    # credential type (Kubernetes) leaves the picker unfiltered: the user picks
    # any credential suited to their installation.
    credential_provider: str
    credential_type_checked: bool = True
    scope: List[ScopeField] = field(default_factory=list)


_AWS_SCOPE = [
    ScopeField(
        attribute="aws_default_region",
        label="AWS Region",
        mandatory=False,
        env_vars=("AWS_REGION", "AWS_DEFAULT_REGION"),
        default="us-east-1",
    )
]

PLATFORMS: List[PlatformSpec] = [
    PlatformSpec("aws", AWS_CUSTOM_CONTRACT, "AWS", "aws", scope=_AWS_SCOPE),
    PlatformSpec(
        "azure",
        AZURE_CUSTOM_CONTRACT,
        "Azure",
        "azure",
        scope=[ScopeField("azure_subscription_id", "Azure Subscription ID")],
    ),
    # Entra ID declares no credential type on its contract but authenticates
    # with an Azure credential.
    PlatformSpec(
        "entra-id",
        ENTRA_CUSTOM_CONTRACT,
        "Entra ID",
        "azure",
        scope=[
            ScopeField(
                "azure_subscription_id", "Azure Subscription ID", mandatory=False
            )
        ],
    ),
    PlatformSpec(
        "gcp",
        GCP_CUSTOM_CONTRACT,
        "Google Cloud Platform",
        "gcp",
        scope=[ScopeField("gcp_project_id", "GCP Project ID")],
    ),
    # No credential type maps to Kubernetes: the contract picker has no type
    # filter, and the resolved credential is not checked against a type.
    PlatformSpec(
        "k8s",
        K8S_CUSTOM_CONTRACT,
        "Kubernetes",
        "k8s",
        credential_type_checked=False,
    ),
    # EKS techniques authenticate to AWS and then to the cluster; they use the
    # same AWS credentials as the AWS platform.
    PlatformSpec("eks", EKS_CUSTOM_CONTRACT, "Amazon EKS", "eks", scope=_AWS_SCOPE),
]

PLATFORMS_BY_KEY: Dict[str, PlatformSpec] = {p.key: p for p in PLATFORMS}
