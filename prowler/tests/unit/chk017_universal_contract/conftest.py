"""Local CHK.017 universal-contract fixtures."""

import pytest


@pytest.fixture
def provider_forms() -> dict[str, dict[str, str]]:
    """Return one valid provider form per universal provider choice.

    Every provider is credential-only: its access comes from the credential
    attachment, so a valid form has no provider field of its own.
    """
    return {provider: {} for provider in ("aws", "azure", "gcp", "kubernetes")}
