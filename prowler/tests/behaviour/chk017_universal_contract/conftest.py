"""Local deterministic CHK.017 universal-contract fixtures."""

from collections.abc import Callable
from typing import Any

import pytest


def _ocsf_record(title: str, provider: str, status_code: str) -> dict[str, Any]:
    """Build one minimal valid CHK.005 source record."""
    return {
        "finding_info": {
            "uid": f"check-{title.lower().replace(' ', '-')}",
            "title": title,
            "desc": f"Description for {title}",
        },
        "status": "New",
        "status_code": status_code,
        "severity": "High",
        "resources": [{"uid": "asset-id", "name": "asset-name"}],
        "cloud": {
            "provider": provider,
            "region": "eu-west-1",
            "account": {"uid": "account-placeholder"},
        },
        "remediation": {"desc": "Remediate safely", "references": []},
    }


@pytest.fixture
def ocsf_record_factory() -> Callable[[str, str, str], dict[str, Any]]:
    """Return a factory for minimal valid CHK.005 source records."""

    def make(title: str, provider: str, status_code: str = "PASS") -> dict[str, Any]:
        """Create one record for the given provider."""
        return _ocsf_record(title, provider, status_code)

    return make
