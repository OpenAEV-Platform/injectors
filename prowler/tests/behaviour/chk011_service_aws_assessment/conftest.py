"""Local deterministic CHK.011 fixtures."""

from dataclasses import dataclass, field
from typing import Any

import pytest

from tests.support import ATTACHMENT


@dataclass(frozen=True)
class RecordedLog:
    """One AppLogger-compatible call captured without formatting side effects."""

    level: str
    message: str
    metadata: dict[str, object] | None = None
    exc_info: bool | None = None


class _RecordingLocalLogger:
    """Capture the direct standard-library ERROR path used by the injector."""

    def __init__(self, events: list[RecordedLog]) -> None:
        self._events = events

    def error(
        self,
        message: str,
        *,
        exc_info: bool,
        extra: dict[str, object],
    ) -> None:
        """Record safe ERROR metadata in the same shape accepted by AppLogger."""
        attributes = extra.get("attributes")
        metadata = dict(attributes) if isinstance(attributes, dict) else None
        self._events.append(RecordedLog("error", message, metadata, exc_info))


@dataclass
class RecordingLogger:
    """Record the lifecycle logger surface exposed by the OpenAEV helper."""

    events: list[RecordedLog] = field(default_factory=list)

    def __post_init__(self) -> None:
        """Attach the direct ERROR surface to the shared event stream."""
        self.local_logger = _RecordingLocalLogger(self.events)

    def debug(self, message: str, metadata: dict[str, object]) -> None:
        """Record one DEBUG lifecycle event."""
        self.events.append(RecordedLog("debug", message, metadata))

    def info(self, message: str, metadata: dict[str, object] | None = None) -> None:
        """Record one INFO lifecycle event."""
        self.events.append(RecordedLog("info", message, metadata))

    def warning(self, message: str) -> None:
        """Record one WARNING lifecycle event."""
        self.events.append(RecordedLog("warning", message))


ACCESS_KEY_CANARY = "CANARY-ACCESS-KEY"
SECRET_KEY_CANARY = "CANARY-SECRET-KEY"
SESSION_TOKEN_CANARY = "CANARY-SESSION-TOKEN"
ENDPOINT_URL = "https://aws.internal.example:8443"
AWS_PAYLOAD: dict[str, Any] = {
    "type": "AWS_ACCESS_KEY",
    "value": {
        "aws_access_key_id": ACCESS_KEY_CANARY,
        "aws_secret_access_key": SECRET_KEY_CANARY,
        "aws_session_token": SESSION_TOKEN_CANARY,
        "aws_default_region": "eu-west-1",
        "aws_account_id": "123456789012",
        "aws_endpoint_url": ENDPOINT_URL,
    },
}
ATTACHMENTS = {
    "credential_references": [ATTACHMENT.reference],
    "authorisation_code": ATTACHMENT.authorisation_code,
}


@pytest.fixture
def aws_form() -> dict[str, object]:
    """Return the AWS form input: the credential picker is its only field."""
    return {}


@pytest.fixture
def ocsf_record_factory() -> Any:
    """Build one complete minimal OCSF record."""

    def build(
        title: str, *, provider: str = "aws", status: str = "FAIL"
    ) -> dict[str, Any]:
        if status == "PASS":
            record_status, status_code = "New", "PASS"
        elif status == "MUTED":
            record_status, status_code = "Suppressed", "FAIL"
        else:
            record_status, status_code = "New", status
        return {
            "finding_info": {
                "uid": f"check-{title}",
                "title": title,
                "desc": f"Description {title}",
            },
            "status": record_status,
            "status_code": status_code,
            "severity": "High",
            "resources": [{"uid": f"asset-{title}", "name": f"Asset {title}"}],
            "cloud": {
                "provider": provider,
                "region": "eu-west-1",
                "account": {"uid": "123456789012"},
            },
            "unmapped": {"compliance": ["cis", "nis2"]},
            "remediation": {
                "desc": f"Remediate {title}",
                "references": ["https://example.invalid/remediation"],
            },
        }

    return build
