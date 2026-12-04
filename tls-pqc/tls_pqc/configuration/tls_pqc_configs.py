"""Configuration of the TLS and post-quantum readiness injector (deployment level)."""

from typing import Optional

from pydantic import Field, PositiveInt, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

DEFAULT_PROBE_TIMEOUT_SECONDS = 10


class ConfigLoaderTlsPqc(BaseSettings):
    """TLS and post-quantum readiness configurations."""

    model_config = SettingsConfigDict(extra="ignore")

    default_probe_timeout_seconds: PositiveInt = Field(
        default=DEFAULT_PROBE_TIMEOUT_SECONDS,
        le=300,
        description=(
            "Timeout of one TLS handshake, in seconds, when an inject leaves "
            "'Timeout per handshake' empty. Each endpoint costs up to five "
            "handshakes (the main one, then one per TLS version)."
        ),
    )

    scan_timeout: Optional[PositiveInt] = Field(
        default=None,
        description=(
            "Hard ceiling in seconds for a whole run. The endpoints not reached "
            "before it are reported not checked and the inject ends WARNING. "
            "Unset (default): the platform's inject execution threshold minus "
            "60 s, or 540 s when the platform does not expose it."
        ),
    )

    @field_validator("default_probe_timeout_seconds", "scan_timeout", mode="before")
    @classmethod
    def empty_is_unset(cls, value, info):
        # docker-compose passes TLS_PQC_X=${TLS_PQC_X}: an unset variable arrives
        # as "" and means "keep the built-in default".
        if isinstance(value, str) and not value.strip():
            return cls.model_fields[info.field_name].default
        return value
