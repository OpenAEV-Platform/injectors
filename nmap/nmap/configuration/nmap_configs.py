"""Configuration of the Nmap injector (deployment level)."""

from typing import Optional

from pydantic import Field, NonNegativeInt, PositiveInt, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Built-in safe defaults applied when an inject leaves the field empty.
DEFAULT_HOST_TIMEOUT_SECONDS = 300
DEFAULT_MAX_RETRIES = 2
# Fits the host timeout above: the timeout runs for a whole batch at once, and a batch
# where nothing answers is 64 hosts x 1,000 ports x 2 probes = 128,000 probes, sent in
# 256 s at this rate.
DEFAULT_MIN_RATE = 500


class ConfigLoaderNmap(BaseSettings):
    """Nmap configurations."""

    model_config = SettingsConfigDict(extra="ignore")

    default_host_timeout_seconds: NonNegativeInt = Field(
        default=DEFAULT_HOST_TIMEOUT_SECONDS,
        le=86400,
        description=(
            "--host-timeout applied when an inject leaves 'Give up on a host after' "
            "empty, in seconds: nmap gives up on a host that has not finished after "
            "this time. An explicit value on the inject (0 included) wins. 0 here "
            "means no default (nmap's own: unbounded)."
        ),
    )

    default_max_retries: NonNegativeInt = Field(
        default=DEFAULT_MAX_RETRIES,
        le=10,
        description=(
            "--max-retries applied when an inject leaves 'Max retries per port' "
            "empty. An explicit value on the inject (0 included) wins."
        ),
    )

    default_min_rate: NonNegativeInt = Field(
        default=DEFAULT_MIN_RATE,
        le=100000,
        description=(
            "--min-rate applied to the TCP contracts when an inject leaves 'Min "
            "packets per second' empty: without it nmap slows down when nothing "
            "answers and cuts the hosts at the host timeout. Not applied to the UDP "
            "contracts, nor with the timing templates T0, T1 and T2. An explicit "
            "value on the inject wins (0: no minimum). 0 here means no default."
        ),
    )

    scan_timeout: Optional[PositiveInt] = Field(
        default=None,
        description=(
            "Hard ceiling in seconds for a whole Nmap run. When exceeded, nmap is "
            "terminated, the hosts it finished are reported, the others are marked "
            "not scanned (scan time limit reached) and the inject ends WARNING "
            "(ERROR when no host was scanned). Unset (default): derived from the "
            "platform's inject execution threshold (runtime setting "
            "inject_execution_threshold_minutes) minus 60 s, or 540 s when the "
            "platform does not expose it. An inject may set its own ceiling with "
            "the scan_timeout_seconds field. Any ceiling is capped below the "
            "platform threshold, past which the platform no longer accepts the "
            "results."
        ),
    )

    @field_validator(
        "default_host_timeout_seconds",
        "default_max_retries",
        "default_min_rate",
        "scan_timeout",
        mode="before",
    )
    @classmethod
    def empty_is_unset(cls, value, info):
        # docker-compose passes NMAP_X=${NMAP_X}: an unset variable arrives as ""
        # and means "keep the built-in default".
        if isinstance(value, str) and not value.strip():
            return cls.model_fields[info.field_name].default
        return value
