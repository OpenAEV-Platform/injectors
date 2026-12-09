"""Reading one line of NetExec output: ``PROTO/MODULE  IP  PORT  HOSTNAME  <rest>``."""

import re

_LINE_PREFIX = re.compile(
    r"^(?P<label>\S+)\s+"
    r"(?P<ip>\S+)\s+"
    r"(?P<port>\d+)\s+"
    r"(?P<hostname>\S+)\s+"
    r"(?P<rest>.*)$"
)

# Authentication confirmation:
#   [+] domain\user:secret   or   [+] domain\user:secret (Pwn3d!)
_AUTH_LINE = re.compile(r"\[\+\]\s+\S+\\\S+:\S+")
# The tried credentials after the result mark, with or without a domain.
_CREDENTIALS = re.compile(r"^(\[[-+]\]\s+)\S+:\S+")


def parse_line(raw: str) -> tuple[str, str, str, str]:
    """Return (label, ip, hostname, rest) or ("", "", "", rest) if unparseable."""
    m = _LINE_PREFIX.match(raw)
    if not m:
        return ("", "", "", raw.strip())
    return (
        m.group("label"),
        m.group("ip"),
        m.group("hostname"),
        m.group("rest").strip(),
    )


def is_auth_line(rest: str) -> bool:
    return bool(_AUTH_LINE.match(rest))


def is_banner_line(rest: str) -> bool:
    return rest.startswith("[*]")


def is_error_line(rest: str) -> bool:
    return rest.startswith("[-]")


def mask_credentials(rest: str) -> str:
    return _CREDENTIALS.sub(r"\1***", rest)
