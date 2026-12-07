"""Domain scope: is a host name the seed domain or one of its subdomains.

Shared by the discovery injectors (which split what they find by scope) and the
active checks (which never touch a host outside the scope they were given).
"""

import ipaddress
import re
from typing import Iterable, List, Optional

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)


def normalize_name(value: Optional[str]) -> str:
    """Lower case, no surrounding spaces, no trailing dot, no leading '*.'."""
    if not isinstance(value, str):
        return ""
    name = value.strip().lower().rstrip(".")
    if name.startswith("*."):
        name = name[2:]
    return name


# The host names the platform accepts as an asset hostname (RFC 1034 labels:
# letters, digits and inner hyphens, dot-separated), so no underscore, space or
# wildcard. A certificate name or a reverse DNS record can be any string.
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)


def is_hostname(value: Optional[str]) -> bool:
    """True when ``value`` (already normalized) can be an asset hostname."""
    return bool(value) and _HOSTNAME_RE.match(value) is not None


def is_ip(value: Optional[str]) -> bool:
    try:
        ipaddress.ip_address((value or "").strip("[]"))
        return True
    except ValueError:
        return False


def parse_domains(value, required: bool = True) -> List[str]:
    """Comma- or space-separated domains, validated and de-duplicated.
    Raises ValueError on a value that is not a domain name, and on an empty
    value when ``required``."""
    if isinstance(value, list):
        parts = value
    else:
        parts = re.split(r"[,\s]+", value or "")
    domains: List[str] = []
    for part in parts:
        domain = normalize_name(part)
        if not domain:
            continue
        if not _DOMAIN_RE.match(domain):
            raise ValueError(f"'{part}' is not a domain name")
        if domain not in domains:
            domains.append(domain)
    if required and not domains:
        raise ValueError("A seed domain is required")
    return domains


def in_scope(name: Optional[str], domains: Iterable[str]) -> bool:
    """True when ``name`` is one of ``domains`` or a subdomain of one. An IP
    address is never in a domain scope by itself."""
    name = normalize_name(name)
    if not name or is_ip(name):
        return False
    return any(name == d or name.endswith("." + d) for d in domains)
