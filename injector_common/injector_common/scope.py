"""Domain scope: is a host name the seed domain or one of its subdomains.

Shared by the discovery injectors (which split what they find by scope) and the
active checks (which never touch a host outside the scope they were given).
"""

import ipaddress
import re
from typing import Iterable, List, Optional, Tuple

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


def seed_domain(value: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
    """The domain a target names, or why it is skipped: an IP address or a
    value that is not a domain name. ``(None, None)`` for an empty value."""
    value = value.strip() if isinstance(value, str) else ""
    if not value:
        return None, None
    if is_ip(value):
        return None, f"{value} (IP address)"
    try:
        domains = parse_domains(value, required=False)
    except ValueError:
        return None, f"{value} (not a domain name)"
    return (domains[0] if domains else None), None


def domain_seeds(values) -> Tuple[List[str], List[str]]:
    """The domains of manual targets (a list, or a comma- or space-separated
    string), and the targets skipped with their reason."""
    if not isinstance(values, list):
        values = re.split(r"[,\s]+", values or "")
    domains: List[str] = []
    skipped: List[str] = []
    for value in values:
        domain, reason = seed_domain(value)
        if reason:
            skipped.append(reason)
        elif domain and domain not in domains:
            domains.append(domain)
    return domains, skipped


def asset_domain_seeds(
    assets: Iterable[Tuple[str, Optional[str]]],
) -> Tuple[List[str], List[str]]:
    """The domains of the host names of targeted assets, given as ``(label,
    hostname)`` pairs, and the assets skipped with their reason."""
    domains: List[str] = []
    skipped: List[str] = []
    for label, hostname in assets:
        name = normalize_name(hostname)
        if not name:
            skipped.append(f"asset {label} (no host name)")
            continue
        domain, reason = seed_domain(name)
        if reason:
            skipped.append(reason)
        elif domain and domain not in domains:
            domains.append(domain)
    return domains, skipped
