"""Scope guard: never probe a host outside the scope the inject was given.

Off when the inject names no scope domain (every target is probed, the
behaviour before the guard). On, an endpoint is probed when its host is a scope
domain or one of their subdomains, when the asset it stands for has such a
hostname (an asset targeted by its IP), or when the host is listed among the
out-of-scope hosts the user confirmed. Every other endpoint is held back and
reported, never probed.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional

from tls_pqc.helpers.endpoints import Endpoint

from injector_common.scope import in_scope, is_ip, normalize_name, parse_domains


def parse_hosts(value) -> List[str]:
    """Comma- or space-separated host names or IPs, normalized."""
    if isinstance(value, list):
        parts = value
    else:
        parts = (value or "").replace(",", " ").split()
    hosts: List[str] = []
    for part in parts:
        host = normalize_name(part).strip("[]")
        if host and host not in hosts:
            hosts.append(host)
    return hosts


@dataclass
class ScopeDecision:
    allowed: List[Endpoint] = field(default_factory=list)
    held_back: List[Endpoint] = field(default_factory=list)


@dataclass
class ScopeGuard:
    domains: List[str] = field(default_factory=list)
    confirmed: List[str] = field(default_factory=list)
    # asset_id -> hostname, to judge an asset targeted by its IP.
    asset_hostnames: Dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_values(
        cls,
        scope_domains,
        confirmed_hosts,
        assets: Optional[List[Dict]] = None,
    ) -> "ScopeGuard":
        hostnames = {
            asset.get("asset_id"): asset.get("asset_hostname")
            for asset in assets or []
            if asset.get("asset_id") and asset.get("asset_hostname")
        }
        return cls(
            domains=parse_domains(scope_domains, required=False),
            confirmed=parse_hosts(confirmed_hosts),
            asset_hostnames=hostnames,
        )

    @property
    def active(self) -> bool:
        return bool(self.domains)

    def allows(self, endpoint: Endpoint) -> bool:
        if not self.active:
            return True
        host = normalize_name(endpoint.host).strip("[]")
        if host in self.confirmed:
            return True
        if not is_ip(host):
            return in_scope(host, self.domains)
        hostname = self.asset_hostnames.get(endpoint.asset_id or "")
        if hostname and normalize_name(hostname) in self.confirmed:
            return True
        return bool(hostname) and in_scope(hostname, self.domains)

    def split(self, endpoints: List[Endpoint]) -> ScopeDecision:
        decision = ScopeDecision()
        for endpoint in endpoints:
            if self.allows(endpoint):
                decision.allowed.append(endpoint)
            else:
                decision.held_back.append(endpoint)
        return decision
