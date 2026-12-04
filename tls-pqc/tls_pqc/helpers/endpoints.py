"""Turn the inject's targets and ports into the endpoints to probe."""

import ipaddress
from dataclasses import dataclass
from typing import Dict, List, Optional

MAX_PORT = 65535


@dataclass(frozen=True)
class Endpoint:
    host: str
    port: int
    asset_id: Optional[str] = None

    @property
    def server_name(self) -> Optional[str]:
        """SNI for a hostname target; an IP address is probed without SNI."""
        return None if is_ip(self.host) else self.host


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip("[]"))
        return True
    except ValueError:
        return False


def parse_ports(value: Optional[str], default: str) -> List[int]:
    """Comma-separated ports, e.g. '443, 8443'. Empty means ``default``.
    Raises ValueError on a value that is not a port."""
    text = (value or "").strip() or default
    ports: List[int] = []
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        if not part.isdigit() or not 1 <= int(part) <= MAX_PORT:
            raise ValueError(f"'{part}' is not a TCP port (1 to {MAX_PORT})")
        if int(part) not in ports:
            ports.append(int(part))
    if not ports:
        raise ValueError("No port to check")
    return ports


def strip_url(target: str) -> str:
    """'https://host:8443/path?q' -> 'host:8443': a URL pasted as a manual
    target keeps its host and port; the scheme, user info, path, query and
    fragment are dropped. Anything else is returned stripped."""
    target = target.strip()
    if "://" not in target:
        return target
    rest = target.split("://", 1)[1]
    for separator in ("/", "?", "#"):
        rest = rest.split(separator, 1)[0]
    return rest.rsplit("@", 1)[-1]


def split_host_port(target: str) -> tuple:
    """'host', 'host:8443', '[2001:db8::1]:443', a bare IPv6 address or an
    'https://host[:port]' URL, as (host, port or None)."""
    target = strip_url(target)
    if target.startswith("["):
        host, _, rest = target[1:].partition("]")
        port = rest[1:] if rest.startswith(":") else ""
        return host, int(port) if port.isdigit() else None
    if target.count(":") == 1:
        host, port = target.split(":")
        if port.isdigit():
            return host, int(port)
    return target, None


def build_endpoints(
    targets: List[str], ports: List[int], ip_to_asset_id_map: Dict[str, str]
) -> List[Endpoint]:
    """One endpoint per target and port. A manual target written 'host:port'
    keeps its own port instead of the port list."""
    endpoints: List[Endpoint] = []
    seen = set()
    for target in targets:
        host, own_port = split_host_port(target)
        if not host:
            continue
        asset_id = ip_to_asset_id_map.get(target) or ip_to_asset_id_map.get(host)
        for port in [own_port] if own_port else ports:
            key = (host, port)
            if key in seen:
                continue
            seen.add(key)
            endpoints.append(Endpoint(host=host, port=port, asset_id=asset_id))
    return endpoints
