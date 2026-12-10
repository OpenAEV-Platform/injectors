"""Domain discovery on Censys: query, scope guard and asset output.

A seed domain (``filigran.io``) is searched in the Censys host data set by its
DNS names and certificate names. Each host found is in scope when one of its
names is the seed or a subdomain of it; any other host is out of scope. In-scope
hosts become ``found_assets`` entries (the OpenAEV asset output, created by the
platform when "Auto-Create assets" is ticked); out-of-scope hosts are only
listed, unless the inject explicitly asks to create them too, tagged "to
confirm" so a dynamic asset group can keep them away from active checks.
"""

import ipaddress
import re
from typing import Dict, List, Optional, Tuple

from censys_injector.contracts_censys import (
    ASSET_GROUPS_SELECTOR,
    ASSETS_SELECTOR,
    DOMAIN_KEY,
    MANUAL_SELECTOR,
)

from injector_common.constants import TARGET_SELECTOR_KEY, TARGETS_KEY
from injector_common.scope import (
    in_scope,
    is_hostname,
    is_ip,
    normalize_name,
    parse_domains,
)
from injector_common.targets import Targets

SOURCE_TAG = "source:censys.io"
IN_SCOPE_TAG = "pqc-scope:in-scope"
TO_CONFIRM_TAG = "pqc-scope:to-confirm"


def seed_domains(
    content: Dict, assets: Optional[List[Dict]] = None
) -> Tuple[List[str], List[str]]:
    """The seed domains of a domain discovery and the targets skipped.

    The ``domain`` field wins when it is set, whatever the target selector, so
    an inject saved before the selector existed runs as before. Else the seeds
    are the targets: the domains of the manual ``targets`` field (what a
    chained scenario fills from its scope), or the host names of the targeted
    assets. An IP address is skipped, never searched as a domain; so is an
    asset without a host name or with a host name that is not a domain.

    Raises ValueError on a ``domain`` or manual target that is not a domain
    name, and when no field gives any value."""
    domains = parse_domains(content.get(DOMAIN_KEY), required=False)
    if domains:
        return domains, []

    selector = Targets.selector_value(content.get(TARGET_SELECTOR_KEY))
    skipped: List[str] = []
    if selector in (ASSETS_SELECTOR, ASSET_GROUPS_SELECTOR):
        for asset in assets or []:
            label = asset.get("asset_name") or asset.get("asset_id") or "unknown"
            name = normalize_name(asset.get("asset_hostname"))
            if not name:
                skipped.append(f"asset {label} (no host name)")
            elif is_ip(name):
                skipped.append(f"{name} (IP address)")
            else:
                try:
                    found = parse_domains(name, required=False)
                except ValueError:
                    skipped.append(f"{name} (not a domain name)")
                    continue
                domains += [d for d in found if d not in domains]
    elif not selector or selector == MANUAL_SELECTOR:
        raw = content.get(TARGETS_KEY)
        values = raw if isinstance(raw, list) else re.split(r"[,\s]+", raw or "")
        for value in values:
            value = (value or "").strip() if isinstance(value, str) else ""
            if not value:
                continue
            if is_ip(value):
                skipped.append(f"{value} (IP address)")
                continue
            try:
                found = parse_domains(value)
            except ValueError:
                skipped.append(f"{value} (not a domain name)")
                continue
            domains += [d for d in found if d not in domains]

    if not domains and not skipped:
        raise ValueError(
            "A seed domain is required: set the seed domain field, or give "
            "domains as the targets (in a chained scenario, the scenario scope)"
        )
    return domains, skipped


def build_query(
    domains: List[str], organization: Optional[str] = None, platform: bool = False
) -> str:
    """The Censys host search query of a domain discovery: the hosts whose DNS
    names or certificate names carry a seed domain, or whose certificate names
    the organization when one is given. ``platform`` writes the CenQL of the
    Platform API (``host.`` prefix, ``services.cert``), else the legacy
    Search API v2 syntax."""
    clauses: List[str] = []
    if platform:
        for domain in domains:
            clauses.append(f'host.dns.names: "{domain}"')
            clauses.append(f'host.dns.reverse_dns.names: "{domain}"')
            clauses.append(f'host.services.cert.names: "{domain}"')
        if organization and organization.strip():
            org = organization.strip().replace('"', "")
            clauses.append(f'host.services.cert.parsed.subject.organization: "{org}"')
        return " or ".join(clauses)
    for domain in domains:
        clauses.append(f'dns.names: "{domain}"')
        clauses.append(f'dns.reverse_dns.names: "{domain}"')
        clauses.append(f'services.tls.certificates.leaf_data.names: "{domain}"')
    if organization and organization.strip():
        org = organization.strip().replace('"', "")
        clauses.append(
            f'services.tls.certificates.leaf_data.subject.organization: "{org}"'
        )
    return " or ".join(clauses)


def _is_ip(value: Optional[str]) -> bool:
    try:
        ipaddress.ip_address(value or "")
        return True
    except ValueError:
        return False


def _leaf_data(service: Dict) -> Dict:
    """The leaf certificate data of a service: the legacy Search API
    ``tls.certificates.leaf_data``, or the Platform API ``cert`` (its ``names``
    and ``parsed.subject``)."""
    tls = service.get("tls") or {}
    certificates = tls.get("certificates") or {}
    legacy = certificates.get("leaf_data")
    if legacy:
        return legacy
    cert = service.get("cert") or {}
    if not cert:
        return {}
    parsed = cert.get("parsed") or {}
    return {"names": cert.get("names") or [], "subject": parsed.get("subject") or {}}


def host_names(hit: Dict) -> List[str]:
    """Every name Censys gives for a host: DNS names, reverse DNS names and the
    names of the certificates its services present, normalized, in order, keeping
    only the valid host names."""
    names: List[str] = []
    dns = hit.get("dns") or {}
    candidates: List[str] = list(dns.get("names") or [])
    candidates += list((dns.get("reverse_dns") or {}).get("names") or [])
    for service in hit.get("services") or []:
        leaf = _leaf_data(service)
        candidates += list(leaf.get("names") or [])
        common_name = (leaf.get("subject") or {}).get("common_name")
        if isinstance(common_name, list):
            candidates += common_name
        elif common_name:
            candidates.append(common_name)
    for candidate in candidates:
        name = normalize_name(candidate)
        # A certificate common name can be any string ('red_server'); the
        # platform rejects such a hostname, and the whole callback with it.
        if is_hostname(name) and not _is_ip(name) and name not in names:
            names.append(name)
    return names


def certificate_entries(hit: Dict) -> List[Dict]:
    """The certificate fields Censys returns per TLS service of a host: port,
    fingerprint, signature algorithm, key type and size, issuer, TLS version.
    A field Censys did not return is left out."""
    entries: List[Dict] = []
    for service in hit.get("services") or []:
        tls = service.get("tls") or {}
        platform_cert = service.get("cert") or {}
        if platform_cert:
            entries.append(_platform_certificate_entry(hit, service, platform_cert))
            continue
        leaf = _leaf_data(service)
        fingerprint = service.get("certificate") or (tls.get("certificates") or {}).get(
            "leaf_fp_sha_256"
        )
        if not fingerprint and not leaf:
            continue
        entry: Dict = {"ip": hit.get("ip"), "port": service.get("port")}
        if fingerprint:
            entry["fingerprint_sha256"] = fingerprint
        signature = (leaf.get("signature") or {}).get("signature_algorithm") or {}
        if signature.get("name"):
            entry["signature_algorithm"] = signature["name"]
        public_key = leaf.get("public_key") or {}
        if public_key.get("key_algorithm"):
            entry["key_algorithm"] = public_key["key_algorithm"]
        if public_key.get("rsa", {}).get("length"):
            entry["key_size"] = public_key["rsa"]["length"]
        elif public_key.get("ecdsa", {}).get("length"):
            entry["key_size"] = public_key["ecdsa"]["length"]
        issuer = leaf.get("issuer_dn") or (leaf.get("issuer") or {}).get("common_name")
        if issuer:
            entry["issuer"] = issuer if isinstance(issuer, str) else ", ".join(issuer)
        version = tls.get("version_selected")
        if version:
            entry["tls_version"] = version
        if leaf.get("names"):
            entry["names"] = [normalize_name(n) for n in leaf["names"]]
        entries.append(entry)
    return entries


def _platform_certificate_entry(hit: Dict, service: Dict, cert: Dict) -> Dict:
    """The certificate entry of a Platform API service ``cert`` record."""
    parsed = cert.get("parsed") or {}
    entry: Dict = {"ip": hit.get("ip"), "port": service.get("port")}
    if cert.get("fingerprint_sha256"):
        entry["fingerprint_sha256"] = cert["fingerprint_sha256"]
    signature = (parsed.get("signature") or {}).get("signature_algorithm") or {}
    if signature.get("name"):
        entry["signature_algorithm"] = signature["name"]
    info = parsed.get("subject_key_info") or {}
    algorithm = (info.get("key_algorithm") or {}).get("name")
    if algorithm:
        entry["key_algorithm"] = algorithm
    size = (info.get("rsa") or {}).get("length") or (info.get("ecdsa") or {}).get(
        "length"
    )
    if size:
        entry["key_size"] = size
    if parsed.get("issuer_dn"):
        entry["issuer"] = parsed["issuer_dn"]
    versions = [
        v.get("version")
        for v in (service.get("tls") or {}).get("versions") or []
        if isinstance(v, dict) and v.get("version")
    ]
    if versions:
        entry["tls_version"] = "/".join(versions)
    if cert.get("names"):
        entry["names"] = [normalize_name(n) for n in cert["names"]]
    return entry


def _asset(name: str, ips: List[str], tag: str, origin: str) -> Dict:
    """One OpenAEV asset output entry (AssetOutputProcessor: an Endpoint needs
    name, type, external_reference and extended_attributes.platform and arch)."""
    return {
        "name": name,
        "type": "Endpoint",
        "description": f"Asset discovered by the Censys injector ({origin}).",
        "external_reference": "",
        "tags": [SOURCE_TAG, tag],
        "extended_attributes": {
            "ip_addresses": sorted(set(ips)),
            "platform": "Unknown",
            "hostname": name,
            "mac_addresses": [],
            "arch": "Unknown",
            "end_of_life": False,
        },
    }


def discover(
    hits: List[Dict],
    domains: List[str],
    create_out_of_scope: bool = False,
) -> Tuple[Dict[str, list], List[str]]:
    """Split the hosts of a domain discovery by scope.

    Returns the structured outputs (``found_assets``, ``hosts``,
    ``certificates``, ``out_of_scope``) and the in-scope host names. The open
    ports are not here: they are ``ports_scan`` findings, one per host and
    service, built by :func:`ports_scan` with the asset ids of the hosts. One asset
    per in-scope name, its IPs merged across hits. A host without an in-scope
    name is listed in ``out_of_scope`` as 'ip (names)' and is an asset only when
    ``create_out_of_scope`` is set, tagged "to confirm"."""
    in_scope_ips: Dict[str, set] = {}
    out_scope_ips: Dict[str, set] = {}
    out_of_scope: List[str] = []
    hosts: List[str] = []
    certificates: List[str] = []
    origin = "seed " + ", ".join(domains)

    for hit in hits:
        ip = hit.get("ip")
        if not _is_ip(ip):
            continue
        names = host_names(hit)
        scoped = [n for n in names if in_scope(n, domains)]
        if scoped:
            if ip not in hosts and ipaddress.ip_address(ip).version == 4:
                hosts.append(ip)
            for entry in certificate_entries(hit):
                certificates.append(_certificate_line(entry))
            for name in scoped:
                in_scope_ips.setdefault(name, set()).add(ip)
        else:
            label = f"{ip} ({', '.join(names)})" if names else ip
            if label not in out_of_scope:
                out_of_scope.append(label)
            for name in names or [ip]:
                out_scope_ips.setdefault(name, set()).add(ip)

    found_assets = [
        _asset(name, list(ips), IN_SCOPE_TAG, origin)
        for name, ips in sorted(in_scope_ips.items())
    ]
    if create_out_of_scope:
        found_assets += [
            _asset(name, list(ips), TO_CONFIRM_TAG, origin)
            for name, ips in sorted(out_scope_ips.items())
            if name not in in_scope_ips
        ]
    outputs = {
        "found_assets": found_assets,
        "hosts": hosts,
        "certificates": certificates,
        "out_of_scope": out_of_scope,
    }
    return outputs, sorted(in_scope_ips)


def _service_name(service: Dict) -> str:
    """The service Censys names on a port, lower case: the Platform API
    ``protocol`` (``HTTP``, ``SSH``), else the legacy ``service_name`` or
    ``extended_service_name``; ``unknown`` when Censys names none."""
    for key in ("protocol", "service_name", "extended_service_name"):
        value = service.get(key)
        if isinstance(value, str) and value.strip() and value.upper() != "UNKNOWN":
            return value.strip().lower()
    return "unknown"


def _observed_at(service: Dict, record: Dict) -> Optional[str]:
    """When Censys itself last saw the service, ISO 8601: the service's
    ``scan_time`` (Platform API) or ``observed_at`` (Search API v2), else the
    host's ``last_updated_at``; None when Censys gives none."""
    for value in (
        service.get("scan_time"),
        service.get("observed_at"),
        record.get("last_updated_at"),
    ):
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _port(value) -> Optional[int]:
    try:
        port = int(value)
    except (TypeError, ValueError):
        return None
    return port if 0 < port < 65536 else None


def ports_scan(
    records: List[Dict], asset_ids: Optional[Dict[str, List[str]]] = None
) -> List[Dict]:
    """One PortsScan finding ``{host, port, service, asset_id}`` per host and
    open port of the records, as an Nmap scan reports them: the platform keys
    the finding on ``host:port (service)`` and attaches it to the asset(s) of
    ``asset_id``, so two hosts exposing 22 give two findings, each on its own
    asset. *asset_ids* maps an IP to the OpenAEV asset ids of its host names;
    a host with no known asset carries no ``asset_id`` and stays unlinked."""
    asset_ids = asset_ids or {}
    findings: List[Dict] = []
    seen: set = set()
    # Censys is a passive source: each finding is marked passive and keeps
    # Censys's own observation time, so the platform never reads a cached
    # service as a fresh detection at the inject time (openaev #10399).
    for record in records:
        ip = record.get("ip")
        if not _is_ip(ip):
            continue
        for service in record.get("services") or []:
            port = _port(service.get("port"))
            if port is None or (ip, port) in seen:
                continue
            seen.add((ip, port))
            finding: Dict = {
                "host": ip,
                "port": port,
                "service": _service_name(service),
                "observation": "passive",
            }
            observed_at = _observed_at(service, record)
            if observed_at:
                finding["observed_at"] = observed_at
            if asset_ids.get(ip):
                finding["asset_id"] = asset_ids[ip]
            findings.append(finding)
    return findings


def _certificate_line(entry: Dict) -> str:
    """'1.2.3.4:443 sha256 <fp>, signature sha256WithRSAEncryption, key RSA 2048,
    issuer <dn>, TLSv1_3': one stable line per certificate."""
    parts = [f"{entry.get('ip')}:{entry.get('port')}"]
    if entry.get("fingerprint_sha256"):
        parts.append(f"sha256 {entry['fingerprint_sha256']}")
    details = []
    if entry.get("signature_algorithm"):
        details.append(f"signature {entry['signature_algorithm']}")
    if entry.get("key_algorithm"):
        key = f"key {entry['key_algorithm']}"
        if entry.get("key_size"):
            key += f" {entry['key_size']}"
        details.append(key)
    if entry.get("issuer"):
        details.append(f"issuer {entry['issuer']}")
    if entry.get("tls_version"):
        details.append(entry["tls_version"])
    line = " ".join(parts)
    if details:
        line += ", " + ", ".join(details)
    return line
