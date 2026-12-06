"""The TLS posture Censys states per service, and the verdict of tls-pqc.

Censys Platform host records carry, per service, ``tls.versions[].version``,
``tls.key_exchange_group`` (the group the server picked), ``tls.pqc_groups``
(the post-quantum or hybrid groups it accepts; the field present makes an
empty list a statement) and ``cert.parsed.subject_key_info`` (leaf key).

Verdict, the same rules as the tls-pqc injector:
- vulnerable (high, fails the VULNERABILITY expectation): a classical-only key
  exchange, or a protocol older than TLS 1.2 answered;
- text note (no severity, never a fail): a leaf key below the RSA 3072
  transition floor, as the tls-pqc injector reports it;
- no verdict when Censys does not state the key exchange class (passive data
  never claims what it did not see).
"""

import re
from typing import Dict, List, Optional, Tuple, Union

VULN_CLASSICAL_KEX = "TLS-PQC-CLASSICAL-KEY-EXCHANGE"
VULN_LEGACY_PROTOCOL = "TLS-PQC-LEGACY-PROTOCOL"
SEVERITY_HIGH = "high"
RSA_MIN_BITS = 3072

KEX_PQC = "post-quantum hybrid"
KEX_CLASSICAL = "classical"
KEX_UNKNOWN = "unknown"

_RANK = {
    "SSL 2.0": 0,
    "SSL 3.0": 1,
    "TLS 1.0": 2,
    "TLS 1.1": 3,
    "TLS 1.2": 4,
    "TLS 1.3": 5,
}
_LEGACY = ("SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1")


def _obj(value) -> Dict:
    return value if isinstance(value, dict) else {}


def tls_version(value) -> str:
    """``TLSv1_2``, ``tls_1_2``, ``TLSv1`` or ``SSLv3`` as ``TLS 1.2`` (``""`` unknown)."""
    found = re.search(r"(ssl|tls)\D*(\d)(?:\D+(\d))?", str(value or "").lower())
    if not found:
        return ""
    family, major, minor = found.group(1), found.group(2), found.group(3) or "0"
    if family == "ssl":
        label = f"SSL {major}.0"
    elif major == "1":
        label = f"TLS 1.{minor}"
    else:
        return ""
    return label if label in _RANK else ""


def is_pqc_group(name) -> bool:
    text = re.sub(r"[^a-z0-9]", "", str(name or "").lower())
    return "mlkem" in text or "kyber" in text


def posture(service: Dict) -> Optional[Dict]:
    """The TLS posture of one Censys service record, or None without TLS."""
    tls = _obj(service.get("tls"))
    cert = _obj(service.get("cert"))
    if not tls and not cert:
        return None
    versions = sorted(
        {
            tls_version(v.get("version"))
            for v in tls.get("versions") or []
            if isinstance(v, dict)
        }
        - {""},
        key=lambda v: _RANK[v],
    )
    if not versions and tls.get("version_selected"):
        selected = tls_version(tls.get("version_selected"))
        versions = [selected] if selected else []
    group = str(tls.get("key_exchange_group") or "")[:60]
    pqc_groups = [g for g in tls.get("pqc_groups") or [] if isinstance(g, str) and g]
    info = _obj(_obj(cert.get("parsed")).get("subject_key_info"))
    algorithm = str(_obj(info.get("key_algorithm")).get("name") or "")
    key_bits = 0
    key_type = ""
    if "rsa" in algorithm.lower():
        key_type = "RSA"
        key_bits = int(_obj(info.get("rsa")).get("length") or 0)
    elif "ec" in algorithm.lower():
        key_type = "ECDSA"
        key_bits = int(_obj(info.get("ecdsa")).get("length") or 0)
    elif algorithm:
        key_type = algorithm[:30]
    if pqc_groups or is_pqc_group(group):
        kex = KEX_PQC
    elif "pqc_groups" in tls and group:
        kex = KEX_CLASSICAL
    elif versions and "TLS 1.3" not in versions:
        # Every hybrid group needs TLS 1.3.
        kex = KEX_CLASSICAL
    else:
        kex = KEX_UNKNOWN
    if not (versions or group or key_type):
        return None
    return {
        "versions": versions,
        "key_exchange_group": group,
        "pqc_groups": pqc_groups,
        "key_exchange": kex,
        "leaf_key": f"{key_type} {key_bits}".strip() if key_bits else key_type,
        "leaf_key_type": key_type,
        "leaf_key_bits": key_bits,
    }


def verdict(state: Dict) -> Tuple[List[str], List[str]]:
    """(exposure ids, text note lines) of one service posture."""
    exposures: List[str] = []
    findings: List[str] = []
    if state["key_exchange"] == KEX_CLASSICAL:
        exposures.append(VULN_CLASSICAL_KEX)
    if any(v in _LEGACY for v in state["versions"]):
        exposures.append(VULN_LEGACY_PROTOCOL)
    if state["leaf_key_type"] == "RSA" and 0 < state["leaf_key_bits"] < RSA_MIN_BITS:
        findings.append(
            f"leaf key RSA {state['leaf_key_bits']} below the RSA {RSA_MIN_BITS} "
            "transition floor"
        )
    return exposures, findings


def posture_line(endpoint: str, state: Dict) -> str:
    """'1.2.3.4:443 TLS 1.2/TLS 1.3, kex X25519MLKEM768 (post-quantum hybrid),
    leaf RSA 2048': one line per TLS service."""
    parts = [endpoint]
    if state["versions"]:
        parts.append("/".join(state["versions"]))
    kex = state["key_exchange_group"] or "group not stated"
    parts.append(f"kex {kex} ({state['key_exchange']})")
    if state["leaf_key"]:
        parts.append(f"leaf {state['leaf_key']}")
    return ", ".join(parts)


AssetIds = Optional[Union[str, List[str]]]


def assess(
    records: List[Dict], asset_ids: Optional[Dict[str, AssetIds]] = None
) -> Dict[str, list]:
    """The TLS outputs of host records: ``tls_posture`` (one line per TLS
    service), ``exposures`` (CVE-shaped high items {id, host, severity,
    asset_id}) and ``tls_findings`` (Text notes {name, asset_id, host}, no
    severity). *asset_ids* maps an IP to the OpenAEV asset id(s) of the host
    when it is a known asset: OpenAEV attaches each finding to them."""
    asset_ids = asset_ids or {}
    lines: List[str] = []
    exposures: List[Dict] = []
    findings: List[Dict] = []
    for record in records:
        ip = record.get("ip")
        if not ip:
            continue
        for service in record.get("services") or []:
            if not isinstance(service, dict):
                continue
            state = posture(service)
            if state is None:
                continue
            endpoint = f"{ip}:{service.get('port')}"
            lines.append(posture_line(endpoint, state))
            exposed, medium = verdict(state)
            for vuln_id in exposed:
                exposures.append(
                    {
                        "id": vuln_id,
                        "host": endpoint,
                        "severity": SEVERITY_HIGH,
                        "asset_id": asset_ids.get(ip),
                    }
                )
            for line in medium:
                findings.append(
                    {
                        "name": f"{endpoint}: {line}",
                        "asset_id": asset_ids.get(ip),
                        "host": ip,
                    }
                )
    return {"tls_posture": lines, "exposures": exposures, "tls_findings": findings}
