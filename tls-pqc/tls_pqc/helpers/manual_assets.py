"""Match the hosts of a manual target list to existing OpenAEV assets.

OpenAEV creates the per-target expectations of an inject from its assets, so a
manual host is scored against no asset. When a manual host name is exactly the
hostname of one existing asset, the result is attached to that asset (its
findings, its trace and its signatures); an ambiguous or unknown host stays a
manual target.

The match is made by the platform, for the inject, with the access of the
person who launched it: an asset that person cannot see is never returned, so
its host stays a manual target. A platform without that endpoint matches
nothing (the hosts stay manual targets and a warning is logged); the injector
never falls back to a search of the whole inventory with its own account.
"""

from dataclasses import dataclass, replace
from typing import Dict, Iterable, List, Optional

from tls_pqc.helpers.endpoints import Endpoint, is_ip


def hostname_match_path(inject_id: str) -> str:
    """Host-name match of the platform for one inject, filtered by the access
    of its launcher."""
    return f"/injects/{inject_id}/assets/hostname-match"


@dataclass(frozen=True)
class MatchedAsset:
    asset_id: str
    asset_name: Optional[str] = None


def match_manual_hosts(
    helper, inject_id: str, hosts: Iterable[str]
) -> Dict[str, MatchedAsset]:
    """Host name (lower case) -> the one asset whose hostname is exactly it,
    among the assets the launcher of the inject can see.

    IP addresses are skipped (an asset's hostname is a name). Best-effort: a
    failed match (an older platform included) leaves every host unmatched and
    is logged as a warning.
    """
    wanted = [
        host
        for host in dict.fromkeys(h.strip().lower() for h in hosts if h)
        if host and not is_ip(host)
    ]
    if not wanted or not inject_id:
        return {}
    try:
        rows = helper.api.http_post(
            hostname_match_path(inject_id), post_data={"hostnames": wanted}
        )
    except Exception as err:  # noqa: BLE001
        helper.injector_logger.warning(
            "Could not match the manual hosts to assets (the platform may not"
            f" support it yet), they stay manual targets: {err}"
        )
        return {}
    by_host: Dict[str, List[Dict]] = {}
    for row in rows if isinstance(rows, list) else []:
        host = str((row or {}).get("hostname") or "").lower()
        if host in wanted and row.get("asset_id"):
            by_host.setdefault(host, []).append(row)
    return {
        host: MatchedAsset(
            asset_id=found[0]["asset_id"], asset_name=found[0].get("asset_name")
        )
        for host, found in by_host.items()
        if len(found) == 1
    }


def attach_matched_assets(
    endpoints: List[Endpoint], matches: Dict[str, MatchedAsset]
) -> List[Endpoint]:
    """The endpoints with the asset of their host when one matched."""
    attached: List[Endpoint] = []
    for endpoint in endpoints:
        match = matches.get(endpoint.host.lower())
        if match and not endpoint.asset_id:
            endpoint = replace(endpoint, asset_id=match.asset_id)
        attached.append(endpoint)
    return attached
