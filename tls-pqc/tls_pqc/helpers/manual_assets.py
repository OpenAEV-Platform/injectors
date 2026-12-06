"""Match the hosts of a manual target list to existing OpenAEV assets.

OpenAEV creates the per-target expectations of an inject from its assets, so a
manual host is scored against no asset. When a manual host name is exactly the
hostname of one existing asset, the result is attached to that asset (its
findings, its trace and its signatures); an ambiguous or unknown host stays a
manual target.
"""

from dataclasses import dataclass, replace
from typing import Dict, Iterable, List, Optional

from pyoaev.apis.inputs.search import Filter, FilterGroup, SearchPaginationInput
from tls_pqc.helpers.endpoints import Endpoint, is_ip

# Unified asset search of the platform (every asset type: endpoints and web
# assets); the filter key is the Asset hostname column.
ASSETS_SEARCH_PATH = "/assets/search"
HOSTNAME_FILTER_KEY = "asset_hostname"


@dataclass(frozen=True)
class MatchedAsset:
    asset_id: str
    asset_name: Optional[str] = None


def _search_page(helper, host: str) -> List[Dict]:
    search = SearchPaginationInput(
        page=0,
        size=2,
        filter_group=FilterGroup(
            mode="and",
            filters=[
                Filter(key=HOSTNAME_FILTER_KEY, mode="or", operator="eq", values=[host])
            ],
        ),
        text_search=None,
        sorts=None,
    )
    page = helper.api.http_post(ASSETS_SEARCH_PATH, post_data=search.to_dict())
    if isinstance(page, dict):
        return list(page.get("content") or [])
    return []


def match_manual_hosts(helper, hosts: Iterable[str]) -> Dict[str, MatchedAsset]:
    """Host name (lower case) -> the one asset whose hostname is exactly it.

    IP addresses are skipped (an asset's hostname is a name). Best-effort: a
    failed search leaves the host unmatched and is logged as a warning.
    """
    matches: Dict[str, MatchedAsset] = {}
    for host in dict.fromkeys(h.strip().lower() for h in hosts if h):
        if not host or is_ip(host):
            continue
        try:
            rows = _search_page(helper, host)
        except Exception as err:  # noqa: BLE001
            helper.injector_logger.warning(
                f"Could not look up an asset with hostname '{host}': {err}"
            )
            continue
        exact = [
            row
            for row in rows
            if str(row.get("asset_hostname") or "").lower() == host
            and row.get("asset_id")
        ]
        if len(exact) == 1:
            matches[host] = MatchedAsset(
                asset_id=exact[0]["asset_id"], asset_name=exact[0].get("asset_name")
            )
    return matches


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
