"""Find the OpenAEV assets of the hosts a Censys search returned.

The Domain Discovery creates one Endpoint per in-scope host name (its name and
hostname are that name, its IPs the IPs Censys saw), so a host record of a
later run is matched to its assets by the hostname of each of its names. The
TLS outputs (exposures and text notes) then carry asset_id, and OpenAEV attaches
each finding to the asset it was observed on. A host never created as an asset
(first discovery, Auto-Create off, out of scope) stays unlinked.
"""

from typing import Callable, Dict, Iterable, List

from pyoaev.apis.inputs.search import Filter, FilterGroup, SearchPaginationInput

ASSETS_SEARCH_PATH = "/assets/search"
HOSTNAME_FILTER_KEY = "asset_hostname"

# host name (lower case) -> the ids of the assets whose hostname is exactly it
AssetLookup = Callable[[Iterable[str]], Dict[str, List[str]]]


def _search_page(helper, host: str) -> List[Dict]:
    search = SearchPaginationInput(
        page=0,
        size=5,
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


def hostname_lookup(helper) -> AssetLookup:
    """An AssetLookup on the platform's asset search. Best-effort: a failed
    search leaves the host unmatched and is logged as a warning."""

    def lookup(hosts: Iterable[str]) -> Dict[str, List[str]]:
        matches: Dict[str, List[str]] = {}
        for host in dict.fromkeys(h.strip().lower() for h in hosts if h):
            if not host:
                continue
            try:
                rows = _search_page(helper, host)
            except Exception as err:  # noqa: BLE001
                helper.injector_logger.warning(
                    f"Could not look up an asset with hostname '{host}': {err}"
                )
                continue
            ids = [
                row["asset_id"]
                for row in rows
                if str(row.get("asset_hostname") or "").lower() == host
                and row.get("asset_id")
            ]
            if ids:
                matches[host] = ids
        return matches

    return lookup


def asset_ids_by_ip(
    records: List[Dict], names_of: Callable[[Dict], List[str]], lookup: AssetLookup
) -> Dict[str, List[str]]:
    """IP -> the ids of the assets of the record's host names, in order, once."""
    names_by_ip: Dict[str, List[str]] = {}
    for record in records:
        ip = record.get("ip")
        if ip:
            names_by_ip.setdefault(ip, []).extend(
                n.lower() for n in names_of(record) if n
            )
    found = lookup(n for names in names_by_ip.values() for n in names)
    by_ip: Dict[str, List[str]] = {}
    for ip, names in names_by_ip.items():
        ids = [i for n in names for i in found.get(n, [])]
        if ids:
            by_ip[ip] = list(dict.fromkeys(ids))
    return by_ip
