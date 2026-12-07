"""Find the OpenAEV assets of the hosts a Censys search returned.

The Domain Discovery creates one Endpoint per in-scope host name (its name and
hostname are that name, its IPs the IPs Censys saw), so a host record of a
later run is matched to its assets by the hostname of each of its names. The
TLS outputs (exposures and text notes) then carry asset_id, and OpenAEV attaches
each finding to the asset it was observed on. A host never created as an asset
(first discovery, Auto-Create off, out of scope) stays unlinked.

The match is made by the platform, for the inject, with the access of the
person who launched it: an asset that person cannot see is never returned, so
its host stays unlinked. A platform without that endpoint matches nothing (a
warning is logged); the injector never falls back to a search of the whole
inventory with its own account.
"""

from typing import Callable, Dict, Iterable, List

# host name (lower case) -> the ids of the assets whose hostname is exactly it
AssetLookup = Callable[[Iterable[str]], Dict[str, List[str]]]

# Host names sent in one call (the platform accepts up to 1000).
MATCH_CHUNK = 500


def hostname_match_path(inject_id: str) -> str:
    """Host-name match of the platform for one inject, filtered by the access
    of its launcher."""
    return f"/injects/{inject_id}/assets/hostname-match"


def hostname_lookup(helper, inject_id: str) -> AssetLookup:
    """An AssetLookup on the platform's host-name match of the inject.
    Best-effort: a failed match (an older platform included) leaves the hosts
    unmatched and is logged as a warning."""

    def lookup(hosts: Iterable[str]) -> Dict[str, List[str]]:
        wanted = [
            host
            for host in dict.fromkeys(h.strip().lower() for h in hosts if h)
            if host
        ]
        matches: Dict[str, List[str]] = {}
        if not wanted or not inject_id:
            return matches
        for start in range(0, len(wanted), MATCH_CHUNK):
            chunk = wanted[start : start + MATCH_CHUNK]
            try:
                rows = helper.api.http_post(
                    hostname_match_path(inject_id), post_data={"hostnames": chunk}
                )
            except Exception as err:  # noqa: BLE001
                helper.injector_logger.warning(
                    "Could not match the hosts to assets (the platform may not"
                    f" support it yet), they stay unlinked: {err}"
                )
                return {}
            for row in rows if isinstance(rows, list) else []:
                host = str((row or {}).get("hostname") or "").lower()
                asset_id = (row or {}).get("asset_id")
                if host in chunk and asset_id:
                    ids = matches.setdefault(host, [])
                    if asset_id not in ids:
                        ids.append(asset_id)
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
