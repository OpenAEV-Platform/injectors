"""Thin client over Censys: the Platform API v3 (personal access token) and,
for one release, the legacy Search API v2 (API ID and secret, deprecated).

Platform API: ``POST {base}/v3/global/search/query`` with a bearer personal
access token and, optionally, ``?organization_id=``; the body is
``{"query": <CenQL>, "page_size": N, "page_token": <next_page_token>}`` and the
answer ``result.hits[]`` holds ``host_v1.resource`` or ``certificate_v1.resource``.
"""

import ipaddress
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Union

import requests

PLATFORM_BASE_URL = "https://api.platform.censys.io"
LEGACY_BASE_URL = "https://search.censys.io"
PLATFORM_SEARCH_PATH = "/v3/global/search/query"
# The Platform API page size bound.
PLATFORM_MAX_PAGE_SIZE = 100


@dataclass
class CensysResult:
    success: bool
    message: str
    outputs: Dict[str, List[Union[str, int, Dict]]] = field(default_factory=dict)
    # The raw host records behind the outputs (Platform API), for the TLS
    # posture; never sent as an output.
    records: List[Dict] = field(default_factory=list)


def _is_ipv4(value: Optional[str]) -> bool:
    if not isinstance(value, str):
        return False
    try:
        return ipaddress.ip_address(value).version == 4
    except ValueError:
        return False


class CensysClient:
    def __init__(
        self,
        api_token: Optional[str] = None,
        organization_id: Optional[str] = None,
        base_url: Optional[str] = None,
        per_page: int = 50,
        timeout: int = 60,
        max_pages: int = 10,
        logger=None,
        api_id: Optional[str] = None,
        api_secret: Optional[str] = None,
    ):
        token = (api_token or "").strip()
        self.platform = bool(token)
        if not self.platform and not (api_id and api_secret):
            raise ValueError(
                "Censys needs CENSYS_API_TOKEN (Platform API personal access token); "
                "CENSYS_API_ID and CENSYS_API_SECRET are a deprecated fallback"
            )
        default_url = PLATFORM_BASE_URL if self.platform else LEGACY_BASE_URL
        self.base_url = (base_url or default_url).rstrip("/")
        self.per_page = per_page
        self.timeout = timeout
        self.max_pages = max(1, max_pages)
        self.logger = logger
        self.organization_id = (organization_id or "").strip()
        self._token = token
        self._auth = None if self.platform else (api_id, api_secret)
        if not self.platform and logger:
            logger.warning(
                "Censys: CENSYS_API_ID / CENSYS_API_SECRET use the legacy Search "
                "API, which Censys is retiring; set CENSYS_API_TOKEN instead."
            )

    def _log_error(self, message: str) -> None:
        if self.logger:
            self.logger.error(message)

    # -- transport -----------------------------------------------------------

    def _get(self, path: str, params: Dict) -> Dict:
        response = requests.get(
            f"{self.base_url}{path}",
            params=params,
            auth=self._auth,
            timeout=self.timeout,
        )
        response.raise_for_status()
        return response.json()

    def _post(self, path: str, body: Dict) -> Dict:
        params = (
            {"organization_id": self.organization_id} if self.organization_id else {}
        )
        response = requests.post(
            f"{self.base_url}{path}",
            params=params,
            json=body,
            headers={
                "Authorization": f"Bearer {self._token}",
                "Accept": "application/json",
            },
            timeout=self.timeout,
        )
        response.raise_for_status()
        return response.json()

    def _legacy_hits(self, path: str, query: str) -> List[Dict]:
        """Legacy Search API v2: cursor at ``result.links.next``, up to max_pages."""
        hits: List[Dict] = []
        cursor: Optional[str] = None
        for _ in range(self.max_pages):
            params: Dict[str, Union[str, int]] = {
                "q": query,
                "per_page": self.per_page,
            }
            if cursor:
                params["cursor"] = cursor
            result = self._get(path, params).get("result", {})
            hits.extend(result.get("hits", []))
            cursor = (result.get("links") or {}).get("next")
            if not cursor:
                break
        return hits

    def _platform_hits(self, query: str, kind: str) -> List[Dict]:
        """Platform API: the ``<kind>.resource`` records of every page, up to
        max_pages (``next_page_token``). A host hit keeps every service of its
        resource, so the TLS posture of each port is read."""
        records: List[Dict] = []
        token = ""
        for _ in range(self.max_pages):
            body: Dict[str, Union[str, int]] = {
                "query": query,
                "page_size": min(self.per_page, PLATFORM_MAX_PAGE_SIZE),
            }
            if token:
                body["page_token"] = token
            result = self._post(PLATFORM_SEARCH_PATH, body).get("result") or {}
            batch = [
                hit[kind]["resource"]
                for hit in result.get("hits") or []
                if isinstance(hit, dict)
                and isinstance(hit.get(kind), dict)
                and isinstance(hit[kind].get("resource"), dict)
            ]
            records.extend(batch)
            token = str(result.get("next_page_token") or "")
            if not batch or not token:
                break
        return records

    # -- searches ------------------------------------------------------------

    def search_host_hits(self, query: str) -> List[Dict]:
        """The raw host records of a query, every page up to ``max_pages``.
        Raises requests.RequestException on an API or network error."""
        if self.platform:
            return self._platform_hits(query, "host_v1")
        return self._legacy_hits("/api/v2/hosts/search", query)

    def search_certificate_hits(self, query: str) -> List[Dict]:
        if self.platform:
            return self._platform_hits(query, "certificate_v1")
        return self._legacy_hits("/api/v2/certificates/search", query)

    def search_hosts(self, query: str) -> CensysResult:
        try:
            hits = self.search_host_hits(query)
        except requests.HTTPError as exc:
            message = f"Censys host search failed: {exc}"
            self._log_error(message)
            return CensysResult(False, message)
        except requests.RequestException as exc:
            message = f"Censys request error: {exc}"
            self._log_error(message)
            return CensysResult(False, message)

        hosts = [h.get("ip") for h in hits if _is_ipv4(h.get("ip"))]
        ports = sorted(
            {
                int(svc.get("port"))
                for h in hits
                for svc in h.get("services") or []
                if svc.get("port")
            }
        )
        return CensysResult(
            success=True,
            message=f"Found {len(hosts)} hosts, {len(ports)} distinct ports",
            outputs={"hosts": hosts, "ports": ports},
            records=hits,
        )

    def search_certificates(self, query: str) -> CensysResult:
        try:
            hits = self.search_certificate_hits(query)
        except requests.HTTPError as exc:
            message = f"Censys certificate search failed: {exc}"
            self._log_error(message)
            return CensysResult(False, message)
        except requests.RequestException as exc:
            message = f"Censys request error: {exc}"
            self._log_error(message)
            return CensysResult(False, message)

        fingerprints = [
            h.get("fingerprint_sha256") for h in hits if h.get("fingerprint_sha256")
        ]
        return CensysResult(
            success=True,
            message=f"Found {len(fingerprints)} certificates",
            outputs={"certificates": fingerprints},
        )
