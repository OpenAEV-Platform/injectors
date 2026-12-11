import json
import time
from typing import Dict, List, Optional

import requests
from censys_injector.assets import AssetLookup, asset_ids_by_ip, hostname_lookup
from censys_injector.client.censys_client import CensysClient, CensysResult
from censys_injector.configuration.config_loader import ConfigLoader
from censys_injector.contracts_censys import (
    AUTO_CREATE_ASSETS_KEY,
    CERT_SEARCH_CONTRACT,
    CREATE_OUT_OF_SCOPE_KEY,
    DOMAIN_DISCOVERY_CONTRACT,
    HOST_SEARCH_CONTRACT,
    ORGANIZATION_KEY,
)
from censys_injector.discovery import (
    build_query,
    discover,
    host_names,
    ports_scan,
    seed_domains,
)
from censys_injector.tls_posture import assess
from pyoaev.helpers import OpenAEVConfigHelper, OpenAEVInjectorHelper

from injector_common.data_helpers import DataHelpers
from injector_common.dump_config import intercept_dump_argument
from injector_common.scope import in_scope

ICON_PATH = "censys_injector/img/icon-censys.png"


def is_checked(value) -> bool:
    """A contract checkbox as the platform sends it: a boolean, or a string
    ('true', '', 'false') on some versions."""
    if isinstance(value, str):
        return value.strip().lower() == "true"
    return bool(value)


def add_tls_outputs(
    result: CensysResult, records, lookup: Optional[AssetLookup] = None
) -> CensysResult:
    """Add the per-host findings of the records to a result: ``ports_scan``
    (one PortsScan finding per host and open port), the TLS posture per
    service (Platform API records): ``tls_posture`` lines, ``exposures`` (high,
    fail the VULNERABILITY expectation) and ``tls_findings`` (text notes, never
    a fail). With a *lookup*, each host is matched to its OpenAEV assets by
    host name, so its findings are attached to them."""
    asset_ids = asset_ids_by_ip(records, host_names, lookup) if lookup else {}
    result.outputs["ports_scan"] = ports_scan(records, asset_ids)
    tls = assess(records, asset_ids)
    result.outputs.update(tls)
    if tls["tls_posture"]:
        result.message += (
            f"; TLS posture of {len(tls['tls_posture'])} service(s): "
            f"{len(tls['exposures'])} exposure(s) (classical-only key exchange "
            f"or TLS < 1.2), {len(tls['tls_findings'])} note(s)"
        )
    return result


def run_host_search(
    client: CensysClient, query: str, lookup: Optional[AssetLookup] = None
) -> CensysResult:
    result = client.search_hosts(query)
    if result.success:
        add_tls_outputs(result, result.records, lookup)
    return result


def run_domain_discovery(
    client: CensysClient,
    content: Dict,
    lookup: Optional[AssetLookup] = None,
    assets: Optional[List[Dict]] = None,
    logger=None,
) -> CensysResult:
    """Search the hosts of the seed domain(s), split them by scope and return
    the outputs. ``found_assets`` is sent only when Auto-Create assets is ticked,
    as on Shodan Domain Discovery: the platform creates every asset it gets.

    The seed domains are the ``domain`` field, else the targets (the manual
    ``targets`` field, or the host names of the targeted *assets*); IP
    addresses among the targets are skipped, never searched as domains. The
    scope guard uses the domains actually searched."""
    domains, skipped = seed_domains(content, assets)
    skipped_note = ""
    if skipped:
        skipped_note = (
            f"; skipped target(s): {', '.join(skipped)} "
            f"(a domain discovery searches domains only)"
        )
        if logger is not None:
            logger.info(
                "Censys domain discovery: targets skipped, a domain discovery "
                f"searches domains only: {', '.join(skipped)}"
            )
    if not domains:
        return CensysResult(
            True, f"Censys domain discovery: no domain to search{skipped_note}", {}
        )
    query = build_query(
        domains,
        content.get(ORGANIZATION_KEY),
        platform=getattr(client, "platform", False) is True,
    )
    try:
        hits = client.search_host_hits(query)
    except requests.RequestException as exc:
        return CensysResult(False, f"Censys domain discovery failed: {exc}")
    auto_create = is_checked(content.get(AUTO_CREATE_ASSETS_KEY))
    create_out_of_scope = auto_create and is_checked(
        content.get(CREATE_OUT_OF_SCOPE_KEY)
    )
    outputs, names = discover(hits, domains, create_out_of_scope)
    if not auto_create:
        outputs.pop("found_assets")
    message = (
        f"Censys domain discovery of {', '.join(domains)}: "
        f"{len(names)} in-scope host name(s) on {len(outputs['hosts'])} IPv4 host(s), "
        f"{len(outputs['out_of_scope'])} out-of-scope host(s) to confirm"
    )
    if auto_create:
        created = len(outputs["found_assets"])
        message += f"; {created} asset(s) sent for creation"
        if not create_out_of_scope and outputs["out_of_scope"]:
            message += " (out-of-scope hosts not created)"
    else:
        message += "; Auto-Create assets off, no asset created"
    message += skipped_note
    scoped = [
        hit for hit in hits if any(in_scope(name, domains) for name in host_names(hit))
    ]
    return add_tls_outputs(CensysResult(True, message, outputs), scoped, lookup)


def _secret(value) -> str:
    return value.get_secret_value() if value is not None else ""


def build_client(censys_conf, logger=None) -> CensysClient:
    """The Platform API client from CENSYS_API_TOKEN (and the optional
    CENSYS_ORGANIZATION_ID); the legacy ID and secret only when no token is
    set (deprecated, one release)."""
    return CensysClient(
        api_token=_secret(censys_conf.api_token),
        organization_id=censys_conf.organization_id,
        base_url=censys_conf.base_url,
        per_page=censys_conf.per_page,
        max_pages=censys_conf.max_pages,
        logger=logger,
        api_id=_secret(censys_conf.api_id),
        api_secret=_secret(censys_conf.api_secret),
    )


class OpenAEVCensys:
    def __init__(self):
        self.config_loader = ConfigLoader()
        self.config = OpenAEVConfigHelper.from_configuration_object(
            self.config_loader.to_daemon_config()
        )
        intercept_dump_argument(self.config.get_config_obj())
        with open(ICON_PATH, "rb") as icon_file:
            icon_bytes = icon_file.read()
        self.helper = OpenAEVInjectorHelper(self.config, icon_bytes)
        self.client = build_client(
            self.config_loader.censys, self.helper.injector_logger
        )

    def process_message(self, data: Dict) -> None:
        start = time.time()
        inject_id = DataHelpers.get_inject_id(data)
        self.helper.api.inject.execution_reception(
            inject_id=inject_id, data={"tracking_total_count": 1}
        )

        try:
            contract_id = DataHelpers.get_injector_contract_id(data)
            content = DataHelpers.get_content(data)
            query = content.get("query")
            if contract_id != DOMAIN_DISCOVERY_CONTRACT and not query:
                raise ValueError("A Censys search query is required")

            if contract_id == DOMAIN_DISCOVERY_CONTRACT:
                result = run_domain_discovery(
                    self.client,
                    content,
                    hostname_lookup(self.helper, inject_id),
                    assets=data.get("assets") or [],
                    logger=self.helper.injector_logger,
                )
            elif contract_id == HOST_SEARCH_CONTRACT:
                result = run_host_search(
                    self.client, query, hostname_lookup(self.helper, inject_id)
                )
            elif contract_id == CERT_SEARCH_CONTRACT:
                result = self.client.search_certificates(query)
            else:
                raise ValueError(f"Unsupported contract id: {contract_id}")

            callback_data = {
                "execution_message": result.message,
                "execution_status": "SUCCESS" if result.success else "ERROR",
                "execution_duration": int(time.time() - start),
                "execution_action": "complete",
            }
            if result.success:
                callback_data["execution_output_structured"] = json.dumps(
                    result.outputs
                )
            self.helper.api.inject.execution_callback(
                inject_id=inject_id, data=callback_data
            )
        except Exception as e:
            self.helper.api.inject.execution_callback(
                inject_id=inject_id,
                data={
                    "execution_message": str(e),
                    "execution_status": "ERROR",
                    "execution_duration": int(time.time() - start),
                    "execution_action": "complete",
                },
            )

    def start(self):
        self.helper.injector_logger.info("Starting Censys injector...")
        self.helper.listen(message_callback=self.process_message)


if __name__ == "__main__":
    OpenAEVCensys().start()
