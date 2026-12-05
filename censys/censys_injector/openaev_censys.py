import json
import time
from typing import Dict

import requests
from censys_injector.client.censys_client import CensysClient, CensysResult
from censys_injector.configuration.config_loader import ConfigLoader
from censys_injector.contracts_censys import (
    AUTO_CREATE_ASSETS_KEY,
    CERT_SEARCH_CONTRACT,
    CREATE_OUT_OF_SCOPE_KEY,
    DOMAIN_DISCOVERY_CONTRACT,
    DOMAIN_KEY,
    HOST_SEARCH_CONTRACT,
    ORGANIZATION_KEY,
)
from censys_injector.discovery import build_query, discover
from pyoaev.helpers import OpenAEVConfigHelper, OpenAEVInjectorHelper

from injector_common.data_helpers import DataHelpers
from injector_common.dump_config import intercept_dump_argument
from injector_common.scope import parse_domains

ICON_PATH = "censys_injector/img/icon-censys.png"


def is_checked(value) -> bool:
    """A contract checkbox as the platform sends it: a boolean, or a string
    ('true', '', 'false') on some versions."""
    if isinstance(value, str):
        return value.strip().lower() == "true"
    return bool(value)


def run_domain_discovery(client: CensysClient, content: Dict) -> CensysResult:
    """Search the hosts of the seed domain(s), split them by scope and return
    the outputs. ``found_assets`` is sent only when Auto-Create assets is ticked,
    as on Shodan Domain Discovery: the platform creates every asset it gets."""
    domains = parse_domains(content.get(DOMAIN_KEY))
    query = build_query(domains, content.get(ORGANIZATION_KEY))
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
    return CensysResult(True, message, outputs)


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
        censys_conf = self.config_loader.censys
        self.client = CensysClient(
            api_id=censys_conf.api_id.get_secret_value(),
            api_secret=censys_conf.api_secret.get_secret_value(),
            base_url=censys_conf.base_url,
            per_page=censys_conf.per_page,
            max_pages=censys_conf.max_pages,
            logger=self.helper.injector_logger,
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
                result = run_domain_discovery(self.client, content)
            elif contract_id == HOST_SEARCH_CONTRACT:
                result = self.client.search_hosts(query)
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
