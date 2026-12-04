from pyoaev.helpers import OpenAEVInjectorHelper
from tls_pqc.contracts.tls_pqc_constants import (
    DEFAULT_PORTS,
    PORTS_KEY,
    PROBE_TIMEOUT_KEY,
)
from tls_pqc.helpers.endpoints import Endpoint, build_endpoints, parse_ports

from injector_common.constants import TARGET_PROPERTY_SELECTOR_KEY, TARGET_SELECTOR_KEY
from injector_common.scan_budget import positive_int
from injector_common.targets import TargetProperty, Targets


class MessageData:
    def __init__(self, data: dict, helper: OpenAEVInjectorHelper):
        self.inject_id = data["injection"]["inject_id"]
        self.contract_id = data["injection"]["inject_injector_contract"][
            "injector_contract_id"
        ]

        content = data["injection"]["inject_content"]
        self.selector_key = content[TARGET_SELECTOR_KEY]
        # The contract shows the property selector for assets and asset groups
        # only: a manual target list carries no such field, so default it.
        self.selector_property = content.get(
            TARGET_PROPERTY_SELECTOR_KEY, TargetProperty.AUTOMATIC.name.lower()
        )

        self.target_results = Targets.extract_targets(
            self.selector_key, self.selector_property, data, helper
        )
        self.targets_meta = Targets.extract_target_meta(
            self.selector_key, self.selector_property, data, helper
        )

        self.ports_value = content.get(PORTS_KEY)
        # Empty: the deployment default.
        self.probe_timeout = positive_int(content.get(PROBE_TIMEOUT_KEY))

        self.expectation_types = [
            expectation.get("expectation_type")
            for expectation in content.get("expectations", [])
            if expectation.get("expectation_type")
        ]
        self.raw_data = data

    def get_targets(self) -> list:
        targets = self.target_results.targets
        if not targets:
            message = "No target identified for the property " + str(
                self.selector_property
            )
            if Targets.skipped_of(self.target_results):
                message += ": " + self.target_results.describe_skipped()
            raise ValueError(message)
        return targets

    def get_endpoints(self) -> list[Endpoint]:
        """Every host and port to probe. Raises ValueError on no target or an
        invalid port list."""
        ports = parse_ports(self.ports_value, DEFAULT_PORTS)
        return build_endpoints(
            self.get_targets(), ports, self.target_results.ip_to_asset_id_map
        )
