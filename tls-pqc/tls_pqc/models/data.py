from pyoaev.helpers import OpenAEVInjectorHelper
from tls_pqc.contracts.tls_pqc_constants import (
    CONFIRMED_HOSTS_KEY,
    DEFAULT_PORTS,
    PORTS_KEY,
    PROBE_TIMEOUT_KEY,
    SCOPE_DOMAINS_KEY,
)
from tls_pqc.helpers.endpoints import Endpoint, build_endpoints, parse_ports
from tls_pqc.helpers.scope_guard import ScopeGuard

from injector_common.constants import (
    ASSETS_KEY_RABBITMQ,
    TARGET_PROPERTY_SELECTOR_KEY,
    TARGET_SELECTOR_KEY,
)
from injector_common.scan_budget import positive_int
from injector_common.targets import TargetProperty, Targets


class MessageData:
    def __init__(self, data: dict, helper: OpenAEVInjectorHelper):
        self.inject_id = data["injection"]["inject_id"]
        self.contract_id = data["injection"]["inject_injector_contract"][
            "injector_contract_id"
        ]

        content = data["injection"]["inject_content"]
        self.selector_key = Targets.selector_value(content[TARGET_SELECTOR_KEY])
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
        # Raises ValueError on a scope domain that is not a domain name.
        self.scope_guard = ScopeGuard.from_values(
            content.get(SCOPE_DOMAINS_KEY),
            content.get(CONFIRMED_HOSTS_KEY),
            data.get(ASSETS_KEY_RABBITMQ) or [],
        )
        # The endpoints the scope guard held back, filled by get_endpoints.
        self.out_of_scope: list[Endpoint] = []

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
        """Every host and port to probe, within the scope guard. The endpoints
        it holds back are kept in ``out_of_scope``. Raises ValueError on no
        target, an invalid port list, or every target out of scope."""
        ports = parse_ports(self.ports_value, DEFAULT_PORTS)
        endpoints = build_endpoints(
            self.get_targets(), ports, self.target_results.ip_to_asset_id_map
        )
        decision = self.scope_guard.split(endpoints)
        self.out_of_scope = decision.held_back
        if endpoints and not decision.allowed:
            raise ValueError(
                "Every target is outside the scope domains "
                + ", ".join(self.scope_guard.domains)
                + ": nothing probed (confirm a host in 'Out-of-scope hosts "
                "confirmed for probing' to check it)"
            )
        return decision.allowed
