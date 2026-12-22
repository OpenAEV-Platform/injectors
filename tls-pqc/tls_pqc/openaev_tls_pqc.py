import json
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Set

from pyoaev.helpers import OpenAEVConfigHelper, OpenAEVInjectorHelper
from pyoaev.signatures import (
    ExtraSignatureData,
    SignatureManager,
    build_network_configs,
)
from pyoaev.signatures.models import ExecutionDetails
from pyoaev.signatures.types import ExecutionStatus
from tls_pqc.configuration.config_loader import ConfigLoader
from tls_pqc.contracts.tls_pqc_constants import (
    ACTION_OUTPUT_FIELD,
    EXPOSURE_IDS,
    EXPOSURES_FIELD,
    FINDINGS_FIELD,
    PQC_READY_FIELD,
    SECURITY_PLATFORM_DESCRIPTION,
    SECURITY_PLATFORM_LOGO_PATH,
    SECURITY_PLATFORM_NAME,
    SECURITY_PLATFORM_TYPE,
    SEVERITY_HIGH,
    SEVERITY_MEDIUM,
    TYPE,
    WEAKNESSES_FIELD,
)
from tls_pqc.helpers.endpoints import Endpoint
from tls_pqc.helpers.manual_assets import attach_matched_assets, match_manual_hosts
from tls_pqc.helpers.tls_probe import (
    WEAKNESS_KINDS,
    EndpointReport,
    probe_endpoint,
)
from tls_pqc.models.data import MessageData

from injector_common.dump_config import intercept_dump_argument
from injector_common.inject_gone import abort_on_inject_gone
from injector_common.outcomes import (
    MAX_TRACE_MESSAGE_LENGTH,
    NOT_SCANNED,
    TargetOutcome,
    send_scan_started_trace,
    send_skipped_asset_traces,
    send_target_outcome_traces,
)
from injector_common.scan_budget import (
    SCAN_TIMEOUT_FIELD,
    ScanTimeLimit,
    resolve_scan_timeout,
    send_scan_time_limit_trace,
)
from injector_common.target_completion import TargetCompletion
from injector_common.targets import TargetExtractionResult, TargetResolution, Targets

# Deployment variable of the whole-run ceiling, named in the time limit traces.
DEPLOYMENT_VARIABLE = "TLS_PQC_SCAN_TIMEOUT"

# Execution trace of an inject on manual targets: OpenAEV creates the
# per-target expectations from the inject's assets, so a manual host gets none.
MANUAL_TARGETS_NOTE = (
    "Manual targets carry no per-target expectation: the 'Post-quantum ready' "
    "verdict is given per asset. Target assets or an asset group to get a "
    "Not vulnerable / Vulnerable result per target from this security platform."
)

ASSET_READY = "ready"
ASSET_NOT_READY = "not_ready"


def run_checks(
    endpoints: List[Endpoint],
    probe_timeout: float,
    deadline: float,
    probe: Callable[..., EndpointReport] = probe_endpoint,
    clock: Callable[[], float] = time.time,
) -> dict:
    """Probe every endpoint in order until ``deadline`` and build the result:
    message, status and outputs (findings, ready endpoints, full report)."""
    reports: List[EndpointReport] = []
    not_checked: List[Endpoint] = []
    for endpoint in endpoints:
        if clock() >= deadline:
            not_checked.append(endpoint)
            continue
        reports.append(
            probe(
                endpoint.host,
                endpoint.port,
                server_name=endpoint.server_name,
                asset_id=endpoint.asset_id,
                timeout=probe_timeout,
                deadline=deadline,
                clock=clock,
            )
        )
    return build_result(reports, not_checked)


def weakness_entry(asset_id: Optional[str], host: str, line: str, details: str) -> Dict:
    """One Weakness output entry: a certificate weak today (expired, SHA-1
    signature, key too small). OpenAEV attaches the finding to the asset named
    by asset_id, the unknown location when there is none (a manual target); the
    finding value is the name. Medium: it never fails the VULNERABILITY
    expectation."""
    return {
        "asset_id": asset_id,
        "host": host,
        "name": line,
        "severity": SEVERITY_MEDIUM,
        "details": details,
    }


def note_entry(asset_id: Optional[str], host: str, line: str) -> Dict:
    """One Text output entry, a migration note {name, asset_id, host}: OpenAEV
    records the note (its name) as a text finding attached to the asset named by
    asset_id, the unknown location when there is none (a manual target). No
    severity: a note never fails the VULNERABILITY expectation."""
    return {"name": line, "asset_id": asset_id, "host": host}


def exposure_entry(asset_id: Optional[str], host: str, kind: str) -> Dict:
    """One exposure output entry, CVE-shaped {id, host, severity, asset_id}:
    OpenAEV turns it into a high finding on the asset and fails the asset's
    VULNERABILITY expectation (InjectExpectationService
    .matchesVulnerabilityExpectations attributes it by asset_id). An asset with
    no exposure entry is scored not vulnerable."""
    return {
        "id": EXPOSURE_IDS[kind],
        "host": host,
        "severity": SEVERITY_HIGH,
        "asset_id": asset_id,
    }


def endpoint_label(endpoint: Endpoint) -> str:
    return EndpointReport(host=endpoint.host, port=endpoint.port).endpoint


def build_result(reports: List[EndpointReport], not_checked: List[Endpoint]) -> dict:
    # Migration notes (Text, no severity): sound today but classical, TLS 1.3
    # missing, an endpoint not reached or not checked. Never a failure.
    findings: List[Dict] = []
    weaknesses: List[Dict] = []
    exposures: List[Dict] = []
    ready: List[str] = []
    # The inventory per asset: every endpoint checked, ready or not. A ready
    # endpoint is no problem, so it is never a finding: OpenAEV findings have no
    # passed state (FindingStatus is OPEN, NOT_REPRODUCED or RESOLVED).
    by_asset: Dict[str, Dict] = {}

    def inventory(asset_id: Optional[str], endpoint: str, state: str) -> None:
        entry = by_asset.setdefault(
            asset_id or "",
            {
                "ready": [],
                "not_ready": [],
                "not_checked": [],
                "vulnerable": [],
                "unreachable": [],
            },
        )
        entry[state].append(endpoint)

    for report in reports:
        # A ready endpoint can still carry a problem line (a leaf key below the
        # transition floor): it stays a finding, the endpoint stays ready.
        if report.pqc_ready:
            ready.append(report.endpoint)
            inventory(report.asset_id, report.endpoint, "ready")
        else:
            inventory(report.asset_id, report.endpoint, "not_ready")
        details = (
            f"version {report.negotiated_version or 'none'}, "
            f"group {report.negotiated_group or 'none'}, "
            f"accepted {', '.join(report.accepted_versions) or 'none'}"
        )
        chain = ", ".join(
            f"{c.public_key_algorithm} {c.public_key_size or '?'}"
            for c in report.certificates
        )
        by_asset[report.asset_id or ""].setdefault("details", []).append(
            f"{report.endpoint} {report.negotiated_version or 'no TLS'}, "
            f"group {report.negotiated_group or 'none'}, "
            f"chain {chain or 'none'}"
        )
        if not report.reachable:
            inventory(report.asset_id, report.endpoint, "unreachable")
        exposed = report.exposures()
        if exposed:
            inventory(report.asset_id, report.endpoint, "vulnerable")
        exposed_kinds = set()
        for kind, _line in exposed:
            # One exposure per endpoint and kind (a host with two legacy
            # protocols is one legacy protocol exposure).
            if kind in exposed_kinds:
                continue
            exposed_kinds.add(kind)
            exposures.append(exposure_entry(report.asset_id, report.endpoint, kind))
        exposure_lines = {line for _, line in exposed}
        for kind, line in report.problems():
            if line in exposure_lines:
                # Reported once, as a high exposure (CVE output), never twice.
                continue
            if kind in WEAKNESS_KINDS:
                weaknesses.append(
                    weakness_entry(report.asset_id, report.host, line, details)
                )
            else:
                findings.append(note_entry(report.asset_id, report.host, line))
    for endpoint in not_checked:
        label = endpoint_label(endpoint)
        inventory(endpoint.asset_id, label, "not_checked")
        findings.append(
            note_entry(
                endpoint.asset_id,
                endpoint.host,
                f"{label}: not checked (scan time limit reached)",
            )
        )

    reachable = [r for r in reports if r.reachable]
    if not reachable:
        status = ExecutionStatus.ERROR
    elif not_checked or len(reachable) < len(reports):
        status = ExecutionStatus.WARNING
    else:
        status = ExecutionStatus.EXECUTED

    vulnerable_endpoints = sum(len(e["vulnerable"]) for e in by_asset.values())
    message = (
        f"TLS and post-quantum readiness: {len(reports)} endpoint(s) checked, "
        f"{len(ready)} post-quantum ready, {vulnerable_endpoints} vulnerable, "
        f"{len(exposures)} exposure(s), {len(weaknesses)} weakness(es), "
        f"{len(findings)} note(s)"
    )
    if not_checked:
        message += f", {len(not_checked)} not checked (scan time limit reached)"
    unreachable = len(reports) - len(reachable)
    if unreachable:
        message += f", {unreachable} unreachable"

    report = {
        "endpoints": [r.to_dict() for r in reports],
        "not_checked": [endpoint_label(e) for e in not_checked],
        "by_asset": by_asset,
    }
    outputs = {
        FINDINGS_FIELD: findings,
        WEAKNESSES_FIELD: weaknesses,
        EXPOSURES_FIELD: exposures,
        PQC_READY_FIELD: ready,
        ACTION_OUTPUT_FIELD: json.dumps(report, sort_keys=True),
    }
    if not reachable:
        # OpenAEV scores every asset of the inject "Not vulnerable" once the
        # CVE output is present, even empty: nothing reached, no verdict.
        del outputs[EXPOSURES_FIELD]
    return {
        "message": message,
        "status": status,
        "by_asset": by_asset,
        "outputs": outputs,
    }


@dataclass
class AssetReadiness(TargetOutcome):
    """The outcome of one asset, reported in its asset-scoped trace: ready only
    when every endpoint of the asset was checked and is post-quantum ready."""

    ready: List[str] = field(default_factory=list)
    not_ready: List[str] = field(default_factory=list)
    not_checked: List[str] = field(default_factory=list)
    # Endpoints with an exposure (classical-only key exchange or a protocol
    # older than TLS 1.2): the asset's VULNERABILITY expectation fails.
    vulnerable: List[str] = field(default_factory=list)
    # Endpoints whose handshake failed: no verdict for them.
    unreachable: List[str] = field(default_factory=list)
    # Per endpoint: negotiated protocol, key exchange group, chain keys.
    details: List[str] = field(default_factory=list)

    @classmethod
    def of(cls, resolution: TargetResolution, entry: Dict) -> "AssetReadiness":
        if not entry["ready"] and not entry["not_ready"]:
            state = NOT_SCANNED
        elif entry["not_ready"] or entry["not_checked"]:
            state = ASSET_NOT_READY
        else:
            state = ASSET_READY
        return cls(
            resolution,
            state,
            ready=list(entry["ready"]),
            not_ready=list(entry["not_ready"]),
            not_checked=list(entry["not_checked"]),
            vulnerable=list(entry.get("vulnerable") or []),
            unreachable=list(entry.get("unreachable") or []),
            details=list(entry.get("details") or []),
        )

    @property
    def status(self) -> ExecutionStatus:
        """ERROR for an asset without a verdict: the platform reads a successful
        trace as a completed test, and would score its expectation not vulnerable."""
        if self.state == ASSET_READY:
            return ExecutionStatus.EXECUTED
        return ExecutionStatus.WARNING if self.assessed else ExecutionStatus.ERROR

    @property
    def assessed(self) -> bool:
        """False when the asset gets no verdict: nothing checked, or every
        handshake failed without an exposure."""
        if self.state == NOT_SCANNED:
            return False
        reached = [
            endpoint
            for endpoint in self.ready + self.not_ready
            if endpoint not in self.unreachable
        ]
        return bool(self.vulnerable) or bool(reached)

    def describe(self) -> str:
        """E.g. 'web-01.example.com (asset web-01): post-quantum ready
        (web-01.example.com:443), not post-quantum ready (web-01.example.com:8443)'."""
        target = self.resolution.target
        label = self.resolution.asset_label()
        subject = f"{target} (asset {label})" if label else target
        groups = [
            ("post-quantum ready", self.ready),
            ("not post-quantum ready", self.not_ready),
            ("not checked, scan time limit reached", self.not_checked),
        ]
        details = ", ".join(
            f"{name} ({', '.join(endpoints)})"
            for name, endpoints in groups
            if endpoints
        )
        if self.state != NOT_SCANNED:
            if self.vulnerable:
                verdict = f"vulnerable ({', '.join(self.vulnerable)})"
            elif not self.assessed:
                verdict = "not assessed (TLS handshake failed)"
            else:
                verdict = "not vulnerable"
            details = f"{details}; verdict: {verdict}"
        if self.details:
            details = f"{details}; {'; '.join(self.details)}"
        text = f"{subject}: {details}"
        if len(text) > MAX_TRACE_MESSAGE_LENGTH:
            text = text[: MAX_TRACE_MESSAGE_LENGTH - 3] + "..."
        return text


def asset_outcomes(
    by_asset: Dict[str, Dict], target_results: TargetExtractionResult
) -> List[AssetReadiness]:
    """One outcome per asset of the inventory. The endpoints of a manual target
    are filed under no asset and get none."""
    resolutions: Dict[str, TargetResolution] = {}
    for resolution in Targets.resolutions_of(target_results):
        if resolution.asset_id:
            resolutions.setdefault(resolution.asset_id, resolution)
    outcomes: List[AssetReadiness] = []
    for asset_id, entry in by_asset.items():
        if not asset_id:
            continue
        endpoints = entry["ready"] + entry["not_ready"] + entry["not_checked"]
        resolution = resolutions.get(asset_id) or TargetResolution(
            target=endpoints[0], asset_id=asset_id
        )
        outcomes.append(AssetReadiness.of(resolution, entry))
    return outcomes


def add_out_of_scope(result: dict, out_of_scope: List[Endpoint]) -> int:
    """Name the endpoints the scope guard held back in the message and in the
    full report (``out_of_scope``); they were never probed. Returns their
    count."""
    labels = [endpoint_label(e) for e in list(out_of_scope or [])]
    if not labels:
        return 0
    result[
        "message"
    ] += f", {len(labels)} held back out of scope (not probed): " + ", ".join(labels)
    report = json.loads(result["outputs"][ACTION_OUTPUT_FIELD])
    report["out_of_scope"] = labels
    result["outputs"][ACTION_OUTPUT_FIELD] = json.dumps(report, sort_keys=True)
    return len(labels)


class OpenAEVTlsPqc:
    def __init__(self):
        self.config_loader = ConfigLoader()
        self.config = OpenAEVConfigHelper.from_configuration_object(
            self.config_loader.to_daemon_config()
        )
        intercept_dump_argument(self.config.get_config_obj())
        self.helper = OpenAEVInjectorHelper(
            self.config, open(SECURITY_PLATFORM_LOGO_PATH, "rb")
        )

    def scan_time_limit_for(self, inject_value) -> ScanTimeLimit:
        """The whole-run ceiling: the inject field scan_timeout_seconds, else
        TLS_PQC_SCAN_TIMEOUT, else derived from the platform threshold."""
        return resolve_scan_timeout(
            self.helper,
            {SCAN_TIMEOUT_FIELD: inject_value},
            self.config_loader.tls_pqc.scan_timeout,
            DEPLOYMENT_VARIABLE,
        )

    def probe_timeout_for(self, msg_data: MessageData) -> int:
        return (
            msg_data.probe_timeout
            or self.config_loader.tls_pqc.default_probe_timeout_seconds
        )

    def process_message(self, data: dict) -> None:
        # A 404 on any callback means the inject was deleted on the platform:
        # stop with one log line, never a traceback in the per-message thread.
        with abort_on_inject_gone(self.helper.injector_logger, data):
            self._process_message(data)

    def _process_message(self, data: dict) -> None:
        start = time.time()
        msg_data: Optional[MessageData] = None
        try:
            msg_data = MessageData(data, self.helper)
            endpoints = msg_data.get_endpoints()
        except Exception as err:
            skipped = Targets.skipped_of(msg_data.target_results) if msg_data else []
            self._report_pre_execution_failure(data, start, err, skipped)
            return

        self.helper.api.inject.execution_reception(
            inject_id=msg_data.inject_id, data={"tracking_total_count": 1}
        )
        signatures = self._start_signatures(msg_data)
        if msg_data.selector_key == "manual":
            endpoints = self._attach_manual_assets(msg_data, endpoints, start)
        completion = TargetCompletion.of(
            self.helper, msg_data.inject_id, msg_data.target_results, label="TLS check"
        )
        send_skipped_asset_traces(
            self.helper,
            msg_data.inject_id,
            Targets.skipped_of(msg_data.target_results),
            start,
            completion=completion,
            status=ExecutionStatus.ERROR,
        )
        limit = self.scan_time_limit_for(None)
        send_scan_started_trace(
            self.helper, msg_data.inject_id, label="TLS check", start=start
        )

        outcomes: List[AssetReadiness] = []
        try:
            result = run_checks(
                endpoints,
                probe_timeout=self.probe_timeout_for(msg_data),
                deadline=start + limit.seconds,
            )
            if result.get("not_checked"):
                send_scan_time_limit_trace(
                    self.helper, msg_data.inject_id, limit, DEPLOYMENT_VARIABLE, start
                )
            outcomes = asset_outcomes(
                result.get("by_asset") or {}, msg_data.target_results
            )
            status = result["status"]
            if status == ExecutionStatus.EXECUTED and Targets.skipped_of(
                msg_data.target_results
            ):
                # Assets without a target value were never checked.
                status = ExecutionStatus.WARNING
            held_back = add_out_of_scope(result, msg_data.out_of_scope)
            if status == ExecutionStatus.EXECUTED and held_back:
                # Targets outside the scope domains were never checked.
                status = ExecutionStatus.WARNING
            callback_data = {
                "execution_message": result["message"],
                "execution_status": status,
                "execution_output_structured": json.dumps(result["outputs"]),
            }
        except Exception as err:  # noqa: BLE001
            self.helper.injector_logger.error("TLS check failed: " + str(err))
            callback_data = {
                "execution_message": "TLS check failed: " + str(err),
                "execution_status": ExecutionStatus.ERROR,
            }
        send_target_outcome_traces(
            self.helper,
            msg_data.inject_id,
            outcomes,
            start,
            completion=completion,
        )
        callback_data["execution_action"] = "complete"
        callback_data["execution_duration"] = int(time.time() - start)
        completion.complete(callback_data)
        self._send_signatures(
            msg_data,
            signatures,
            callback_data["execution_status"] == ExecutionStatus.ERROR,
            {o.resolution.asset_id for o in outcomes if o.assessed},
        )

    def _start_signatures(self, msg_data: MessageData):
        """Pre-execution signatures of the asset targets, as Nuclei builds
        them; None for manual targets (no asset to attribute them to) or when
        they cannot be built (logged, the check still runs)."""
        if not msg_data.targets_meta:
            return None
        try:
            manager = SignatureManager(self.helper.api)
            configs = build_network_configs(msg_data.get_targets())
            execution = manager.build_execution_signatures(config=configs)
            return manager, execution, ExecutionDetails()
        except Exception as err:  # noqa: BLE001
            self.helper.injector_logger.warning(
                "Could not build the execution signatures: "
                f"{type(err).__name__} - {err}"
            )
            return None

    def _send_signatures(
        self,
        msg_data: MessageData,
        signatures,
        failed: bool,
        assessed_assets: Set[str],
    ):
        """Post-execution signatures with the VULNERABILITY extra signature,
        so the 'Post-quantum ready' expectation of each assessed asset is
        filled by this security platform. An asset without a verdict gets
        none: an empty signature reads as Not vulnerable. Best-effort: a
        failure is logged, never raised."""
        if not signatures:
            return
        manager, execution, details = signatures
        if not isinstance(execution, list):
            execution = [execution]
        try:
            # strict: a size mismatch fails (logged below) rather than give an
            # asset the signature of another one or drop a target silently
            pairs = [
                (signature, meta)
                for signature, meta in zip(
                    execution, msg_data.targets_meta, strict=True
                )
                if meta.asset_id in assessed_assets
            ]
            if not pairs:
                return
            execution = [signature for signature, _ in pairs]
            targets_meta = [meta for _, meta in pairs]
            manager.post_execution_updates(
                execution_details=details,
                execution_signatures=execution,
                tool_output={"error_info": {"exit_code": 1}} if failed else {},
            )
            payload = manager.build_payload(
                execution_signatures=execution,
                targets_meta=targets_meta,
                expectation_types=msg_data.expectation_types,
                extra_signatures=ExtraSignatureData(
                    vulnerability={
                        "cves_tested": [],
                        "cves_found_vulnerable": [],
                    }
                ),
            )
            manager.send_signatures(
                inject_id=msg_data.inject_id,
                execution_details=details,
                signatures=payload,
            )
        except Exception as err:  # noqa: BLE001
            self.helper.injector_logger.warning(
                f"Could not send the signatures of inject {msg_data.inject_id}: "
                f"{type(err).__name__} - {err}"
            )

    def _attach_manual_assets(
        self, msg_data: MessageData, endpoints: List[Endpoint], start: float
    ) -> List[Endpoint]:
        """A manual host that is the hostname of exactly one asset is checked
        as that asset; the trace says so, and says that manual targets carry no
        per-target expectation."""
        matches = match_manual_hosts(
            self.helper, msg_data.inject_id, [e.host for e in endpoints]
        )
        attached = attach_matched_assets(endpoints, matches)
        message = MANUAL_TARGETS_NOTE
        if matches:
            message += " Results attached to the asset of the same hostname: " + (
                ", ".join(
                    f"{host} (asset {m.asset_name or m.asset_id})"
                    for host, m in matches.items()
                )
            )
        try:
            self.helper.api.inject.execution_callback(
                inject_id=msg_data.inject_id,
                data={
                    "execution_message": message[:MAX_TRACE_MESSAGE_LENGTH],
                    "execution_status": ExecutionStatus.WARNING,
                    "execution_duration": int(time.time() - start),
                    "execution_action": "command_execution",
                },
            )
        except Exception as err:  # noqa: BLE001
            self.helper.injector_logger.error(
                f"Failed to send the manual targets trace: {err}"
            )
        return attached

    def _register_security_platform(self) -> None:
        """Declare the injector as a VULNERABILITY_SCANNER security platform
        (best-effort), keyed on the injector type so every deployment shares
        one entry and the platform attributes the VULNERABILITY verdicts to it.
        An OpenAEV without that platform type rejects the call: the injector
        logs a warning and keeps working."""
        try:
            with open(SECURITY_PLATFORM_LOGO_PATH, "rb") as logo:
                document = self.helper.api.document.upsert(
                    document={}, file=("icon-tls-pqc.png", logo, "image/png")
                )
            self.helper.api.security_platform.upsert(
                {
                    "asset_name": SECURITY_PLATFORM_NAME,
                    "asset_external_reference": self.config.get_conf(
                        "injector_type", default=TYPE
                    ),
                    "asset_description": SECURITY_PLATFORM_DESCRIPTION,
                    "security_platform_type": SECURITY_PLATFORM_TYPE,
                    "security_platform_logo_light": document.get("document_id"),
                    "security_platform_logo_dark": document.get("document_id"),
                }
            )
            self.helper.injector_logger.info(
                "Registered TLS and post-quantum readiness as a security platform "
                "(vulnerability scanner)"
            )
        except Exception as err:  # noqa: BLE001
            self.helper.injector_logger.warning(
                "Could not register TLS and post-quantum readiness as a security "
                "platform (requires an OpenAEV version supporting the "
                "VULNERABILITY_SCANNER platform type): " + str(err)
            )

    def _report_pre_execution_failure(
        self, data: dict, start: float, err: Exception, skipped=None
    ) -> None:
        injection = data.get("injection") if isinstance(data, dict) else None
        inject_id = injection.get("inject_id") if isinstance(injection, dict) else None
        if not inject_id:
            self.helper.injector_logger.error(
                "TLS check pre-execution failure with unresolvable inject id: "
                + str(err)
            )
            return
        self.helper.injector_logger.error(
            "TLS check pre-execution failure: " + str(err)
        )
        self.helper.api.inject.execution_reception(
            inject_id=inject_id, data={"tracking_total_count": 1}
        )
        send_skipped_asset_traces(
            self.helper, inject_id, skipped, start, status=ExecutionStatus.ERROR
        )
        self.helper.api.inject.execution_callback(
            inject_id=inject_id,
            data={
                "execution_message": "Pre-execution failure: " + str(err),
                "execution_status": ExecutionStatus.ERROR,
                "execution_duration": int(time.time() - start),
                "execution_action": "complete",
            },
        )

    def start(self):
        self._register_security_platform()
        self.helper.listen(message_callback=self.process_message)


if __name__ == "__main__":
    OpenAEVTlsPqc().start()
