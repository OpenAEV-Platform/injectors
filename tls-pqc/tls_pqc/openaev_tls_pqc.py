import json
import time
from typing import Callable, List, Optional

from injector_common.callbacks import call_with_retry
from injector_common.dump_config import intercept_dump_argument
from injector_common.inject_gone import abort_on_inject_gone
from injector_common.outcomes import (
    ERROR,
    EXECUTED,
    WARNING,
    send_skipped_asset_traces,
)
from injector_common.scan_budget import (
    SCAN_TIMEOUT_FIELD,
    ScanTimeLimit,
    resolve_scan_timeout,
    send_scan_time_limit_trace,
)
from injector_common.targets import Targets
from pyoaev.helpers import OpenAEVConfigHelper, OpenAEVInjectorHelper

from tls_pqc.configuration.config_loader import ConfigLoader
from tls_pqc.contracts.tls_pqc_constants import (
    ACTION_OUTPUT_FIELD,
    FINDINGS_FIELD,
    PQC_READY_FIELD,
)
from tls_pqc.helpers.endpoints import Endpoint
from tls_pqc.helpers.tls_probe import EndpointReport, probe_endpoint
from tls_pqc.models.data import MessageData

# Deployment variable of the whole-run ceiling, named in the time limit traces.
DEPLOYMENT_VARIABLE = "TLS_PQC_SCAN_TIMEOUT"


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
    not_checked: List[str] = []
    for endpoint in endpoints:
        if clock() >= deadline:
            not_checked.append(f"{endpoint.host}:{endpoint.port}")
            continue
        reports.append(
            probe(
                endpoint.host,
                endpoint.port,
                server_name=endpoint.server_name,
                asset_id=endpoint.asset_id,
                timeout=probe_timeout,
            )
        )
    return build_result(reports, not_checked)


def build_result(reports: List[EndpointReport], not_checked: List[str]) -> dict:
    findings: List[str] = []
    ready: List[str] = []
    for report in reports:
        lines = report.findings()
        if report.pqc_ready:
            ready.append(report.endpoint)
        else:
            findings.extend(lines)
    findings.extend(
        f"{endpoint}: not checked (scan time limit reached)" for endpoint in not_checked
    )

    reachable = [r for r in reports if r.reachable]
    if not reachable:
        status = ERROR
    elif not_checked or len(reachable) < len(reports):
        status = WARNING
    else:
        status = EXECUTED

    message = (
        f"TLS and post-quantum readiness: {len(reports)} endpoint(s) checked, "
        f"{len(ready)} post-quantum ready, {len(findings)} finding(s)"
    )
    if not_checked:
        message += f", {len(not_checked)} not checked (scan time limit reached)"
    unreachable = len(reports) - len(reachable)
    if unreachable:
        message += f", {unreachable} unreachable"

    report = {
        "endpoints": [r.to_dict() for r in reports],
        "not_checked": not_checked,
    }
    return {
        "message": message,
        "status": status,
        "outputs": {
            FINDINGS_FIELD: findings,
            PQC_READY_FIELD: ready,
            ACTION_OUTPUT_FIELD: json.dumps(report, sort_keys=True),
        },
    }


class OpenAEVTlsPqc:
    def __init__(self):
        self.config_loader = ConfigLoader()
        self.config = OpenAEVConfigHelper.from_configuration_object(
            self.config_loader.to_daemon_config()
        )
        intercept_dump_argument(self.config.get_config_obj())
        self.helper = OpenAEVInjectorHelper(
            self.config, open("tls_pqc/img/icon-tls-pqc.png", "rb")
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
        send_skipped_asset_traces(
            self.helper,
            msg_data.inject_id,
            Targets.skipped_of(msg_data.target_results),
            start,
        )
        limit = self.scan_time_limit_for(None)
        send_scan_time_limit_trace(
            self.helper, msg_data.inject_id, limit, DEPLOYMENT_VARIABLE, start
        )

        try:
            result = run_checks(
                endpoints,
                probe_timeout=self.probe_timeout_for(msg_data),
                deadline=start + limit.seconds,
            )
            status = result["status"]
            if status == EXECUTED and Targets.skipped_of(msg_data.target_results):
                # Assets without a target value were never checked.
                status = WARNING
            callback_data = {
                "execution_message": result["message"],
                "execution_status": status,
                "execution_output_structured": json.dumps(result["outputs"]),
            }
        except Exception as err:  # noqa: BLE001
            self.helper.injector_logger.error("TLS check failed: " + str(err))
            callback_data = {
                "execution_message": "TLS check failed: " + str(err),
                "execution_status": ERROR,
            }
        callback_data["execution_action"] = "complete"
        callback_data["execution_duration"] = int(time.time() - start)
        call_with_retry(
            lambda: self.helper.api.inject.execution_callback(
                inject_id=msg_data.inject_id, data=callback_data
            ),
            self.helper.injector_logger,
            f"Terminal callback of inject {msg_data.inject_id}",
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
        send_skipped_asset_traces(self.helper, inject_id, skipped, start)
        self.helper.api.inject.execution_callback(
            inject_id=inject_id,
            data={
                "execution_message": "Pre-execution failure: " + str(err),
                "execution_status": ERROR,
                "execution_duration": int(time.time() - start),
                "execution_action": "complete",
            },
        )

    def start(self):
        self.helper.listen(message_callback=self.process_message)


if __name__ == "__main__":
    OpenAEVTlsPqc().start()
