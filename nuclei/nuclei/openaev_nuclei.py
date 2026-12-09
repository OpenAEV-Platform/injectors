import json
import os
import subprocess
import threading
import time
from typing import Dict, List, Optional

from pyoaev.helpers import OpenAEVConfigHelper, OpenAEVInjectorHelper
from pyoaev.signatures import (
    ExtraSignatureData,
    SignatureManager,
    build_network_configs,
)
from pyoaev.signatures.models import ExecutionDetails

from injector_common.dump_config import intercept_dump_argument
from injector_common.inject_gone import abort_on_inject_gone, is_inject_gone
from injector_common.outcomes import send_skipped_asset_traces
from injector_common.scan_budget import (  # noqa: F401 (re-exported for tests)
    DEFAULT_SCAN_TIMEOUT,
    SCAN_TIMEOUT_FIELD,
    THRESHOLD_SETTING_KEY,
    ScanTimeLimit,
    resolve_scan_timeout,
    send_scan_time_limit_trace,
)
from injector_common.target_completion import TargetCompletion
from injector_common.targets import Targets
from injector_common.traces import send_per_target_traces
from nuclei.configuration.config_loader import ConfigLoader
from nuclei.helpers.nuclei_command_builder import NucleiCommandBuilder
from nuclei.helpers.nuclei_output_parser import NucleiOutputParser
from nuclei.helpers.nuclei_process import NucleiProcess
from nuclei.helpers.nuclei_stats import describe_coverage, last_stats
from nuclei.helpers.scan_coordination import TemplateAccessLock
from nuclei.helpers.template_analysis import (
    analyze_template_file,
    resolve_template_path,
)
from nuclei.helpers.template_inputs import (
    MissingTemplateInputs,
    TemplateNotFound,
    check_templates_exist,
    collect_template_variables,
    credential_resolver,
    redact_args,
)
from nuclei.helpers.template_url import TemplateUrlError, materialize_template_url
from nuclei.models.data import MessageData
from nuclei.nuclei_contracts.external_contracts import ExternalContractsScheduler

# Security platform identity declared by this injector. Nuclei performs the
# vulnerability assessment itself, so the platform can attribute VULNERABILITY
# expectation verdicts to a real "Nuclei" security platform entry (logo and
# all), the same way detection/prevention verdicts are attributed to EDR/SIEM
# platforms instead of a generic manager.
SECURITY_PLATFORM_NAME = "Nuclei"
SECURITY_PLATFORM_TYPE = "VULNERABILITY_SCANNER"
SECURITY_PLATFORM_DESCRIPTION = (
    "Nuclei is a fast, template-based vulnerability scanner. This platform "
    "entry is managed by the Nuclei injector and receives the vulnerability "
    "verdicts of its scans."
)
SECURITY_PLATFORM_LOGO_PATH = "nuclei/img/nuclei.jpg"

# Max characters of Nuclei's captured stderr kept in a log line, so a very
# noisy scan cannot flood the injector logs.
_STDERR_LOG_TAIL = 2000

# Execution status of a scan terminated at its ceiling (an error status of the
# platform: the inject is not reported as a completed scan).
TIMEOUT_STATUS = "TIMEOUT"

# Deployment variable of the whole-scan ceiling, named in the time limit traces.
DEPLOYMENT_VARIABLE = "NUCLEI_SCAN_TIMEOUT"

# Key of the scan coverage in execution_output_structured.
COVERAGE_KEY = "coverage"


def _safe_remove(path: Optional[str]) -> None:
    """Best-effort delete of a temporary template file; never raises."""
    if not path:
        return
    try:
        os.remove(path)
    except OSError:
        pass


def _decode(raw: Optional[bytes]) -> str:
    """Best-effort decode of captured subprocess output for logging/errors."""
    return (raw or b"").decode("utf-8", "replace").strip()


class ScanTimedOut(RuntimeError):
    """A scan terminated at its ceiling; carries the partial parsed result."""

    def __init__(self, message: str, result: Dict):
        super().__init__(message)
        self.result = result


class OpenAEVNuclei:
    def __init__(self):
        self.config_loader = ConfigLoader()
        self.config = OpenAEVConfigHelper.from_configuration_object(
            self.config_loader.to_daemon_config()
        )
        intercept_dump_argument(self.config.get_config_obj())
        self.helper = OpenAEVInjectorHelper(
            self.config, open("nuclei/img/nuclei.jpg", "rb")
        )

        if not self._check_nuclei_installed():
            raise RuntimeError(
                "Nuclei is not installed or is not accessible from your PATH."
            )
        self.parser = NucleiOutputParser()

        # The consumer spawns one thread per inject, so a burst of injects would
        # otherwise start an unbounded number of Nuclei subprocesses at once.
        # Extra scans wait for a slot instead.
        max_scans = max(1, int(self.config_loader.nuclei.max_concurrent_scans))
        self._scan_slots = threading.BoundedSemaphore(max_scans)
        # Readers-writer lock shared with the template refresh: scans read the
        # templates directory, the refresh rewrites it. See scan_coordination.
        self._templates_lock = TemplateAccessLock()

    def nuclei_execution(
        self,
        start: float,
        msg_data: MessageData,
    ) -> Dict:
        targets = msg_data.get_targets()

        # template_url: the deployed Nuclei binary does not load remote templates
        # itself (-tu / -remote-template-domain are rejected), so when an inject
        # provides a template URL we download it to a temporary local file, run a
        # validation pass on it, and feed it to Nuclei as a local -templates path.
        # Lets an operator run a not-yet-merged template (e.g. one in review in a
        # PR) with Nuclei's full matching logic. Cleaned up after the scan.
        content = msg_data.inject_content
        tmp_template_path: Optional[str] = None
        template_url = (
            content.get("template_url") if isinstance(content, dict) else None
        )
        if template_url:
            try:
                tmp_template_path = materialize_template_url(
                    template_url,
                    self.config_loader.nuclei.template_url_allowed_domains,
                    self.config_loader.nuclei.template_url_max_bytes,
                )
            except TemplateUrlError as exc:
                raise RuntimeError(str(exc)) from exc
            # Hand the local file to the command builder as -templates <path>
            # (copy so the original inject_content is left untouched).
            content = {**content, "template_path": tmp_template_path}

        # Everything after the download is wrapped so the temporary template file
        # is always removed, on every success or failure path (validation,
        # builder/callback, scan timeout/error, decode or parser failure).
        try:
            if tmp_template_path:
                # Validate the fetched template before running it, under the scan
                # concurrency semaphore so a burst of injects cannot spawn an
                # unbounded number of validation subprocesses.
                with self._scan_slots:
                    try:
                        NucleiProcess.nuclei_validate(tmp_template_path)
                    except subprocess.CalledProcessError as exc:
                        detail = (
                            _decode(exc.stderr)
                            or _decode(exc.stdout)
                            or "invalid template"
                        )
                        raise RuntimeError(
                            f"template_url failed Nuclei validation: "
                            f"{detail[-_STDERR_LOG_TAIL:]}"
                        ) from exc

            # A template that needs credentials or operator values never runs
            # without them: it would send empty-credential logins and report a
            # no-match that tested nothing (MissingTemplateInputs, not executed).
            variables = self._template_variables(msg_data, content, tmp_template_path)

            # Nuclei Args Builder
            builder_kwargs = dict(
                nuclei_configs=self.config_loader.nuclei,
                contract_id=msg_data.contract_id,
                content=content,
                targets=targets,
            )
            if variables:
                builder_kwargs["variables"] = variables
            nuclei_builder = NucleiCommandBuilder(**builder_kwargs)
            nuclei_args = nuclei_builder.build()
            shown_args = redact_args(nuclei_args)

            self.helper.injector_logger.info(
                "Executing nuclei with: " + " ".join(shown_args)
            )

            callback_data = {
                "execution_message": Targets.build_execution_message(
                    selector_key=msg_data.selector_key,
                    data=msg_data.raw_data,
                    command_args=shown_args,
                ),
                "execution_status": "INFO",
                "execution_duration": int(time.time() - start),
                "execution_action": "command_execution",
            }

            self.helper.api.inject.execution_callback(
                inject_id=msg_data.inject_id,
                data=callback_data,
            )

            # The limit in force and its source, on every scan, cut or not.
            time_limit = self.scan_time_limit_for(msg_data.inject_content)
            scan_timeout = time_limit.seconds
            send_scan_time_limit_trace(
                self.helper,
                msg_data.inject_id,
                time_limit,
                DEPLOYMENT_VARIABLE,
                start,
            )

            # Per-target traces so each asset-backed endpoint's result view lists
            # the target; sent before the scan starts, so they say "queued", never
            # "scanned" (Nuclei may not reach a target before the time limit).
            send_per_target_traces(
                self.helper,
                msg_data.inject_id,
                msg_data.target_results.ip_to_asset_id_map,
                label="nuclei scan",
                start=start,
                message="target {target} queued for {label}",
            )

            input_data = ("\n".join(targets) + "\n").encode("utf-8")
            try:
                # Bound concurrency (one slot per running Nuclei subprocess) and
                # take the reader side of the templates lock so a scan never
                # overlaps the periodic refresh rewriting the templates directory.
                with self._scan_slots, self._templates_lock.read():
                    result = NucleiProcess.nuclei_execute(
                        nuclei_args, input_data, timeout=scan_timeout
                    )
            except subprocess.TimeoutExpired as exc:
                # A hung scan must not block the consumer forever: Nuclei's own
                # -timeout is per-request, so only this ceiling bounds the run.
                # The JSONL findings Nuclei wrote before the kill are kept.
                stderr_tail = _decode(exc.stderr)
                self.helper.injector_logger.error(
                    f"Nuclei scan timed out after {scan_timeout}s for inject "
                    f"{msg_data.inject_id} and was terminated. Nuclei stderr "
                    f"tail: {stderr_tail[-_STDERR_LOG_TAIL:] or '<none>'}"
                )
                partial = self.parser.parse(
                    _decode(exc.stdout),
                    msg_data.target_results.ip_to_asset_id_map,
                )
                coverage = last_stats(exc.stderr)
                self._attach_coverage(partial, coverage)
                raise ScanTimedOut(
                    self._timeout_message(time_limit, partial, coverage), partial
                ) from exc
            except subprocess.CalledProcessError as exc:
                # Non-zero exit: bubble up the stderr so the terminal error trace
                # is actionable instead of a bare "non-zero exit status N".
                stderr_tail = _decode(exc.stderr)
                self.helper.injector_logger.error(
                    f"Nuclei exited with code {exc.returncode} for inject "
                    f"{msg_data.inject_id}. Nuclei stderr tail: "
                    f"{stderr_tail[-_STDERR_LOG_TAIL:] or '<none>'}"
                )
                raise RuntimeError(
                    f"Nuclei exited with code {exc.returncode}: "
                    f"{stderr_tail[-_STDERR_LOG_TAIL:] or 'no stderr output'}"
                ) from exc

            # Nuclei writes runtime progress/warnings to stderr; log it so a
            # completed scan is not silent between the command and the results.
            stderr_tail = _decode(result.stderr)
            if stderr_tail:
                self.helper.injector_logger.info(
                    f"Nuclei finished for inject {msg_data.inject_id} in "
                    f"{int(time.time() - start)}s. Nuclei stderr tail: "
                    f"{stderr_tail[-_STDERR_LOG_TAIL:]}"
                )

            parsed = self.parser.parse(
                result.stdout.decode("utf-8"),
                msg_data.target_results.ip_to_asset_id_map,
            )
            coverage = last_stats(result.stderr)
            if isinstance(parsed, dict):
                # The coverage of a completed scan sizes the next time limit.
                self._attach_coverage(parsed, coverage)
                parsed["message"] = (
                    f"{parsed.get('message') or 'Nuclei completed'} "
                    f"({describe_coverage(coverage)}; {time_limit.seconds} s time "
                    f"limit, source: {time_limit.source})"
                )
            return parsed
        finally:
            _safe_remove(tmp_template_path)

    @staticmethod
    def _partial_results(partial: Dict) -> List[str]:
        """CVE ids found before the kill, for pyoaev's ToolTimeoutInfo."""
        outputs = (partial or {}).get("outputs") or {}
        return sorted({str(c["id"]) for c in outputs.get("cve") or [] if c.get("id")})

    @staticmethod
    def _attach_coverage(result: Dict, coverage: Optional[Dict]) -> None:
        """The coverage under execution_output_structured's 'coverage' key."""
        if not isinstance(result, dict):
            return
        outputs = result.get("outputs")
        if not isinstance(outputs, dict):
            outputs = {}
            result["outputs"] = outputs
        outputs[COVERAGE_KEY] = coverage or {"known": False}

    @staticmethod
    def _timeout_message(
        time_limit: ScanTimeLimit, partial: Dict, coverage: Optional[Dict] = None
    ) -> str:
        if isinstance(time_limit, int):
            time_limit = ScanTimeLimit(time_limit, "unknown")
        outputs = partial.get("outputs") or {}
        cves = len(outputs.get("cve") or [])
        others = len(outputs.get("others") or [])
        return (
            f"Nuclei scan terminated at its {time_limit.seconds} s time limit "
            f"(source: {time_limit.source}) before completion: results partial "
            f"({cves} CVE(s), {others} other finding(s) reported from the part "
            f"scanned; {describe_coverage(coverage, 'coverage at cut-off')}). "
            f"Raise the limit with the inject field '{SCAN_TIMEOUT_FIELD}' or the "
            f"{DEPLOYMENT_VARIABLE} key of the injector deployment (catalog "
            "configuration), or reduce the scan scope (tags, template, fewer "
            "targets)."
        )

    def scan_time_limit_for(self, inject_content) -> ScanTimeLimit:
        """The whole-scan ceiling of one inject and its source: the inject field
        scan_timeout_seconds, else NUCLEI_SCAN_TIMEOUT, else derived from the
        platform inject execution threshold (injector_common.scan_budget)."""
        return resolve_scan_timeout(
            self.helper,
            inject_content,
            self.config_loader.nuclei.scan_timeout,
            DEPLOYMENT_VARIABLE,
        )

    def scan_timeout_for(self, inject_content) -> int:
        """The whole-scan ceiling of one inject, in seconds."""
        return self.scan_time_limit_for(inject_content).seconds

    def _template_variables(
        self, msg_data: MessageData, content, tmp_template_path: Optional[str]
    ) -> Dict[str, str]:
        """The -var values of the template the inject runs (empty for a tag scan
        or a template that needs none); MissingTemplateInputs when one is absent."""
        if not isinstance(content, dict):
            return {}
        # An unknown template id or path is never a silent no-match.
        check_templates_exist(content)
        path = tmp_template_path or resolve_template_path(content.get("template"))
        analysis = analyze_template_file(path)
        return collect_template_variables(
            analysis,
            content,
            credential_resolver(self.helper.api, msg_data.inject_id, msg_data.raw_data),
        )

    def _report_pre_execution_failure(
        self, data: Dict, start: float, err: Exception
    ) -> None:
        # Per-inject errors must never escape process_message: even when the
        # inject fails before nuclei runs, the platform must still get a terminal
        # result. Resolve the inject id straight from the raw payload since a
        # MessageData failure means msg_data is not available. Do it defensively:
        # this helper runs precisely when the payload could not be parsed, so the
        # inject id may itself be missing - in that case we cannot address a
        # terminal callback anywhere, so log and return instead of raising (which
        # would re-raise out of process_message, the opposite of the guard).
        injection = data.get("injection") if isinstance(data, dict) else None
        inject_id = injection.get("inject_id") if isinstance(injection, dict) else None
        if not inject_id:
            self.helper.injector_logger.error(
                "nuclei pre-execution failure with unresolvable inject id: " + str(err)
            )
            return
        self.helper.injector_logger.error("nuclei pre-execution failure: " + str(err))
        self.helper.api.inject.execution_reception(
            inject_id=inject_id, data={"tracking_total_count": 1}
        )
        self.helper.api.inject.execution_callback(
            inject_id=inject_id,
            data={
                "execution_message": f"Pre-execution failure: {err}",
                "execution_status": "ERROR",
                "execution_duration": int(time.time() - start),
                "execution_action": "complete",
            },
        )

    def process_message(self, data: Dict) -> None:
        # A 404 on any callback means the inject was deleted on the platform:
        # stop with one log line, never a traceback in the per-message thread.
        with abort_on_inject_gone(self.helper.injector_logger, data):
            self._process_message(data)

    def _process_message(self, data: Dict) -> None:
        start = time.time()

        # unpacking the message can raise (invalid payload, no targets); guard it
        # so a failure is reported instead of propagating out of process_message.
        try:
            msg_data = MessageData(data, self.helper)
        except Exception as err:
            self._report_pre_execution_failure(data, start, err)
            return

        # Notify API of reception and expected number of operations
        reception_data = {"tracking_total_count": 1}
        self.helper.api.inject.execution_reception(
            inject_id=msg_data.inject_id, data=reception_data
        )

        # Injector Signature Manager
        signature_manager = SignatureManager(self.helper.api)

        execution_details = ExecutionDetails()

        pre_execute_fail_flag = False
        pre_execute_fail_message = ""

        try:
            configs = build_network_configs(msg_data.get_targets())
        except Exception as e:
            # This guards both target resolution (msg_data.get_targets, which
            # raises a user-facing ValueError when no target is identified) and
            # the network-config build, so keep the message generic enough to
            # cover either source of failure.
            pre_execute_fail_flag = True
            pre_execute_fail_message = (
                "Could not resolve targets or build network configurations: "
                f"{type(e).__name__} - {e}"
            )
        else:
            try:
                # Compile pre-execution signatures
                execution_signatures = signature_manager.build_execution_signatures(
                    config=configs
                )
            except Exception as e:
                pre_execute_fail_flag = True
                pre_execute_fail_message = (
                    f"Could not build execution signatures: {type(e).__name__} - {e}"
                )

        execution_result_outputs = None
        tool_output = {}
        execution_action = "complete"

        if pre_execute_fail_flag:
            execution_message = f"Pre-execution failure: {pre_execute_fail_message}"
            execution_status = "ERROR"
        else:
            # Execute inject
            try:
                execution_result = self.nuclei_execution(start, msg_data)
                execution_message = execution_result.get("message")
                execution_result_outputs = execution_result.get("outputs")
                execution_status = "SUCCESS"
            except ScanTimedOut as e:
                # Terminated at the ceiling: report what was found, as partial.
                execution_message = str(e)
                execution_result_outputs = dict(e.result.get("outputs") or {})
                if not execution_result_outputs.get("cve"):
                    # No CVE found before the kill: an empty list would read as
                    # "scanned, not vulnerable" for every target on the platform.
                    execution_result_outputs.pop("cve", None)
                execution_status = TIMEOUT_STATUS
                # A timeout, not a crash: pyoaev's signature layer reads
                # error_info as ERROR before it ever looks at timeout_info.
                tool_output = {
                    "timeout_info": {"partial_results": self._partial_results(e.result)}
                }
            except (MissingTemplateInputs, TemplateNotFound) as e:
                # Not executed: an explicit inconclusive result, never a no-match.
                execution_message = str(e)
                execution_status = "PREREQUISITE_FAILED"
                tool_output = {"error_info": {"exit_code": 1}}
            except Exception as e:
                if is_inject_gone(e):
                    # Deleted before the scan: nuclei never ran.
                    raise
                execution_message = str(e)
                execution_status = "ERROR"
                tool_output = {"error_info": {"exit_code": 1}}

        callback_data = {
            "execution_message": execution_message,
            "execution_status": execution_status,
            "execution_duration": int(time.time() - start),
            "execution_action": execution_action,
        }

        if execution_result_outputs:
            callback_data["execution_output_structured"] = json.dumps(
                execution_result_outputs
            )

        completion = TargetCompletion.of(
            self.helper,
            msg_data.inject_id,
            msg_data.target_results,
            label="nuclei scan",
        )
        send_skipped_asset_traces(
            self.helper,
            msg_data.inject_id,
            Targets.skipped_of(msg_data.target_results),
            start,
            completion=completion,
        )
        completion.complete(callback_data)

        if pre_execute_fail_flag:
            return

        # Compile post-execution signatures
        signature_manager.post_execution_updates(
            execution_details=execution_details,
            execution_signatures=execution_signatures,
            tool_output=tool_output,
        )

        # Build payload with extra
        expectation_signatures = signature_manager.build_payload(
            execution_signatures=execution_signatures,
            targets_meta=msg_data.targets_meta,
            expectation_types=msg_data.expectation_types,
            extra_signatures=ExtraSignatureData(
                vulnerability={
                    "cves_tested": [],
                    "cves_found_vulnerable": [],
                }
            ),
        )

        # Send signature to backend
        signature_manager.send_signatures(
            inject_id=msg_data.inject_id,
            execution_details=execution_details,
            signatures=expectation_signatures,
        )

    @staticmethod
    def _check_nuclei_installed():
        try:
            NucleiProcess.nuclei_version()
            return True
        except (FileNotFoundError, subprocess.CalledProcessError):
            return False

    def _register_security_platform(self) -> None:
        """Declare Nuclei as a security platform (best-effort).

        The upsert is keyed on the injector type (``asset_external_reference``)
        so every Nuclei injector deployment shares one platform entry, and so
        the backend can attribute vulnerability verdicts to it by resolving the
        inject's injector type. Registration is best-effort: backends that do
        not support the VULNERABILITY_SCANNER platform type yet reject the
        call, and the injector must keep working exactly as before.
        """
        try:
            with open(SECURITY_PLATFORM_LOGO_PATH, "rb") as logo:
                document = self.helper.api.document.upsert(
                    document={}, file=("nuclei.jpg", logo, "image/jpeg")
                )
            self.helper.api.security_platform.upsert(
                {
                    "asset_name": SECURITY_PLATFORM_NAME,
                    "asset_external_reference": self.config.get_conf(
                        "injector_type", default="openaev_nuclei"
                    ),
                    "asset_description": SECURITY_PLATFORM_DESCRIPTION,
                    "security_platform_type": SECURITY_PLATFORM_TYPE,
                    "security_platform_logo_light": document.get("document_id"),
                    "security_platform_logo_dark": document.get("document_id"),
                }
            )
            self.helper.injector_logger.info(
                "Registered Nuclei as a security platform (vulnerability scanner)"
            )
        except Exception as err:
            self.helper.injector_logger.warning(
                "Could not register Nuclei as a security platform (requires an "
                "OpenAEV version supporting the VULNERABILITY_SCANNER platform "
                "type): " + str(err)
            )

    def _ensure_templates_ready(self) -> None:
        """Refresh Nuclei templates BEFORE the consumer starts listening.

        Templates are bundled in the Docker image at build time, so the
        injector is functional even offline; this synchronous refresh just
        brings them up to date. Doing it before ``helper.listen`` closes the
        cold-start race where an inject was consumed and scanned while the
        very first template download was still writing the directory.
        Best-effort by design: on failure (air-gapped network, registry
        hiccup) the bundled templates are used as-is.
        """
        try:
            with self._templates_lock.write():
                NucleiProcess.nuclei_update_templates(
                    timeout=self.config_loader.nuclei.template_update_timeout
                )
            self.helper.injector_logger.info(
                "Nuclei templates refreshed before starting the consumer."
            )
        except Exception as err:
            self.helper.injector_logger.warning(
                "Could not refresh Nuclei templates at startup; scanning with "
                "the templates bundled in the image. Reason: " + str(err)
            )

    def start(self):
        self._register_security_platform()
        self._ensure_templates_ready()
        self.helper.listen(message_callback=self.process_message)
        ExternalContractsScheduler(
            self.helper.api,
            self.config.get_conf("injector_id"),
            self.config.get_conf(
                "injector_external_contracts_maintenance_schedule_seconds"
            ),
            self.helper.injector_logger,
            templates_lock=self._templates_lock,
            template_update_timeout=self.config_loader.nuclei.template_update_timeout,
        ).start()


if __name__ == "__main__":
    OpenAEVNuclei().start()
