from dataclasses import dataclass
from typing import Dict, Iterable, Optional

from pyoaev.helpers import OpenAEVInjectorHelper
from pyoaev.signatures.types import ExecutionStatus, InjectExecutionActions

from injector_common.callbacks import call_with_retry
from injector_common.inject_gone import InjectGoneError, is_inject_gone
from injector_common.targets import Targets


@dataclass(frozen=True)
class TargetTrace:
    """What a tool says about one target, read from its own output."""

    status: ExecutionStatus
    message: str

    def to_callback(self, duration: int, asset_id: Optional[str] = None) -> dict:
        data = {
            "execution_message": self.message,
            "execution_status": self.status,
            "execution_duration": duration,
            "execution_action": InjectExecutionActions.COMMAND_EXECUTION,
        }
        if asset_id:
            data["execution_context_identifiers"] = [asset_id]
        return data


class TargetCompletion:
    """The end of a run over several assets, as for agents: one ``complete`` per asset.

    The platform closes the inject once every asset it sent has its ``complete``.
    ``send_trace`` turns the first trace of an asset into its ``complete``; ``complete``
    sends the run's output, then the run's status to every asset not completed yet. A
    failed run ends with the single global ERROR ``complete``.
    """

    def __init__(
        self,
        helper: OpenAEVInjectorHelper,
        inject_id: str,
        asset_ids: Iterable[Optional[str]],
        *,
        label: str,
        asset_by_target: Optional[Dict[str, Optional[str]]] = None,
    ):
        self._helper = helper
        self._inject_id = inject_id
        self._label = label
        self._asset_ids = {a for a in asset_ids if a}
        self._asset_by_target = asset_by_target or {}
        self._completed: set = set()

    @classmethod
    def of(
        cls,
        helper: OpenAEVInjectorHelper,
        inject_id: str,
        target_results,
        *,
        label: str,
    ) -> "TargetCompletion":
        """Every asset the platform sent: the scanned ones and the skipped ones."""
        mapped = getattr(target_results, "ip_to_asset_id_map", None) or {}
        skipped = (s.asset_id for s in Targets.skipped_of(target_results))
        return cls(
            helper,
            inject_id,
            [*mapped.values(), *skipped],
            label=label,
            asset_by_target=mapped,
        )

    def send_target_trace(self, target: str, trace: TargetTrace, duration: int) -> None:
        """The trace of a target value; a target with no asset has no result view."""
        asset_id = self._asset_by_target.get(target)
        if asset_id:
            self.send_asset_trace(asset_id, trace, duration)

    def send_asset_trace(
        self, asset_id: Optional[str], trace: TargetTrace, duration: int
    ) -> None:
        self.send_trace(trace.to_callback(duration, asset_id))

    def send_trace(self, data: dict) -> None:
        """Send a trace; the first one scoped to an asset the platform sent is that
        asset's ``complete``."""
        asset_id = self._completing_asset(data)
        if asset_id:
            self._completed.add(asset_id)
            data = {**data, "execution_action": InjectExecutionActions.COMPLETE}
        self._send(data)

    def complete(self, callback_data: dict) -> None:
        pending = self._asset_ids - self._completed
        failed = callback_data["execution_status"] == ExecutionStatus.ERROR
        if not self._asset_ids or (failed and pending):
            self._send(callback_data)
            return
        # Every asset completes on its own: the run's output stays intermediate.
        self._send(
            {
                **callback_data,
                "execution_action": InjectExecutionActions.COMMAND_EXECUTION,
            }
        )
        self._complete_pending(pending, callback_data)

    def _completing_asset(self, data: dict) -> Optional[str]:
        identifiers = data.get("execution_context_identifiers") or []
        asset_id = identifiers[0] if len(identifiers) == 1 else None
        if asset_id in self._asset_ids and asset_id not in self._completed:
            return asset_id
        return None

    def _complete_pending(self, pending: set, callback_data: dict) -> None:
        trace = TargetTrace(
            callback_data["execution_status"], f"{self._label} finished on this target"
        )
        duration = callback_data.get("execution_duration", 0)
        for asset_id in sorted(pending):
            try:
                self.send_asset_trace(asset_id, trace, duration)
            except Exception as exc:  # noqa: BLE001
                if is_inject_gone(exc):
                    raise InjectGoneError(self._inject_id, exc) from exc
                self._helper.injector_logger.error(
                    f"Failed to complete asset {asset_id} "
                    f"for inject {self._inject_id}: {exc}"
                )

    def _send(self, data: dict) -> None:
        # A transient network error must not lose a result: bounded retry.
        assets = data.get("execution_context_identifiers")
        call_with_retry(
            lambda: self._helper.api.inject.execution_callback(
                inject_id=self._inject_id, data=data
            ),
            self._helper.injector_logger,
            f"{self._label} callback of inject {self._inject_id}"
            + (f" on asset {assets[0]}" if assets else ""),
        )
