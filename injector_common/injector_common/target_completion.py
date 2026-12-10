from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional

from pyoaev.helpers import OpenAEVInjectorHelper
from pyoaev.signatures.types import ExecutionStatus, InjectExecutionActions

from injector_common.callbacks import call_with_retry
from injector_common.inject_gone import InjectGoneError, is_inject_gone
from injector_common.targets import TargetExtractionResult, Targets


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

    The platform closes the inject once every asset it sent has its ``complete``. Traces
    go out as they come; ``complete`` sends the run's output first, so the inject never
    closes without it, then each asset's ``complete`` with the status of its first
    trace, or the run's status. A failed run ends with the single global ERROR
    ``complete``.
    """

    def __init__(
        self,
        helper: OpenAEVInjectorHelper,
        inject_id: str,
        asset_ids: Iterable[Optional[str]],
        *,
        label: str,
        assets_by_target: Optional[Dict[str, List[str]]] = None,
    ):
        self._helper = helper
        self._inject_id = inject_id
        self._label = label
        self._asset_ids = {a for a in asset_ids if a}
        self._assets_by_target = assets_by_target or {}
        self._statuses: Dict[str, ExecutionStatus] = {}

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
        assets_by_target: Dict[str, List[str]] = {}
        for target, asset_id in _target_assets(target_results):
            assets_by_target.setdefault(target, []).append(asset_id)
        skipped = [s.asset_id for s in Targets.skipped_of(target_results)]
        return cls(
            helper,
            inject_id,
            [a for assets in assets_by_target.values() for a in assets] + skipped,
            label=label,
            assets_by_target=assets_by_target,
        )

    def send_target_trace(self, target: str, trace: TargetTrace, duration: int) -> None:
        """The trace of a target value, on each asset it stands for."""
        for asset_id in self._assets_by_target.get(target, []):
            self.send_asset_trace(asset_id, trace, duration)

    def send_asset_trace(
        self, asset_id: Optional[str], trace: TargetTrace, duration: int
    ) -> None:
        self.send_trace(trace.to_callback(duration, asset_id))

    def send_trace(self, data: dict) -> None:
        """Send an intermediate trace; the worst one of an asset gives its result."""
        self._send(data)
        identifiers = data.get("execution_context_identifiers") or []
        if len(identifiers) == 1 and identifiers[0] in self._asset_ids:
            asset_id, status = identifiers[0], data["execution_status"]
            current = self._statuses.get(asset_id)
            if current is None or _severity(status) > _severity(current):
                self._statuses[asset_id] = status

    def complete(self, callback_data: dict) -> None:
        if not self._asset_ids or (
            callback_data["execution_status"] == ExecutionStatus.ERROR
        ):
            self._send(callback_data)
            return
        self._send(
            {
                **callback_data,
                "execution_action": InjectExecutionActions.COMMAND_EXECUTION,
            }
        )
        if not self._complete_assets(callback_data):
            # An asset the platform never got a complete for would keep the inject open.
            self._send(callback_data)

    def _complete_assets(self, callback_data: dict) -> bool:
        duration = callback_data.get("execution_duration", 0)
        all_sent = True
        for asset_id in sorted(self._asset_ids):
            trace = TargetTrace(
                self._statuses.get(asset_id, callback_data["execution_status"]),
                f"{self._label}: result recorded for this asset",
            )
            try:
                self._send(
                    {
                        **trace.to_callback(duration, asset_id),
                        "execution_action": InjectExecutionActions.COMPLETE,
                    }
                )
            except Exception as exc:  # noqa: BLE001
                if is_inject_gone(exc):
                    raise InjectGoneError(self._inject_id, exc) from exc
                self._helper.injector_logger.error(
                    f"Failed to complete asset {asset_id} "
                    f"for inject {self._inject_id}: {exc}"
                )
                all_sent = False
        return all_sent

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


_SEVERITY = [ExecutionStatus.WARNING, ExecutionStatus.ERROR]


def _severity(status) -> int:
    return _SEVERITY.index(status) + 1 if status in _SEVERITY else 0


def _target_assets(target_results) -> List[tuple]:
    """(target, asset id) for every asset with a target value, two assets on one IP
    included."""
    if isinstance(target_results, TargetExtractionResult):
        return [
            (r.target, r.asset_id)
            for r in Targets.resolutions_of(target_results)
            if r.asset_id
        ]
    mapped = getattr(target_results, "ip_to_asset_id_map", None)
    return [
        (t, a) for t, a in (mapped if isinstance(mapped, dict) else {}).items() if a
    ]
