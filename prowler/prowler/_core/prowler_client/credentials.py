"""Cross-platform temporary credential leases."""

from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from threading import Lock

from pyoaev.credential import MaterializedCredential, ResolvedSecret, materialize


class CredentialCleanupError(RuntimeError):
    """Report failed credential cleanup without exposing credential details."""

    def __init__(self) -> None:
        super().__init__("temporary credential cleanup failed")


class MaterializedCredentialLease:
    """Hold one pyoaev materialized credential until its cleanup.

    ``materialize`` is a context manager; the lease enters it on creation and
    leaves it on ``cleanup``, which removes its private directory and files.
    """

    def __init__(
        self,
        resolved_secret: ResolvedSecret,
        *,
        temporary_root: Path | None = None,
        reference: str | None = None,
    ) -> None:
        self._exit_stack = ExitStack()
        self._lock = Lock()
        self.credential: MaterializedCredential = self._exit_stack.enter_context(
            materialize(resolved_secret, temporary_root, reference=reference)
        )

    def cleanup(self) -> None:
        """Idempotently remove the materialized credential files."""
        with self._lock:
            try:
                self._exit_stack.close()
            except BaseException:
                raise CredentialCleanupError() from None


@dataclass(frozen=True)
class TemporaryCredentialLeaseFactory:
    """Materialize resolved secrets in unique per-run temporary directories."""

    temporary_root: Path | None = None

    def materialize(
        self, resolved_secret: ResolvedSecret, *, reference: str | None = None
    ) -> MaterializedCredentialLease:
        """Materialize one resolved secret under the same temporary root."""
        return MaterializedCredentialLease(
            resolved_secret, temporary_root=self.temporary_root, reference=reference
        )
