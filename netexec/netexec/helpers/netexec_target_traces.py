"""The result of each target of a NetExec run, read from its output."""

from pyoaev.signatures.types import ExecutionStatus

from injector_common.target_completion import TargetTrace
from netexec.helpers.netexec_lines import (
    is_auth_line,
    is_error_line,
    mask_credentials,
    parse_line,
)


def target_traces(stdout: str, targets: list[str]) -> dict[str, TargetTrace]:
    """What NetExec said about each target, matched on the IP or hostname column."""
    lines_by_host = _lines_by_host(stdout)
    return {
        target: _target_trace(target, _lines_of(target, lines_by_host))
        for target in targets
    }


def _lines_of(target: str, lines_by_host: dict[str, list[str]]) -> list[str]:
    """NetExec prints the NetBIOS name of an FQDN target: its first label, cut to 15
    characters (FILESERVER-PROD for fileserver-production.corp.local)."""
    host = target.lower()
    if host in lines_by_host:
        return lines_by_host[host]
    is_ip = host.replace(".", "").isdigit() or ":" in host
    if is_ip:
        return []
    short_name = host.split(".")[0]
    return lines_by_host.get(short_name) or lines_by_host.get(short_name[:15], [])


def _lines_by_host(stdout: str) -> dict[str, list[str]]:
    """Each line's text keyed by its IP and its hostname, lowercased."""
    lines_by_host: dict[str, list[str]] = {}
    for raw in stdout.splitlines():
        _, ip, hostname, rest = parse_line(raw)
        for host in {ip.lower(), hostname.lower()} - {""}:
            lines_by_host.setdefault(host, []).append(rest)
    return lines_by_host


def _target_trace(target: str, lines: list[str]) -> TargetTrace:
    """EXECUTED when NetExec authenticated or only reached the host, WARNING with its
    first error line (credentials masked), or when the host is absent."""
    if any(is_auth_line(line) for line in lines):
        return TargetTrace(ExecutionStatus.EXECUTED, f"{target}: authenticated")
    errors = [line for line in lines if is_error_line(line)]
    if errors:
        return TargetTrace(
            ExecutionStatus.WARNING, f"{target}: {mask_credentials(errors[0])}"
        )
    if lines:
        return TargetTrace(ExecutionStatus.EXECUTED, f"{target}: reached")
    return TargetTrace(ExecutionStatus.WARNING, f"{target}: no response")
