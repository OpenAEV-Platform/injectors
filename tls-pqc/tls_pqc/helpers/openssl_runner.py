"""Run ``openssl s_client`` handshakes against one endpoint.

Only TLS handshakes are sent: the client connects, completes (or fails) the
handshake, reads the certificates and closes. No application data is written.
"""

import subprocess
from dataclasses import dataclass
from typing import Callable, List, Optional

OPENSSL_BINARY = "openssl"


@dataclass
class HandshakeResult:
    """Exit code and output of one ``openssl s_client`` run."""

    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


# A runner takes the s_client arguments and a timeout and returns the result:
# injectable so the probe logic is tested without the binary or a network.
Runner = Callable[[List[str], float], HandshakeResult]


def s_client_args(
    host: str, port: int, server_name: Optional[str], extra: List[str]
) -> List[str]:
    """The argv of one handshake. ``server_name`` is sent as SNI when given (a
    hostname target); an IP target is probed without SNI."""
    args = [OPENSSL_BINARY, "s_client", "-connect", _connect_address(host, port)]
    if server_name:
        args += ["-servername", server_name]
    else:
        args += ["-noservername"]
    return args + list(extra)


def _connect_address(host: str, port: int) -> str:
    if ":" in host and not host.startswith("["):
        return f"[{host}]:{port}"
    return f"{host}:{port}"


def run_s_client(args: List[str], timeout: float) -> HandshakeResult:
    """Run one handshake with stdin closed, so s_client exits after it."""
    try:
        completed = subprocess.run(
            args,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as err:
        return HandshakeResult(
            returncode=-1,
            stdout=_text(err.stdout),
            stderr=_text(err.stderr),
            timed_out=True,
        )
    return HandshakeResult(
        returncode=completed.returncode,
        stdout=_text(completed.stdout),
        stderr=_text(completed.stderr),
    )


def _text(value) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)
