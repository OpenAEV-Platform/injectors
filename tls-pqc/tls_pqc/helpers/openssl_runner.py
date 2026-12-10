"""Run ``openssl s_client`` handshakes against one endpoint.

Only TLS handshakes are sent: the client connects, completes (or fails) the
handshake, reads the certificates and closes. No application data is written.
"""

import re
import subprocess
import threading
import time
from dataclasses import dataclass
from typing import Callable, List, Optional

OPENSSL_BINARY = "openssl"

# Every inject runs in its own thread: without a bound, a large run opens hundreds of
# handshakes at once and shared front ends refuse part of them.
MAX_CONCURRENT_HANDSHAKES = 8
_HANDSHAKE_SLOTS = threading.BoundedSemaphore(MAX_CONCURRENT_HANDSHAKES)

# What s_client prints when the TCP connection itself fails, before any TLS answer.
_CONNECTION_FAILURE = re.compile(
    r"BIO_connect|connect:errno|errno=(104|110|111|113)\b|Connection (refused|reset|timed out)"
    r"|Network is unreachable|No route to host|unexpected eof while reading",
    re.IGNORECASE,
)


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
    """Run one handshake with stdin closed, so s_client exits after it. ``timeout``
    bounds the wait for a free slot and the handshake together."""
    start = time.monotonic()
    if not _HANDSHAKE_SLOTS.acquire(timeout=timeout):
        return HandshakeResult(returncode=-1, stdout="", stderr="", timed_out=True)
    try:
        return _run(args, timeout - (time.monotonic() - start))
    finally:
        _HANDSHAKE_SLOTS.release()


def _run(args: List[str], timeout: float) -> HandshakeResult:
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


_CONNECTION_RESET = re.compile(
    r"errno=104\b|Connection reset|unexpected eof while reading", re.IGNORECASE
)


def is_connection_reset(result: HandshakeResult) -> bool:
    """True when the server closed the connection during the handshake, by a reset
    or an EOF: a server may answer so, instead of an alert, a TLS version it does
    not support."""
    return not result.timed_out and bool(_CONNECTION_RESET.search(result.stderr or ""))


def is_connection_failure(result: HandshakeResult) -> bool:
    """True when the handshake never got a TLS answer: a timeout, or a refused,
    reset or unreachable connection. Such a failure says nothing about the versions
    the server accepts."""
    return result.timed_out or bool(_CONNECTION_FAILURE.search(result.stderr or ""))


def _text(value) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)
