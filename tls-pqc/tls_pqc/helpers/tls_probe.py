"""Probe one TLS endpoint: versions, hybrid post-quantum group, certificate chain.

The probe runs a few ``openssl s_client`` handshakes (OpenSSL 3.5 or later, which
offers the hybrid group X25519MLKEM768):

1. the main handshake, TLS 1.2 or 1.3, hybrid group offered first: it gives the
   negotiated version, cipher and key exchange group, and the chain the server
   sends (``-showcerts``);
2. one handshake per protocol version, pinned with ``-tls1`` ... ``-tls1_3``: the
   versions the server accepts. TLS 1.0 and 1.1 need security level 0 on the
   client side, or OpenSSL 3 refuses to offer them at all.

A handshake whose connection fails (timeout, refused, reset) is retried: it says
nothing about the versions. If it still fails, the endpoint is not assessed rather
than reported without the version it could not check. Two answers still settle a
pinned version: a reset, and a silent drop (every attempt timed out) proven aimed
at that version, because a later pinned handshake got a TLS answer or the main
handshake chose an older version. Such a version is not accepted. A drop with no
such proof may be a rate limit on the whole host: the endpoint is not assessed.

No application data is ever sent.
"""

import re
import time
from dataclasses import asdict, dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

from tls_pqc.contracts.tls_pqc_constants import CLIENT_GROUPS, HYBRID_GROUP
from tls_pqc.helpers.certificate_analyzer import (
    CHROME_P256_DISTRUST_DATE,
    RSA_MIN_BITS,
    CertificateInfo,
    analyze_chain,
    split_pem_chain,
)
from tls_pqc.helpers.openssl_runner import (
    HandshakeResult,
    Runner,
    is_connection_failure,
    is_connection_reset,
    run_s_client,
    s_client_args,
)

TLS_VERSIONS = {
    "TLSv1.0": ["-tls1", "-cipher", "DEFAULT:@SECLEVEL=0"],
    "TLSv1.1": ["-tls1_1", "-cipher", "DEFAULT:@SECLEVEL=0"],
    "TLSv1.2": ["-tls1_2"],
    "TLSv1.3": ["-tls1_3"],
}
LEGACY_VERSIONS = ("TLSv1.0", "TLSv1.1")
# Attempts of a handshake whose connection fails, and the pause before each retry.
CONNECTION_ATTEMPTS = 3
RETRY_DELAYS = (1.0, 3.0)
SCAN_TIME_LIMIT_REACHED = "scan time limit reached"

_PROTOCOL = re.compile(r"^\s*Protocol\s*:\s*(\S+)", re.MULTILINE)
_NEW_LINE = re.compile(r"^New,\s*(\S+),\s*Cipher is\s*(\S+)", re.MULTILINE)
_CIPHER = re.compile(r"^\s*Cipher\s*:\s*(\S+)", re.MULTILINE)
_GROUP = re.compile(r"^\s*Negotiated TLS1\.3 group:\s*(\S+)", re.MULTILINE)
_TEMP_KEY = re.compile(r"^(?:Server|Peer) Temp Key:\s*([^,\n]+)", re.MULTILINE)
_NO_CIPHER = "(NONE)"

# The kind of each finding line.
KIND_HANDSHAKE_FAILED = "handshake failed"
KIND_HYBRID_MISSING = "no hybrid key exchange"
KIND_LEGACY_PROTOCOL = "legacy protocol"
KIND_TLS13_MISSING = "no TLS 1.3"
KIND_CA_ON_P256 = "CA on P-256"
KIND_KEY_BELOW_FLOOR = "key below transition floor"
KIND_WEAK_CERTIFICATE = "weak certificate"
KIND_NOT_CHECKED = "not checked"
KIND_READY = "post-quantum ready"
# How each kind is reported:
# - exposures fail the VULNERABILITY expectation: CVE output, high severity;
# - weaknesses are weak today but not exposures: Weakness output, medium, the
#   check stays green;
# - every other line is a migration note (sound today, classical): Text output,
#   no severity.
EXPOSURE_KINDS = (KIND_HYBRID_MISSING, KIND_LEGACY_PROTOCOL)
WEAKNESS_KINDS = (KIND_WEAK_CERTIFICATE,)


@dataclass
class EndpointReport:
    """What one host and port negotiated, and the findings derived from it."""

    host: str
    port: int
    asset_id: Optional[str] = None
    reachable: bool = False
    error: Optional[str] = None
    negotiated_version: Optional[str] = None
    negotiated_cipher: Optional[str] = None
    negotiated_group: Optional[str] = None
    hybrid_pqc: bool = False
    accepted_versions: List[str] = field(default_factory=list)
    certificates: List[CertificateInfo] = field(default_factory=list)

    @property
    def endpoint(self) -> str:
        if ":" in self.host:
            return f"[{self.host}]:{self.port}"
        return f"{self.host}:{self.port}"

    @property
    def ca_on_p256(self) -> List[CertificateInfo]:
        return [c for c in self.certificates if c.ca_on_p256]

    @property
    def below_transition_size(self) -> List[CertificateInfo]:
        return [c for c in self.certificates if c.below_transition_size]

    @property
    def pqc_ready(self) -> bool:
        """Hybrid key exchange negotiated, TLS 1.3 only, no CA on P-256."""
        return (
            self.reachable
            and self.hybrid_pqc
            and not any(v in self.accepted_versions for v in LEGACY_VERSIONS)
            and not self.ca_on_p256
        )

    def findings(self) -> List[str]:
        """One line per finding, worded the same way on every run so a retest
        compares line for line. An endpoint that passes gets one 'ready' line."""
        return [line for _, line in self.classified_findings()]

    def exposures(self) -> List[Tuple[str, str]]:
        """The problems that make the endpoint vulnerable today, as (kind, line):
        a classical-only key exchange (harvest now, decrypt later) or a protocol
        older than TLS 1.2 accepted. Certificate findings (key below the
        transition floor, CA on P-256) are migration debt, never an exposure.
        An endpoint that was not reached has no verdict and no exposure."""
        if not self.reachable:
            return []
        return [
            (k, line) for k, line in self.classified_findings() if k in EXPOSURE_KINDS
        ]

    def weaknesses(self) -> List[Tuple[str, str]]:
        """The findings weak today without being an exposure, as (kind, line)."""
        return [
            (k, line) for k, line in self.classified_findings() if k in WEAKNESS_KINDS
        ]

    def problems(self) -> List[Tuple[str, str]]:
        """The findings that are problems, as (kind, line): every finding but the
        'post-quantum ready' line."""
        return [(k, line) for k, line in self.classified_findings() if k != KIND_READY]

    def classified_findings(self) -> List[Tuple[str, str]]:
        """Every finding as (kind, line), the ready line included."""
        subject = self.endpoint
        if not self.reachable:
            return [
                (
                    KIND_HANDSHAKE_FAILED,
                    f"{subject}: TLS handshake failed ({self.error or 'no answer'})",
                )
            ]
        lines: List[Tuple[str, str]] = []
        if not self.hybrid_pqc:
            group = self.negotiated_group or "unknown"
            lines.append(
                (
                    KIND_HYBRID_MISSING,
                    f"{subject}: hybrid post-quantum key exchange {HYBRID_GROUP} not "
                    f"negotiated (group {group}): traffic is exposed to harvest now, "
                    "decrypt later",
                )
            )
        for version in LEGACY_VERSIONS:
            if version in self.accepted_versions:
                lines.append(
                    (
                        KIND_LEGACY_PROTOCOL,
                        f"{subject}: legacy protocol {version} accepted",
                    )
                )
        if "TLSv1.3" not in self.accepted_versions:
            lines.append((KIND_TLS13_MISSING, f"{subject}: TLS 1.3 not supported"))
        weak = set()
        for cert in self.certificates:
            reasons = cert.weaknesses()
            if reasons:
                weak.add(id(cert))
                lines.append(
                    (
                        KIND_WEAK_CERTIFICATE,
                        f"{subject}: certificate '{cert.label()}' is weak: "
                        f"{', '.join(reasons)}",
                    )
                )
        for cert in self.ca_on_p256:
            lines.append(
                (
                    KIND_CA_ON_P256,
                    f"{subject}: CA certificate '{cert.label()}' uses an ECDSA P-256 "
                    f"key, distrusted by Chrome from {CHROME_P256_DISTRUST_DATE}",
                )
            )
        for cert in self.below_transition_size:
            if id(cert) in weak:
                # Already a weakness: the transition note would say less.
                continue
            floor = (
                f"RSA {RSA_MIN_BITS}" if cert.public_key_algorithm != "EC" else "P-384"
            )
            lines.append(
                (
                    KIND_KEY_BELOW_FLOOR,
                    f"{subject}: certificate '{cert.label()}' key "
                    f"{cert.public_key_algorithm} {cert.public_key_size} bits is below "
                    f"the {floor} transition floor",
                )
            )
        if self.pqc_ready and not lines:
            lines.append(
                (
                    KIND_READY,
                    f"{subject}: post-quantum ready ({HYBRID_GROUP} negotiated, "
                    f"{self.negotiated_version} only, chain passes)",
                )
            )
        return lines

    def to_dict(self) -> Dict:
        data = asdict(self)
        data["endpoint"] = self.endpoint
        data["certificates"] = [c.to_dict() for c in self.certificates]
        data["pqc_ready"] = self.pqc_ready
        data["findings"] = self.findings()
        return data


def parse_handshake(stdout: str) -> Dict[str, Optional[str]]:
    """Version, cipher and group of an ``s_client`` session, None when absent.

    OpenSSL 3.5 prints 'Negotiated TLS1.3 group: X25519MLKEM768' for TLS 1.3;
    older layouts and TLS 1.2 give the group in 'Server Temp Key: X25519, 253
    bits', and a TLS 1.3 session on a classical group in 'Peer Temp Key: X25519, 253
    bits'. A failed handshake reports 'Cipher is (NONE)'.
    """
    version = _first(_PROTOCOL, stdout)
    cipher = None
    new_line = _NEW_LINE.search(stdout or "")
    if new_line:
        version = version or new_line.group(1)
        cipher = new_line.group(2)
    cipher = _first(_CIPHER, stdout) or cipher
    if cipher in (_NO_CIPHER, "0000"):
        cipher = None
    group = _first(_GROUP, stdout) or _first(_TEMP_KEY, stdout)
    return {"version": version, "cipher": cipher, "group": group}


def _first(pattern: re.Pattern, text: str) -> Optional[str]:
    match = pattern.search(text or "")
    return match.group(1).strip() if match else None


def handshake_succeeded(result: HandshakeResult) -> bool:
    if result.timed_out:
        return False
    return parse_handshake(result.stdout)["cipher"] is not None


def _error_of(result: HandshakeResult) -> str:
    if result.timed_out:
        return "timed out"
    for line in (result.stderr or "").splitlines():
        line = line.strip()
        if line and ("error" in line.lower() or "connect" in line.lower()):
            return line[:200]
    return f"openssl exited with code {result.returncode}"


def probe_endpoint(
    host: str,
    port: int,
    server_name: Optional[str] = None,
    asset_id: Optional[str] = None,
    timeout: float = 10.0,
    runner: Runner = run_s_client,
    sleep: Callable[[float], None] = time.sleep,
    deadline: Optional[float] = None,
    clock: Callable[[], float] = time.time,
) -> EndpointReport:
    """Every handshake of one endpoint, in order: main, then one per version. A
    failed connection is tried again. No handshake starts or runs past
    ``deadline``: the endpoint then gets no verdict."""
    report = EndpointReport(host=host, port=port, asset_id=asset_id)

    def budget() -> float:
        return timeout if deadline is None else min(timeout, deadline - clock())

    def may_wait(delay: float) -> bool:
        return deadline is None or clock() + delay < deadline

    def handshake(extra: List[str], retry_reset: bool = True) -> HandshakeResult:
        return _handshake(
            runner,
            s_client_args(host, port, server_name, extra),
            budget,
            sleep,
            lambda result, delay: may_wait(delay)
            and (retry_reset or not is_connection_reset(result)),
        )

    if budget() <= 0:
        report.error = SCAN_TIME_LIMIT_REACHED
        return report
    main = handshake(["-groups", CLIENT_GROUPS, "-showcerts"])
    if not handshake_succeeded(main):
        report.error = _error_of(main)
        if is_connection_failure(main):
            return report
        # A server may still accept an older version only: check them before
        # calling the endpoint unreachable.
    else:
        session = parse_handshake(main.stdout)
        report.negotiated_version = session["version"]
        report.negotiated_cipher = session["cipher"]
        report.negotiated_group = session["group"]
        report.hybrid_pqc = (session["group"] or "").upper() == HYBRID_GROUP.upper()
        report.certificates = analyze_chain(split_pem_chain(main.stdout))
    accepted = []
    # Versions whose every attempt timed out while the server answered the main
    # handshake: a firewall dropping that version, or the whole host rate limited.
    dropped: Dict[str, HandshakeResult] = {}
    for version, flags in TLS_VERSIONS.items():
        if budget() <= 0:
            report.error = f"{version} not checked: {SCAN_TIME_LIMIT_REACHED}"
            return report
        # A reset on a pinned version is the server's answer: not accepted.
        result = handshake(flags, retry_reset=False)
        if handshake_succeeded(result) or version == report.negotiated_version:
            accepted.append(version)
        elif not is_connection_failure(result) or is_connection_reset(result):
            # A TLS answer after a drop: the drop was aimed at that version.
            dropped.clear()
        elif result.timed_out and handshake_succeeded(main) and budget() > 0:
            dropped[version] = result
        else:
            report.error = f"{version} not checked: {_error_of(result)}"
            return report
        if handshake_succeeded(result):
            dropped.clear()
    for version, result in dropped.items():
        # Still unproven: no later answer, and the main handshake did not refuse
        # it either by choosing an older version.
        if not _newer(version, report.negotiated_version):
            report.error = f"{version} not checked: {_error_of(result)}"
            return report
    report.accepted_versions = accepted
    if not accepted and not handshake_succeeded(main):
        return report
    report.reachable = True
    report.error = None
    return report


def _newer(version: str, negotiated: Optional[str]) -> bool:
    """True when ``version`` is newer than the one the main handshake negotiated:
    the main handshake offered it and the server chose an older one, so the
    server does not accept it (RFC 8446, 4.2.1)."""
    order = list(TLS_VERSIONS)
    return (
        negotiated in order
        and version in order
        and order.index(version) > order.index(negotiated)
    )


def _handshake(
    runner: Runner,
    args: List[str],
    budget: Callable[[], float],
    sleep: Callable[[float], None],
    may_retry: Callable[[HandshakeResult, float], bool],
) -> HandshakeResult:
    """One handshake, run again while its connection fails and ``may_retry`` allows
    it, at most CONNECTION_ATTEMPTS times. A handshake that got a cipher is kept,
    even when the connection then fails on shutdown."""
    result = runner(args, budget())
    for delay in RETRY_DELAYS[: CONNECTION_ATTEMPTS - 1]:
        if (
            handshake_succeeded(result)
            or not is_connection_failure(result)
            or not may_retry(result, delay)
        ):
            break
        sleep(delay)
        if budget() <= 0:
            break
        result = runner(args, budget())
    return result
