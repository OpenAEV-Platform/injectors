import re
from typing import Dict, List, Optional

from nmap.contracts.nmap_constants import (
    FIN_SCAN_CONTRACT,
    HOST_TIMEOUT_KEY,
    MAX_RETRIES_KEY,
    MAX_RTT_TIMEOUT_KEY,
    MIN_RATE_KEY,
    PORTS_KEY,
    SLOW_TIMING_TEMPLATES,
    TCP_CONNECT_SCAN_CONTRACT,
    TCP_SYN_SCAN_CONTRACT,
    TCP_SYN_VERSION_SCAN_CONTRACT,
    TIMING_DEFAULT,
    TIMING_KEY,
    TIMING_TEMPLATES,
    TOP_PORTS_KEY,
    UDP_CONTRACTS,
    UDP_DEFAULT_MAX_RETRIES,
    UDP_DEFAULT_TOP_PORTS,
    UDP_SCAN_CONTRACT,
    UDP_VERSION_SCAN_CONTRACT,
)

# A port list as nmap takes it: numbers and ranges, optionally prefixed by a protocol
# (T:, U:), comma-separated. Nothing else reaches the command line.
_PORT_SPEC = re.compile(
    r"^(?:[TU]:)?\d{1,5}(?:-\d{1,5})?(?:,(?:[TU]:)?\d{1,5}(?:-\d{1,5})?)*$"
)

# Each tuning option: the nmap flag, the largest accepted value, the unit suffix nmap
# reads for a time (None: a plain count).
_NUMERIC_OPTIONS = {
    MAX_RETRIES_KEY: ("--max-retries", 10, None),
    HOST_TIMEOUT_KEY: ("--host-timeout", 86400, "s"),
    MAX_RTT_TIMEOUT_KEY: ("--max-rtt-timeout", 60000, "ms"),
    MIN_RATE_KEY: ("--min-rate", 100000, None),
    TOP_PORTS_KEY: ("--top-ports", 65535, None),
}


class NmapCommandBuilder:
    @staticmethod
    def _text(options: Optional[Dict], key: str) -> str:
        value = (options or {}).get(key)
        if isinstance(value, list):
            value = value[0] if value else None
        return str(value).strip() if value is not None else ""

    @staticmethod
    def with_defaults(
        options: Optional[Dict], defaults: Optional[Dict]
    ) -> Optional[Dict]:
        """The inject options with the deployment safe defaults filled in for the
        fields the inject left empty (missing, None, blank or an empty list). An
        explicit value, 0 included, is kept. A default of 0 (or None) adds nothing."""
        if not defaults:
            return options
        merged = dict(options or {})
        for key, default in defaults.items():
            if NmapCommandBuilder._text(merged, key):
                continue
            if default is None or int(default) == 0:
                continue
            merged[key] = str(int(default))
        return merged

    @staticmethod
    def host_timeout_seconds(
        options: Optional[Dict], defaults: Optional[Dict]
    ) -> Optional[int]:
        """The --host-timeout in force for a run, in seconds: the inject value, else
        the deployment default. None when the run has none (0 is nmap's 'no limit')."""
        merged = NmapCommandBuilder.with_defaults(options, defaults)
        value = NmapCommandBuilder._text(merged, HOST_TIMEOUT_KEY)
        return (int(value) or None) if value.isdigit() else None

    @staticmethod
    def udp_defaults(options: Optional[Dict], defaults: Optional[Dict]) -> Dict:
        """The safe defaults of a UDP scan: nmap waits for every silent UDP port and
        retries it, so an unbounded scan of a host takes hours. On top of the
        deployment defaults, an inject that names neither ports nor top ports scans
        the UDP_DEFAULT_TOP_PORTS most common ports, and the retries per port are at
        most UDP_DEFAULT_MAX_RETRIES (a lower deployment value is kept). An explicit
        value on the inject still wins. The default minimum rate is left out: hosts
        limit their ICMP replies, so a faster scan can read closed ports as
        open|filtered."""
        merged = dict(defaults or {})
        merged.pop(MIN_RATE_KEY, None)
        retries = merged.get(MAX_RETRIES_KEY)
        if (
            retries is None
            or int(retries) == 0
            or int(retries) > UDP_DEFAULT_MAX_RETRIES
        ):
            merged[MAX_RETRIES_KEY] = UDP_DEFAULT_MAX_RETRIES
        if not NmapCommandBuilder._text(
            options, PORTS_KEY
        ) and not NmapCommandBuilder._text(options, TOP_PORTS_KEY):
            merged[TOP_PORTS_KEY] = UDP_DEFAULT_TOP_PORTS
        return merged

    @staticmethod
    def tuning_args(options: Optional[Dict]) -> List[str]:
        """The optional timing, retry and port selection flags of the inject content.

        Every value is validated before it reaches the command line: a template among
        T0 to T5, whole numbers within bounds, a port list of numbers and ranges. An
        invalid value raises ValueError naming the field, so the inject ends with a
        pre-execution failure instead of running a scan the operator did not ask for.
        An empty field adds nothing: nmap's default applies.
        """
        args: List[str] = []
        timing = NmapCommandBuilder._text(options, TIMING_KEY)
        if timing and timing != TIMING_DEFAULT:
            if timing not in TIMING_TEMPLATES:
                raise ValueError(
                    f"Invalid timing template '{timing}': expected one of "
                    + ", ".join(TIMING_TEMPLATES)
                )
            args.append(f"-{timing}")
        for key, (flag, maximum, unit) in _NUMERIC_OPTIONS.items():
            value = NmapCommandBuilder._text(options, key)
            if not value:
                continue
            if not value.isdigit() or not 0 <= int(value) <= maximum:
                raise ValueError(
                    f"Invalid value '{value}' for {flag}: expected a whole number "
                    f"from 0 to {maximum}"
                    + (
                        f" ({'seconds' if unit == 's' else 'milliseconds'})"
                        if unit
                        else ""
                    )
                )
            if key == TOP_PORTS_KEY and int(value) == 0:
                raise ValueError(
                    "Invalid value '0' for --top-ports: expected at least 1"
                )
            if key == MIN_RATE_KEY and int(value) == 0:
                # 0 is no minimum: nmap refuses '--min-rate 0'.
                continue
            args += [flag, f"{int(value)}{unit or ''}"]
        ports = NmapCommandBuilder._text(options, PORTS_KEY).replace(" ", "")
        if ports:
            if NmapCommandBuilder._text(options, TOP_PORTS_KEY):
                raise ValueError(
                    "Set either the ports to scan or the top ports, not both"
                )
            if not _PORT_SPEC.match(ports) or any(
                int(n) > 65535 for n in re.findall(r"\d+", ports)
            ):
                raise ValueError(
                    f"Invalid ports '{ports}': expected numbers and ranges from 1 to "
                    "65535, comma-separated (e.g. 22,80,443,8000-8100)"
                )
            args += ["-p", ports]
        return args

    @staticmethod
    def build_args(
        contract_id: str,
        targets: List[str],
        options: Optional[Dict] = None,
        defaults: Optional[Dict] = None,
    ) -> List[str]:
        """Build a list of nmap command-line arguments for a given contract.

        ``defaults`` maps a tuning field to the value used when the inject leaves it
        empty (the injector's safe defaults: --host-timeout, --max-retries,
        --min-rate). A UDP contract adds its own bounds (udp_defaults). A slow timing
        template gets no default minimum rate: it would override the template's
        pacing."""
        if contract_id in UDP_CONTRACTS:
            defaults = NmapCommandBuilder.udp_defaults(options, defaults)
        if NmapCommandBuilder._text(options, TIMING_KEY) in SLOW_TIMING_TEMPLATES:
            defaults = {k: v for k, v in (defaults or {}).items() if k != MIN_RATE_KEY}
        options = NmapCommandBuilder.with_defaults(options, defaults)
        args = ["nmap", "-Pn"]

        if contract_id == TCP_SYN_SCAN_CONTRACT:
            args.append("-sS")
        elif contract_id == TCP_CONNECT_SCAN_CONTRACT:
            args.append("-sT")
        elif contract_id == FIN_SCAN_CONTRACT:
            args.append("-sF")
        elif contract_id == TCP_SYN_VERSION_SCAN_CONTRACT:
            # Service/version detection: nmap probes each open port instead of
            # naming its service from the static port table.
            args += ["-sS", "-sV"]
        elif contract_id == UDP_SCAN_CONTRACT:
            # UDP scan: a port in the list prefixed U: is scanned as UDP. With
            # --reason below, a port that never replied (open|filtered, no-response)
            # stays distinct from one closed by an ICMP port unreachable.
            args.append("-sU")
        elif contract_id == UDP_VERSION_SCAN_CONTRACT:
            # UDP scan plus version probes: a service that answers its protocol's
            # probe turns an open|filtered port into open with the service named.
            args += ["-sU", "-sV"]
        # --reason: the XML report then carries why each port is filtered (no reply,
        # an ICMP unreachable, a reset), which the outcome of a silent host names.
        args += NmapCommandBuilder.tuning_args(options)
        args = args + ["--reason", "-oX", "-"]

        for target in targets:
            args += [target]

        return args
