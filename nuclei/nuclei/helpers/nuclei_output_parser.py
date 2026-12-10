import json
import logging
import re
from collections import defaultdict
from typing import Dict, List

LOGGER = logging.getLogger(__name__)

UNKNOWN_SEVERITY = "Unknown Severity"


def _as_dict(value) -> Dict:
    """Nuclei writes absent objects as null: read them as empty."""
    return value if isinstance(value, dict) else {}


def _cve_ids(classification: Dict) -> List[str]:
    """The CVE ids of a match, upper-cased; empty for a template without one.

    Nuclei's JSONL writes "cve-id": null for a template that carries no CVE
    (exposure, misconfiguration, technology templates), a list for the usual
    case, and older templates may hold a single string.
    """
    raw = classification.get("cve-id")
    if raw is None:
        return []
    if isinstance(raw, str):
        raw = raw.split(",")
    if not isinstance(raw, (list, tuple)):
        raw = [raw]
    return [str(c).strip().upper() for c in raw if c is not None and str(c).strip()]


def _other_finding(j: Dict, info: Dict, host: str, severity: str) -> str:
    """One line naming a match without a CVE: template, severity, location."""
    template = j.get("template-id") or info.get("name") or "unknown template"
    where = j.get("matched-at") or host
    return f"{template} [{severity}] {where}".strip()


class NucleiOutputParser:
    def parse(self, stdout: str, ip_to_asset_id_map: dict) -> Dict:
        grouped = defaultdict(
            lambda: {"asset_id": set(), "host": set(), "severity": None}
        )
        others = []
        seen = set()

        for line in stdout.splitlines():
            try:
                j = json.loads(line)
            except json.JSONDecodeError:
                j = None
            if not isinstance(j, dict):
                clean_line = re.sub(r"\x1b\[[0-9;]*m", "", line)
                if clean_line.strip():
                    others.append(clean_line)
                continue
            try:
                if not j.get("matcher-status"):
                    continue
                info = _as_dict(j.get("info"))
                classification = _as_dict(info.get("classification"))
                cve_ids = _cve_ids(classification)
                severity = info.get("severity") or UNKNOWN_SEVERITY
                host = j.get("host") or j.get("url") or ""
                if not cve_ids:
                    # A match without a CVE is a finding of its own, never a
                    # fake "UNKNOWN CVE" id in the CVE list.
                    other = _other_finding(j, info, host, severity)
                    if ("other", other) not in seen:
                        seen.add(("other", other))
                        others.append(other)
                    continue
                cve_str = ", ".join(cve_ids)
                key = (host, cve_str, severity)
                if key not in seen:
                    seen.add(key)
                    asset_id = ip_to_asset_id_map.get(host, "")
                    # Group by each individual CVE of the match
                    for cve_id in cve_ids:
                        group = grouped[cve_id]
                        group["asset_id"].add(asset_id)
                        group["host"].add(host)
                        group["severity"] = severity
            except Exception as e:  # pylint: disable=broad-except
                # One unreadable match never drops the findings of the others.
                LOGGER.warning(
                    "Skipped a Nuclei output line that could not be parsed: %s: %s",
                    type(e).__name__,
                    e,
                )

        grouped_findings = [
            {
                "id": cve_id,
                "asset_id": sorted(list(data["asset_id"])),
                "host": sorted(list(data["host"])),
                "severity": data["severity"],
            }
            for cve_id, data in grouped.items()
        ]

        message_parts = []
        if grouped_findings:
            message_parts.append(f"{len(grouped_findings)} CVE(S)")
        if others:
            message_parts.append(f"{len(others)} Vulnerabilities(s)")
        if not grouped_findings and not others:
            message_parts.append("Good News: Nothing Found !")

        outputs = {"cve": grouped_findings, "others": others}
        # The raw stdout, routed independently of the structured cve/others
        # extraction above: it never shows up as a visible Finding
        # (isFindingCompatible=False on the contract side), but stays usable as
        # a chaining/event filter. Additive — "others" keeps behaving exactly
        # as it does today.
        if stdout.strip():
            outputs["action_output"] = stdout.strip()

        return {
            "message": "Nuclei completed: " + " ".join(message_parts),
            "outputs": outputs,
        }
