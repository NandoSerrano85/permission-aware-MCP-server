"""The audit log in two portable forms: its own JSON lines, and OCSF for a SIEM.

The JSON-lines form carries every field the hash chain covers, so the export can be
verified away from the server (``ticket-mcp audit verify --log``). The OCSF form is
API Activity (class 6003), one event per entry, which Splunk, Sentinel and Elastic read
without a custom parser; it keeps ``prev_hash`` and ``entry_hash`` under ``unmapped`` so
the chain travels with it. Neither form holds more than the log does: arguments are
already hashes.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import asdict, fields
from typing import Any

from ticketmcp import __version__
from ticketmcp.domain.models import AuditEntry

OCSF_VERSION = "1.10.0"
API_ACTIVITY = 6003
APPLICATION_ACTIVITY = 6

# OCSF API Activity activity_id, by tool.
_ACTIVITY: Mapping[str, tuple[int, str]] = {
    "search_tickets": (5, "List"),
    "search_knowledge": (5, "List"),
    "get_ticket": (2, "Read"),
    "update_ticket": (3, "Update"),
}
_OTHER_ACTIVITY = (99, "Other")

# OCSF status_id, by outcome. "committing" (a write starting) and "alert" are neither.
_SUCCESS = frozenset(
    {
        "allowed",
        "previewed",
        "committed",
        "repeated",
        "approved",
        "approval-recorded",
        "changed",
        "push-sent",
    }
)
_FAILURE = frozenset({"denied", "refused", "error", "push-failed"})

# OCSF severity_id, by outcome: refusals and alerts are worth a look, errors more so.
_SEVERITY: Mapping[str, tuple[int, str]] = {
    "denied": (3, "Medium"),
    "refused": (3, "Medium"),
    "alert": (3, "Medium"),
    "error": (4, "High"),
}
_INFORMATIONAL = (1, "Informational")

_ENTRY_FIELDS = tuple(f.name for f in fields(AuditEntry))


class ExportError(ValueError):
    """An export file that cannot be read back, with the line and reason."""


def to_line(entry: AuditEntry) -> str:
    """One entry as a JSON line holding every field."""
    return json.dumps(asdict(entry), sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def read_lines(lines: Iterable[str]) -> Iterator[AuditEntry]:
    """Entries back from ``to_line`` output. Blank lines are skipped."""
    for number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            body = json.loads(line)
        except ValueError:
            raise ExportError(f"line {number} is not JSON") from None
        if not isinstance(body, dict) or set(body) != set(_ENTRY_FIELDS):
            raise ExportError(f"line {number} is not an audit entry")
        if type(body["seq"]) is not int or not isinstance(body["at"], int | float):
            raise ExportError(f"line {number} has a seq or time of the wrong type")
        text = [n for n in _ENTRY_FIELDS if n not in ("seq", "at")]
        if not all(isinstance(body[n], str) for n in text):
            raise ExportError(f"line {number} has a field of the wrong type")
        yield AuditEntry(**body)


def to_ocsf(entry: AuditEntry, log: str) -> dict[str, Any]:
    """One entry as an OCSF API Activity event."""
    activity_id, activity = _ACTIVITY.get(entry.tool, _OTHER_ACTIVITY)
    if entry.outcome in _SUCCESS:
        status_id, status = 1, "Success"
    elif entry.outcome in _FAILURE:
        status_id, status = 2, "Failure"
    else:
        status_id, status = 99, "Other"
    severity_id, severity = _SEVERITY.get(entry.outcome, _INFORMATIONAL)
    uid = f"{log}:{entry.seq}"
    return {
        "category_uid": APPLICATION_ACTIVITY,
        "category_name": "Application Activity",
        "class_uid": API_ACTIVITY,
        "class_name": "API Activity",
        "activity_id": activity_id,
        "activity_name": activity,
        "type_uid": API_ACTIVITY * 100 + activity_id,
        "type_name": f"API Activity: {activity}",
        "severity_id": severity_id,
        "severity": severity,
        "status_id": status_id,
        "status": status,
        "status_detail": entry.outcome,
        "time": round(entry.at * 1000),
        "message": entry.detail,
        "metadata": {
            "version": OCSF_VERSION,
            "log_name": log,
            "product": {
                "name": "ticket-mcp",
                "vendor_name": "ticket-mcp",
                "version": __version__,
            },
        },
        "actor": {"user": {"name": entry.user}, "session": {"uid": entry.session}},
        # The server knows a client only by its session: no address is recorded.
        "src_endpoint": {"uid": entry.session},
        "api": {"operation": entry.tool, "request": {"uid": uid}},
        "unmapped": {
            "seq": entry.seq,
            "args_hash": entry.args_hash,
            "outcome": entry.outcome,
            "prev_hash": entry.prev_hash,
            "entry_hash": entry.entry_hash,
        },
    }
