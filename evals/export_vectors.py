"""The Python server's checkpoints and exports of the audit log, for a port to match.

``checkpoints`` are signed with a key made of the bytes 0 to 31, which signs nothing else.
A signature by the same key over the same bytes is always the same, so a port that writes
the same file has signed the same text. ``entries`` are one of each kind, with the line of
the JSON-lines export and the OCSF event. All of it is synthetic.
"""

from __future__ import annotations

import json
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ticketmcp import checkpoints
from ticketmcp.domain.audit import GENESIS, chain_hash
from ticketmcp.domain.audit_export import to_line, to_ocsf
from ticketmcp.domain.models import AuditEntry, AuditHead

NOW = 1_797_379_200.0
LOG = 'prod "\u00e9" \U0001f600'
DETAIL = 'said "\u00e9\u2028\U0001f600" \\ \x7f <&>\n'
KINDS = (
    ("get_ticket", "allowed"),
    ("search_tickets", "denied"),
    ("search_knowledge", "error"),
    ("update_ticket", "previewed"),
    ("update_ticket", "committing"),
    ("update_ticket", "committed"),
    ("update_ticket", "repeated"),
    ("update_ticket", "mismatch"),
    ("approve", "approved"),
    ("approve", "approval-recorded"),
    ("approve", "refused"),
    ("approval-health", "alert"),
    ("mode", "changed"),
    ("push", "push-sent"),
    ("push", "push-failed"),
)


def _entries() -> list[dict[str, Any]]:
    out, prev = [], GENESIS
    for seq, (tool, outcome) in enumerate(KINDS, start=1):
        # Half milliseconds, which Python rounds to the even one.
        at = NOW + seq * 0.0005
        made = chain_hash(prev, seq, at, "sess-1", "alice", tool, "a" * 64, outcome, DETAIL)
        entry = AuditEntry(
            seq, at, "sess-1", "alice", tool, "a" * 64, outcome, DETAIL, prev, made
        )  # fmt: skip
        event = json.dumps(to_ocsf(entry, LOG), sort_keys=True, ensure_ascii=False)
        out.append({"line": to_line(entry), "event": event})
        prev = made
    return out


def _checkpoints() -> list[dict[str, Any]]:
    key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    out = []
    for log, seq, head, now in (
        ("ticket-mcp", 0, GENESIS, NOW),
        (LOG, 7, "ab" * 32, NOW + 0.999_999),
        ("ticket-mcp/acme", 12, "0f" * 32, NOW + 0.999_999_7),
    ):
        made = checkpoints.sign(key, log, AuditHead(seq, head), now)
        out.append({"log": log, "seq": seq, "head": head, "now": now, "file": made.to_json()})
    return out


def build() -> dict[str, Any]:
    return {"log": LOG, "checkpoints": _checkpoints(), "entries": _entries()}
