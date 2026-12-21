"""Approval of a write: fingerprints, tokens and the checks a commit must pass.

The design rule: the approval token is minted for a human operator, out of band, and
is never returned to the model. A model that has been talked into attempting a write
can ask for a preview, and can do nothing further on its own. The one exception is one
an operator chooses: with automatic approval switched on, a low-risk change's preview
carries its token (see ``operator.auto_approve``).
"""

from __future__ import annotations

import hashlib
import hmac
import json

from ticketmcp.domain.models import Change, PendingChange
from ticketmcp.domain.sanitize import visible

# One message for every token failure, so a caller cannot learn which check failed.
TOKEN_REFUSED = "approval token is missing, wrong, expired or already used"  # noqa: S105


def fingerprint(
    user: str, ticket_number: str, ticket_version: str, change: Change, approvals_needed: int = 1
) -> str:
    """Hash of exactly what was previewed. Any difference at commit time changes it.

    How many operators must approve is part of it, so lowering that number in the store
    leaves a change no one can approve. It is left out when it is one, so changes stored
    before approval levels keep their fingerprints.
    """
    fields: dict[str, object] = {
        "user": user,
        "ticket": ticket_number,
        "version": ticket_version,
        "work_note": change.work_note,
        "state": change.state,
    }
    if approvals_needed != 1:
        fields["approvals_needed"] = approvals_needed
    canonical = json.dumps(
        fields,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def attribution(pending: PendingChange, approver: str) -> str:
    """The line every write adds to the ticket, naming who asked and who approved.

    Without it, the ticket's history names only the account the server writes with.
    """
    return (
        f"[ticket-mcp] Requested by {visible(pending.user)} through an AI agent; "
        f"approved by {visible(approver)}. Change {pending.change_id}."
    )


def as_written(change: Change, line: str) -> Change:
    """The change as it reaches the ticket: the note, if any, then the attribution line.

    A change that only sets a state still adds a work note, so it is never anonymous.
    """
    note = f"{change.work_note}\n\n{line}" if change.work_note is not None else line
    return Change(work_note=note, state=change.state)


def hash_token(token: str, change_fingerprint: str) -> str:
    """The stored form of a token: a SHA-256 hash, bound to the change it approves.

    The token itself is never stored. Binding the hash to the change's fingerprint means
    that a pending change altered after approval, even by someone who can also rewrite
    its fingerprint, no longer matches the token the operator was given.
    """
    return hashlib.sha256(f"{change_fingerprint}:{token}".encode()).hexdigest()


def is_repeat(pending: PendingChange | None, user: str, token: str) -> bool:
    """Whether a commit repeats one already made: the same user and the right token, for
    a change that was claimed. A repeat writes nothing; it gets the first commit's answer.

    Clients retry a call whose answer was lost. Refusing the retry would tell the agent
    the change failed when it may have been written, and invite it to propose it again.
    The token is still required, so a repeat tells nobody anything they were not told.
    """
    return (
        pending is not None
        and pending.user == user
        and pending.used_at is not None
        and pending.token_hash is not None
        and hmac.compare_digest(pending.token_hash, hash_token(token, pending.fingerprint))
    )


def commit_refusal(
    pending: PendingChange | None, user: str, token: str, now: float
) -> tuple[str, str] | None:
    """Decide whether a commit may proceed.

    Returns ``None`` to proceed, or ``(message_for_caller, detail_for_audit)``. The
    caller's message is deliberately vague about tokens; the audit detail is precise.
    """
    if pending is None:
        return ("unknown change id", "no pending change with this id")
    if pending.user != user:
        return ("unknown change id", f"change belongs to '{pending.user}', not '{user}'")
    if now >= pending.expires_at:
        return ("this change has expired; request a new preview", "pending change expired")
    if pending.used_at is not None:
        return (TOKEN_REFUSED, "change was already committed (token replay)")
    if pending.token_hash is None or pending.token_expires_at is None:
        return (TOKEN_REFUSED, "no operator has approved this change")
    if now >= pending.token_expires_at:
        return (TOKEN_REFUSED, "approval token expired")
    if not hmac.compare_digest(pending.token_hash, hash_token(token, pending.fingerprint)):
        return (TOKEN_REFUSED, "approval token does not match")
    return None
