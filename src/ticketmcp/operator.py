"""What the human operator does: read a pending change and approve it.

This runs in the operator's own terminal, outside the model's reach. It is the only
place an approval token is created, and the token is printed once to that terminal.
"""

from __future__ import annotations

import secrets
import unicodedata
from collections.abc import Callable

from ticketmcp.domain.approvals import fingerprint, hash_token
from ticketmcp.domain.audit import hash_arguments
from ticketmcp.domain.models import MODES, PendingChange
from ticketmcp.domain.sanitize import visible
from ticketmcp.domain.scopes import Limits
from ticketmcp.ports import StateStore


class ApprovalError(Exception):
    """The change cannot be approved. The message says why."""


_NOTE_WIDTH = 64  # with the 12-column label, fits an 80-column terminal


def _rows(line: str) -> list[str]:
    """Split one line into rows of at most ``_NOTE_WIDTH`` terminal cells."""
    rows, used = [""], 0
    for ch in visible(line.expandtabs(4)):
        cells = 2 if unicodedata.east_asian_width(ch) in "WF" else 1
        if used + cells > _NOTE_WIDTH:
            rows.append("")
            used = 0
        rows[-1] += ch
        used += cells
    return rows


def _note_lines(note: str) -> list[str]:
    """The note, laid out so that nothing in it can pass for another field.

    Every row after the first starts with a bar, whether the note broke the line or the
    width did. The closing count sits next to the question, so a note padded with blank
    lines to push its start off the screen still shows how long it is.
    """
    lines = note.split("\n")
    rows = [row for line in lines for row in _rows(line)]
    shown = [f"Add note    {rows[0]}", *(f"          | {row}" for row in rows[1:])]
    return [*shown, f"End of note ({len(lines)} line(s), {len(note)} characters)"]


def describe(pending: PendingChange) -> str:
    """The exact change, in plain words, for the operator to read before approving.

    The agent chose this text, so it is treated as hostile: every character that does
    not print is shown escaped. This holds for changes stored by older versions too.
    """
    lines = [
        f"Change      {pending.change_id}",
        f"Requested   by the agent acting for '{visible(pending.user)}'",
        f"Ticket      {visible(pending.ticket_number)}",
        # Before the note, so the note's length stays next to the question.
        f"Signed      a note on the ticket names '{visible(pending.user)}' and you as approver",
    ]
    if pending.change.state is not None:
        lines.append(f"Set state   {visible(pending.change.state)}")
    if pending.change.work_note is not None:
        lines.extend(_note_lines(pending.change.work_note))
    return "\n".join(lines)


def set_mode(state: StateStore, mode: str, operator: str, clock: Callable[[], float]) -> str:
    """Switch the server to another mode, effective on the next call, and log it.

    Returns the mode it replaced.

    Raises:
        ApprovalError: if ``mode`` is not one of ``MODES``.
    """
    if mode not in MODES:
        raise ApprovalError(f"mode must be one of: {', '.join(MODES)}")
    before = state.set_mode(mode)
    state.append_audit(
        clock(),
        "operator",
        operator,
        "mode",
        hash_arguments({"mode": mode}),
        "changed",
        f"{visible(before)} -> {mode}",
    )
    return before


def approve(
    state: StateStore,
    change_id: str,
    approver: str,
    limits: Limits,
    clock: Callable[[], float],
    shown: PendingChange | None = None,
) -> str:
    """Approve one pending change and return its one-time token.

    ``shown`` is the change as the operator was shown it. If the stored change differs
    from it, or no longer matches its own fingerprint, nothing is approved: what the
    operator approves is exactly what can be committed.

    Raises:
        ApprovalError: if the change is unknown, expired, used, already approved, or
            altered since it was stored or shown.
    """
    pending = state.get_pending(change_id)
    now = clock()
    if pending is None:
        raise ApprovalError("no pending change with this id")
    if now >= pending.expires_at:
        raise ApprovalError("this change has expired; ask the agent for a new preview")
    recomputed = fingerprint(
        pending.user, pending.ticket_number, pending.ticket_version, pending.change
    )
    if recomputed != pending.fingerprint or (shown is not None and shown != pending):
        state.append_audit(
            now,
            "operator",
            approver,
            "approve",
            hash_arguments({"change_id": change_id}),
            "refused",
            f"{change_id} was altered after it was stored or shown; not approved",
        )
        raise ApprovalError("this change was altered after it was shown; nothing was approved")
    token = secrets.token_urlsafe(18)
    if not state.approve(
        change_id,
        hash_token(token, pending.fingerprint),
        now + limits.approval_token_minutes * 60,
        approver,
    ):
        raise ApprovalError("this change was already approved or committed")
    state.append_audit(
        now,
        "operator",
        approver,
        "approve",
        hash_arguments({"change_id": change_id}),
        "approved",
        f"{change_id} on {pending.ticket_number} for '{pending.user}'",
    )
    return token
