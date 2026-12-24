"""What the human operator does: read a pending change and approve it.

This runs outside the model's reach: in the operator's terminal, or behind the approval
page or Slack. It is the only place an approval token is created, and the token is shown
once, to the operator who completes the approval.

A change needs as many different operators as its risk says (see ``domain.risk``). The
one exception is a low-risk change while an operator has switched automatic approval
on: the server then approves it itself, and says so in the audit log and on the ticket.
"""

from __future__ import annotations

import secrets
import unicodedata
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace

from ticketmcp import telemetry
from ticketmcp.domain.approvals import fingerprint, hash_token
from ticketmcp.domain.audit import hash_arguments
from ticketmcp.domain.models import MODES, PendingChange
from ticketmcp.domain.oversight import WINDOW_SECONDS, health, reading_seconds, screen_words
from ticketmcp.domain.risk import HIGH, LOW
from ticketmcp.domain.sanitize import visible
from ticketmcp.domain.scopes import Limits
from ticketmcp.ports import StateStore

# Who approved a change the server approved itself. A login name cannot contain spaces
# or parentheses, so no operator can be mistaken for it.
AUTO_APPROVER = "automatic approval (low risk)"
AUTO_APPROVE_SETTING = "auto_approve"


class ApprovalError(Exception):
    """The change cannot be approved. The message says why."""


class UnknownChangeError(ApprovalError):
    """No pending change has this id."""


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


def describe(pending: PendingChange, approvers: Sequence[str] = ()) -> str:
    """The exact change, in plain words, for the operator to read before approving.

    The agent chose this text, so it is treated as hostile: every character that does
    not print is shown escaped. This holds for changes stored by older versions too.
    ``approvers`` are the operators who have approved it so far.
    """
    lines = [
        f"Change      {pending.change_id}",
        f"Requested   by the agent acting for '{visible(pending.user)}'",
        f"Ticket      {visible(pending.ticket_number)}",
    ]
    if pending.risk == HIGH or pending.approvals_needed > 1:
        so_far = ", ".join(f"'{visible(a)}'" for a in approvers) or "none"
        lines.append(
            f"Risk        {visible(pending.risk)}: needs {pending.approvals_needed} different "
            f"operators, not '{visible(pending.user)}'; so far {so_far}"
        )
    elif pending.risk == LOW:
        lines.append("Risk        low")
    # Before the note, so the note's length stays next to the question.
    lines.append(
        f"Signed      a note on the ticket names '{visible(pending.user)}' and you as approver"
    )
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


@dataclass(frozen=True, slots=True)
class ApprovalProgress:
    """Where a change's approval stands after one operator approved it."""

    approvers: tuple[str, ...]
    needed: int
    # The one-time token, once enough different operators have approved; else None.
    token: str | None


def _as_stored(pending: PendingChange) -> PendingChange:
    """The parts of a change that define it, without what approving and committing set."""
    return replace(
        pending,
        token_hash=None,
        token_expires_at=None,
        approved_by=None,
        used_at=None,
        outcome=None,
    )


def record_approval(
    state: StateStore,
    change_id: str,
    approver: str,
    limits: Limits,
    clock: Callable[[], float],
    shown: PendingChange | None = None,
    channel: str = "terminal",
    release: str | None = None,
) -> ApprovalProgress:
    """Record one operator's approval, in a span that holds the progress and never the
    operator's name. See ``_record_approval``. ``channel`` names where it was given."""
    with telemetry.span("ticketmcp approve"):
        progress = _record_approval(
            state, change_id, approver, limits, clock, shown, channel, release
        )
        telemetry.annotate(
            {
                "ticketmcp.change_id": change_id,
                "ticketmcp.approvals": len(progress.approvers),
                "ticketmcp.approvals_needed": progress.needed,
                "ticketmcp.approved": progress.token is not None,
            }
        )
        return progress


def show_to(
    state: StateStore, pending: PendingChange, operator: str, channel: str, at: float
) -> None:
    """Note that ``operator`` was shown this change, so the time to their decision can be
    measured. Only a change still awaiting approval counts, and only the first showing."""
    if pending.used_at is not None or pending.token_hash is not None or at >= pending.expires_at:
        return
    words = screen_words(describe(pending))
    state.note_shown(pending.change_id, operator, channel, pending.risk, words, at)


def _note_decision(
    state: StateStore,
    pending: PendingChange,
    approver: str,
    channel: str,
    now: float,
    limits: Limits,
) -> None:
    """Keep the time this approval took, and log an alert when it tips the operator into
    rubber-stamping (see ``ticketmcp.domain.oversight``). Automatic approval is not a
    person and is not measured."""
    if approver == AUTO_APPROVER:
        return
    words = screen_words(describe(pending))
    state.note_decided(pending.change_id, approver, channel, pending.risk, words, now)
    reviews = state.reviews(now - WINDOW_SECONDS, approver)
    lifetime = limits.pending_change_minutes * 60
    this = next((r for r in reviews if r.change_id == pending.change_id), None)
    if this is not None and this.shown_at is not None:
        seconds = max(0.0, now - this.shown_at)
        telemetry.annotate(
            {
                "ticketmcp.decision_seconds": round(seconds, 3),
                "ticketmcp.decision_quick": seconds < reading_seconds(words),
            }
        )
    after = health(reviews, now, lifetime)
    before = health((r for r in reviews if r.change_id != pending.change_id), now, lifetime)
    if after and after[0].flagged and not (before and before[0].flagged):
        state.append_audit(
            now,
            "operator",
            approver,
            "approval-health",
            hash_arguments({"operator": approver}),
            "alert",
            f"possible rubber-stamping: {after[0].summary()}",
        )
        telemetry.event(
            "ticketmcp rubber-stamp signal", {"ticketmcp.timed": len(after[0].decisions)}
        )


def _record_approval(
    state: StateStore,
    change_id: str,
    approver: str,
    limits: Limits,
    clock: Callable[[], float],
    shown: PendingChange | None,
    channel: str,
    release: str | None,
) -> ApprovalProgress:
    """Record one operator's approval. The token is minted when the last one needed is in.

    ``release`` is used as the token instead, where no operator can be shown one: the
    server derived it, and commits the change for the person it was proposed for (see
    ``ticketmcp.push``).

    ``shown`` is the change as the operator was shown it. If the stored change differs
    from it, or no longer matches its own fingerprint, nothing is approved: what the
    operators approve is exactly what can be committed.

    Raises:
        ApprovalError: if the change is unknown, expired, used, already approved, altered
            since it was stored or shown, already approved by this operator, or high risk
            and this operator is the person the agent acts for.
    """
    pending = state.get_pending(change_id)
    now = clock()
    arguments = hash_arguments({"change_id": change_id})

    def refuse(detail: str, message: str) -> ApprovalError:
        state.append_audit(now, "operator", approver, "approve", arguments, "refused", detail)
        return ApprovalError(message)

    if pending is None:
        raise ApprovalError("no pending change with this id")
    if now >= pending.expires_at:
        raise ApprovalError("this change has expired; ask the agent for a new preview")
    recomputed = fingerprint(
        pending.user,
        pending.ticket_number,
        pending.ticket_version,
        pending.change,
        pending.approvals_needed,
    )
    if recomputed != pending.fingerprint or (
        shown is not None and _as_stored(shown) != _as_stored(pending)
    ):
        raise refuse(
            f"{change_id} was altered after it was stored or shown; not approved",
            "this change was altered after it was shown; nothing was approved",
        )
    if pending.used_at is not None or pending.token_hash is not None:
        raise ApprovalError("this change was already approved or committed")
    if pending.risk == HIGH and approver == pending.user:
        raise refuse(
            f"{change_id} is high risk; '{visible(approver)}' asked for it and cannot approve it",
            "you asked for this change; a high-risk change needs other operators",
        )
    added, approvers = state.add_approval(change_id, approver, now)
    if not added:
        raise ApprovalError("you have already approved this change; it needs a different operator")
    _note_decision(state, pending, approver, channel, now, limits)
    where = f"{change_id} on {pending.ticket_number} for '{pending.user}'"
    if len(approvers) < pending.approvals_needed:
        state.append_audit(
            now,
            "operator",
            approver,
            "approve",
            arguments,
            "approval-recorded",
            f"{where}: approval {len(approvers)} of {pending.approvals_needed}",
        )
        return ApprovalProgress(tuple(approvers), pending.approvals_needed, None)
    token = release or secrets.token_urlsafe(18)
    if not state.approve(
        change_id,
        hash_token(token, pending.fingerprint),
        now + limits.approval_token_minutes * 60,
        " and ".join(approvers),
    ):
        raise ApprovalError("this change was already approved or committed")
    detail = where if pending.approvals_needed == 1 else f"{where}, by {', '.join(approvers)}"
    state.append_audit(now, "operator", approver, "approve", arguments, "approved", detail)
    return ApprovalProgress(tuple(approvers), pending.approvals_needed, token)


def approve_as_shown(
    state: StateStore,
    change_id: str,
    approver: str,
    fingerprint: str,
    limits: Limits,
    clock: Callable[[], float],
    *,
    channel: str,
    session: str,
    release: str | None = None,
) -> ApprovalProgress:
    """Record an approval given away from the terminal, of the change shown as
    ``fingerprint``: on the approval page, or by a button in Slack.

    The operator saw the change some time before approving it. If the stored change is
    no longer the one they saw, nothing is approved and the refusal is logged under
    ``session``, with ``channel`` naming where it came from.

    Raises:
        UnknownChangeError: if no pending change has this id.
        ApprovalError: if the change differs from the one shown, or as
            ``record_approval`` does.
    """
    pending = state.get_pending(change_id)
    if pending is None:
        raise UnknownChangeError("no pending change with this id")
    if fingerprint != pending.fingerprint:
        state.append_audit(
            clock(),
            session,
            approver,
            "approve",
            hash_arguments({"change_id": change_id}),
            "refused",
            f"{channel}: {change_id} differs from the change shown; not approved",
        )
        raise ApprovalError("this change differs from the one you were shown; nothing was approved")
    return record_approval(
        state, change_id, approver, limits, clock, shown=pending, channel=channel, release=release
    )


def approve(
    state: StateStore,
    change_id: str,
    approver: str,
    limits: Limits,
    clock: Callable[[], float],
    shown: PendingChange | None = None,
) -> str:
    """Approve a change one operator is enough for, and return its one-time token.

    Raises:
        ApprovalError: as ``record_approval`` does, and if the change needs more
            operators: this approval is then recorded, and the others must follow.
    """
    progress = record_approval(state, change_id, approver, limits, clock, shown)
    if progress.token is None:
        raise ApprovalError(
            f"approval {len(progress.approvers)} of {progress.needed} recorded; this change "
            "needs other operators to approve it too"
        )
    return progress.token


def auto_approval_on(state: StateStore) -> bool:
    """Whether an operator has switched automatic approval of low-risk changes on."""
    return state.get_setting(AUTO_APPROVE_SETTING) == "on"


def auto_approve(
    state: StateStore, change_id: str, limits: Limits, clock: Callable[[], float]
) -> str:
    """Approve a low-risk change without an operator, while automatic approval is on.

    Raises:
        ApprovalError: if it is off, or the change is not low risk.
    """
    pending = state.get_pending(change_id)
    if not auto_approval_on(state) or pending is None or pending.risk != LOW:
        raise ApprovalError("only a low-risk change, while automatic approval is on")
    return approve(state, change_id, AUTO_APPROVER, limits, clock)


def set_auto_approval(
    state: StateStore, on: bool, operator: str, clock: Callable[[], float]
) -> bool:
    """Switch automatic approval of low-risk changes on or off, and log it.

    Returns whether it was on. It affects changes previewed after the switch.
    """
    before = state.set_setting(AUTO_APPROVE_SETTING, "on" if on else "off") == "on"
    state.append_audit(
        clock(),
        "operator",
        operator,
        "auto-approve",
        hash_arguments({"on": on}),
        "changed",
        f"{'on' if before else 'off'} -> {'on' if on else 'off'}",
    )
    return before
