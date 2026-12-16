"""What the human operator does: read a pending change and approve it.

This runs in the operator's own terminal, outside the model's reach. It is the only
place an approval token is created, and the token is printed once to that terminal.
"""

from __future__ import annotations

import secrets
from collections.abc import Callable

from ticketmcp.domain.approvals import hash_token
from ticketmcp.domain.audit import hash_arguments
from ticketmcp.domain.models import PendingChange
from ticketmcp.domain.scopes import Limits
from ticketmcp.ports import StateStore


class ApprovalError(Exception):
    """The change cannot be approved. The message says why."""


def describe(pending: PendingChange) -> str:
    """The exact change, in plain words, for the operator to read before approving."""
    lines = [
        f"Change      {pending.change_id}",
        f"Requested   by the agent acting for '{pending.user}'",
        f"Ticket      {pending.ticket_number}",
    ]
    if pending.change.state is not None:
        lines.append(f"Set state   {pending.change.state}")
    if pending.change.work_note is not None:
        lines.append(f"Add note    {pending.change.work_note}")
    return "\n".join(lines)


def approve(
    state: StateStore,
    change_id: str,
    approver: str,
    limits: Limits,
    clock: Callable[[], float],
) -> str:
    """Approve one pending change and return its one-time token.

    Raises:
        ApprovalError: if the change is unknown, expired, used or already approved.
    """
    pending = state.get_pending(change_id)
    now = clock()
    if pending is None:
        raise ApprovalError("no pending change with this id")
    if now >= pending.expires_at:
        raise ApprovalError("this change has expired; ask the agent for a new preview")
    token = secrets.token_urlsafe(18)
    if not state.approve(
        change_id, hash_token(token), now + limits.approval_token_minutes * 60, approver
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
