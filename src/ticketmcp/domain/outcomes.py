"""What a commit did, checked by reading the ticket again, and kept for a repeat.

A ticketing system can answer a write with success and not show it: a business rule
reverts the state, a data policy drops the note, a proxy answers for a server that never
got the request. It can also answer with an error after the write landed. Neither answer
is trusted on its own. After every write the ticket is read again, and the commit
reports what that read shows.
"""

from __future__ import annotations

import json
from typing import Any

from ticketmcp.domain.models import AfterWrite, Change
from ticketmcp.domain.sanitize import visible


def discrepancy(change: Change, after: AfterWrite | None) -> str | None:
    """How the re-read ticket differs from the change, or ``None`` if it shows all of it.

    Every write adds a work note holding the change's id (the attribution line), so the
    note is looked for even when the change only sets a state.
    """
    if after is None:
        return "the ticket can no longer be found"
    differences = []
    if after.exposed:
        differences.append("THE WORK NOTE WAS POSTED WHERE THE CUSTOMER CAN READ IT")
    elif not after.note_found:
        differences.append("its work notes do not include this change")
    if change.state is not None and after.ticket.state.casefold() != change.state.casefold():
        differences.append(
            f"its state is '{visible(after.ticket.state)}', not '{visible(change.state)}'"
        )
    return "; ".join(differences) or None


def landed(after: AfterWrite | None) -> bool:
    """Whether the re-read shows any trace of this change: its work note."""
    return after is not None and (after.note_found or after.exposed)


def kept_result(result: dict[str, Any]) -> str:
    """A commit's result, as kept for a repeat."""
    return json.dumps({"result": result}, sort_keys=True, separators=(",", ":"))


# What a commit is told of a change an operator rejected on their own device.
REJECTED = (
    "an operator rejected this change on their device. Nothing was written. Do not propose "
    "it again unless the user asks"
)


def kept_refusal(message: str) -> str:
    """A commit's refusal, as kept for a repeat."""
    return json.dumps({"refusal": message}, sort_keys=True, separators=(",", ":"))


def was_rejected(outcome: str | None) -> bool:
    """Whether a change's kept outcome is an operator's rejection."""
    return outcome == kept_refusal(REJECTED)


def read_kept(text: str) -> tuple[dict[str, Any] | None, str | None]:
    """``(result, None)`` or ``(None, refusal message)`` from a kept outcome."""
    kept = json.loads(text)
    if "result" in kept:
        return dict(kept["result"]), None
    return None, str(kept["refusal"])
