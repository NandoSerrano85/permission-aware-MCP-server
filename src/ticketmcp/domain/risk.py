"""How risky a change is, and so how many operators must approve it.

Three levels, set by the scope file's ``[approvals]`` section:

- high: the change sets one of ``high_risk_states``, or the ticket has one of
  ``high_risk_priorities``. It needs ``high_risk_approvers`` different operators, none
  of them the person the agent acts for.
- low: a work note and no state change, on a ticket with one of ``low_risk_priorities``.
  It needs one operator, or none while an operator has switched automatic approval on.
- normal: everything else. One operator.

With no ``[approvals]`` section every change is normal, as before.
"""

from __future__ import annotations

from dataclasses import dataclass

from ticketmcp.domain.models import Change, Ticket

LOW, NORMAL, HIGH = "low", "normal", "high"
RISKS = (LOW, NORMAL, HIGH)
MAX_APPROVERS = 5


@dataclass(frozen=True, slots=True)
class RiskRules:
    high_risk_states: tuple[str, ...] = ()
    high_risk_priorities: tuple[str, ...] = ()
    low_risk_priorities: tuple[str, ...] = ()
    high_risk_approvers: int = 2


def _among(value: str, names: tuple[str, ...]) -> bool:
    return value.casefold() in {name.casefold() for name in names}


def classify(rules: RiskRules, ticket: Ticket, change: Change) -> str:
    """The change's risk. High wins over low when both could apply."""
    if (change.state is not None and _among(change.state, rules.high_risk_states)) or _among(
        ticket.priority, rules.high_risk_priorities
    ):
        return HIGH
    if change.state is None and _among(ticket.priority, rules.low_risk_priorities):
        return LOW
    return NORMAL


def approvals_needed(rules: RiskRules, risk: str) -> int:
    """How many different operators must approve a change of this risk."""
    return rules.high_risk_approvers if risk == HIGH else 1
