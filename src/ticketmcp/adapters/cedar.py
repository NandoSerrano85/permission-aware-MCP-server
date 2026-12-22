"""Cedar as the policy engine. Needs ``pip install 'ticketmcp[cedar]'``.

``CedarEngine`` decides with the scope file compiled to Cedar plus an operator's own
policies. ``LogOnly`` keeps the scope file in charge and asks Cedar beside it, logging
each question where the two disagree, so new policies can be tried on real traffic
before they decide anything.

Cedar denies unless a policy permits, and a ``forbid`` beats any ``permit``. One rule is
stricter here than in Cedar itself: Cedar skips a policy that fails while it is being
evaluated, so a failing ``forbid`` would let a ``permit`` through. This engine refuses
whenever any policy failed.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Mapping
from types import ModuleType
from typing import Any

from ticketmcp import telemetry
from ticketmcp.domain.models import TOOLS, Change, Ticket
from ticketmcp.domain.policy import (
    CHANGE_TICKET,
    READ_TICKET,
    SCHEMA,
    SERVER,
    PolicyEngine,
    compile_scopes,
)
from ticketmcp.domain.scopes import ScopePolicy

log = logging.getLogger(__name__)

INSTALL_HINT = "the Cedar engine needs the cedar extra: pip install 'ticketmcp[cedar]'"


class CedarPolicyError(ValueError):
    """The Cedar policies do not parse, or do not fit the schema."""


def _cedarpy() -> ModuleType:
    try:
        import cedarpy  # optional: only this engine needs it
    except ImportError:
        raise CedarPolicyError(INSTALL_HINT) from None
    return cedarpy


def _entity(kind: str, name: str) -> dict[str, str]:
    # The structured form takes any text as an id, which Cedar's own syntax does not.
    return {"type": kind, "id": name}


def _ticket_entity(ticket: Ticket) -> dict[str, Any]:
    return {
        "uid": _entity("Ticket", ticket.number),
        "attrs": {
            "number": ticket.number,
            "assignment_group": ticket.assignment_group,
            "state": ticket.state,
            "priority": ticket.priority,
        },
        "parents": [],
    }


def _describe(change: Change) -> str:
    parts = []
    if change.work_note is not None:
        parts.append("add a work note")
    if change.state is not None:
        parts.append(f"set state '{change.state}'")
    return " and ".join(parts) or "make an empty change"


class CedarEngine:
    """Answers the service's questions with Cedar.

    The policies are the scope file compiled to Cedar, then ``extra``: an operator's own
    policies, which may add ``permit`` rules or narrow the scope file with ``forbid``.
    Both are checked against the schema here, so a mistake stops the server at start.

    Searches still ask the ticketing system only for the scope file's assignment
    groups, then drop what Cedar refuses. A ``permit`` that reaches other groups works
    for ``get_ticket`` and changes, not for search results.
    """

    def __init__(self, scopes: ScopePolicy, extra: str = "") -> None:
        cedarpy = _cedarpy()
        self._cedar = cedarpy
        self._users = frozenset(scopes.users)
        compiled = compile_scopes(scopes)
        self.text = compiled + ("\n" + extra.strip() + "\n" if extra.strip() else "")
        self._schema = cedarpy.Schema.from_str(SCHEMA)
        problems = validate(self.text)
        if problems:
            raise CedarPolicyError("; ".join(problems))
        self._policies = cedarpy.PolicySet.from_str(self.text)

    def check_tool(self, user: str, tool: str) -> str | None:
        if user not in self._users:
            return f"user '{user}' has no scope"
        if tool not in TOOLS:
            return f"tool '{tool}' is not in the scope of user '{user}'"
        return self._decide(
            user,
            tool,
            _entity("Server", SERVER),
            {},
            [],
            f"no Cedar policy permits tool '{tool}' for user '{user}'",
        )

    def check_ticket(self, user: str, ticket: Ticket) -> str | None:
        if user not in self._users:
            return f"user '{user}' has no scope"
        return self._decide(
            user,
            READ_TICKET,
            _entity("Ticket", ticket.number),
            {},
            [_ticket_entity(ticket)],
            f"no Cedar policy lets user '{user}' read ticket {ticket.number}, in group "
            f"'{ticket.assignment_group}'",
        )

    def check_change(self, user: str, change: Change, ticket: Ticket | None = None) -> str | None:
        if user not in self._users:
            return f"user '{user}' has no scope"
        if ticket is None:
            # The rules may read the ticket's state, so a change is never checked without it.
            return "a change can only be checked against its ticket"
        context: dict[str, Any] = {"adds_work_note": change.work_note is not None}
        if change.state is not None:
            context["to_state"] = change.state
        return self._decide(
            user,
            CHANGE_TICKET,
            _entity("Ticket", ticket.number),
            context,
            [_ticket_entity(ticket)],
            f"no Cedar policy lets user '{user}' {_describe(change)} on {ticket.number}, "
            f"which is '{ticket.state}'",
        )

    def _decide(
        self,
        user: str,
        action: str,
        resource: Mapping[str, str],
        context: Mapping[str, Any],
        entities: list[dict[str, Any]],
        default_reason: str,
    ) -> str | None:
        request = {
            "principal": _entity("User", user),
            "action": _entity("Action", action),
            "resource": dict(resource),
            "context": dict(context),
        }
        try:
            result = self._cedar.is_authorized(
                request, self._policies, entities, schema=self._schema
            )
        except Exception:  # fail closed: a decision that cannot be made is a refusal
            log.exception("the Cedar engine failed on %s for %s", action, user)
            return "the policy engine failed; see the server log"
        errors = list(result.diagnostics.errors)
        if errors:
            log.warning("Cedar errors on %s for %s: %s", action, user, "; ".join(errors))
        if result.allowed_without_errors:
            return None
        names = result.diagnostics.id_annotations_by_reason
        if result.allowed:  # a permit applied, but some policy failed: refuse anyway
            return f"a Cedar policy failed, so the request is refused: {errors[0]}"
        forbids = [names.get(policy, policy) for policy in result.diagnostics.reasons]
        if forbids:
            return "forbidden by Cedar policy " + ", ".join(f"'{name}'" for name in forbids)
        if errors:
            return f"a Cedar policy failed, so the request is refused: {errors[0]}"
        return default_reason


def validate(text: str) -> list[str]:
    """What is wrong with these Cedar policies, against the schema; empty when nothing.

    Each problem names its policy by its ``@id`` when it has one.
    """
    cedarpy = _cedarpy()
    result = cedarpy.validate_policies(text, cedarpy.Schema.from_str(SCHEMA))
    if result.validation_passed:
        return []
    names = result.id_annotations_by_policy_id
    problems = []
    for error in result.errors:
        policy = error.policy_id
        name = names.get(policy, policy) if policy else ""
        message = error.error
        if policy and name != policy:
            message = message.replace(f"`{policy}`", f"'{name}'")
        problems.append(message if policy else f"cannot parse the policies: {message}")
    return problems


class LogOnly:
    """The scope file decides; Cedar is asked too, and each disagreement is logged.

    For trying Cedar policies on real traffic before switching to them. Cedar's answer
    never changes a decision here, and a failure in it is logged and ignored.
    """

    def __init__(self, enforced: PolicyEngine, trial: CedarEngine) -> None:
        self._enforced = enforced
        self._trial = trial

    def check_tool(self, user: str, tool: str) -> str | None:
        return self._compare(
            "tool",
            f"{tool} for {user}",
            self._enforced.check_tool(user, tool),
            lambda: self._trial.check_tool(user, tool),
        )

    def check_ticket(self, user: str, ticket: Ticket) -> str | None:
        return self._compare(
            "ticket",
            f"read {ticket.number} for {user}",
            self._enforced.check_ticket(user, ticket),
            lambda: self._trial.check_ticket(user, ticket),
        )

    def check_change(self, user: str, change: Change, ticket: Ticket | None = None) -> str | None:
        enforced = self._enforced.check_change(user, change, ticket)
        if ticket is None:
            return enforced
        return self._compare(
            "change",
            f"{_describe(change)} on {ticket.number} for {user}",
            enforced,
            lambda: self._trial.check_change(user, change, ticket),
        )

    def _compare(
        self,
        question: str,
        subject: str,
        enforced: str | None,
        trial: Callable[[], str | None],
    ) -> str | None:
        try:
            cedar = trial()
        except Exception:
            log.exception("Cedar (log only) failed on %s", subject)
            return enforced
        if (enforced is None) != (cedar is None):
            log.warning(
                "policy trial: Cedar would %s %s, which the scope file %s. Cedar: %s",
                "allow" if cedar is None else "refuse",
                subject,
                "refuses" if enforced is not None else "allows",
                cedar if cedar is not None else "allowed",
            )
            telemetry.event(
                "ticketmcp.policy.trial",
                {
                    "ticketmcp.policy.question": question,
                    "ticketmcp.policy.enforced": "allow" if enforced is None else "deny",
                    "ticketmcp.policy.cedar": "allow" if cedar is None else "deny",
                },
            )
        else:
            log.debug("policy trial: Cedar agrees on %s", subject)
        return enforced
