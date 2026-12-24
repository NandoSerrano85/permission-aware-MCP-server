"""The scope allowlist. Default deny: anything not listed for a user is refused.

This layer narrows what an agent may do on a user's behalf. It sits in front of the
ticketing system's own access rules and does not replace them.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from ticketmcp.domain.models import TOOLS, Change, Ticket
from ticketmcp.domain.risk import MAX_APPROVERS, RiskRules

# A Slack member id: U or W, then upper-case letters and digits.
_SLACK_MEMBER = re.compile(r"[UW][A-Z0-9]{2,20}")


class ScopeConfigError(ValueError):
    """The scope file is malformed or names an unknown tool."""


@dataclass(frozen=True, slots=True)
class UserScope:
    """What one user may do."""

    tools: frozenset[str]
    assignment_groups: frozenset[str]
    may_add_work_notes: bool
    may_set_states: frozenset[str]
    # The `sub` claim this user's access tokens carry, in remote mode. A user without
    # one cannot be reached over HTTP at all.
    subject: str | None = None
    # This user's ServiceNow account (its user name or email, whichever field the
    # instance matches), when the server calls ServiceNow as each person.
    servicenow_user: str | None = None
    # May approve changes on the approval page, signed in with this user's subject, or
    # in Slack as this user's Slack member id.
    may_approve: bool = False
    slack_user: str | None = None
    # A program, not a person: it signs in with its own credentials (client
    # credentials). It can never approve, and nothing it proposes is approved unseen.
    service: bool = False
    # Ask this operator on their own device (CIBA), and the login hint their identity
    # provider knows them by, when it is not their issuer and subject.
    push_approvals: bool = False
    push_login_hint: str | None = None


@dataclass(frozen=True, slots=True)
class Limits:
    """Rate and lifetime limits."""

    calls_per_minute: int = 60  # per user
    # By all users together: what the ticketing system, or its shared account, can take.
    all_users_calls_per_minute: int = 600
    pending_change_minutes: int = 10
    approval_token_minutes: int = 5
    search_cursor_minutes: int = 10


@dataclass(frozen=True, slots=True)
class ScopePolicy:
    """Every user's scope. Each check returns ``None`` when allowed, else the reason."""

    users: Mapping[str, UserScope]
    limits: Limits = Limits()
    approvals: RiskRules = field(default_factory=RiskRules)

    def is_service(self, user: str) -> bool:
        scope = self.users.get(user)
        return scope is not None and scope.service

    def user_for_slack(self, member: str) -> str | None:
        """The user whose `slack_user` is this Slack member id, if any."""
        for name, scope in self.users.items():
            if scope.slack_user is not None and scope.slack_user == member:
                return name
        return None

    def user_for_subject(self, subject: str) -> str | None:
        """The user whose `subject` is this token's `sub`, if any. Never a name match:
        a token whose `sub` happens to be "alice" is not alice."""
        for name, scope in self.users.items():
            if scope.subject is not None and scope.subject == subject:
                return name
        return None

    def check_tool(self, user: str, tool: str) -> str | None:
        """May this user call this tool at all?"""
        scope = self.users.get(user)
        if scope is None:
            return f"user '{user}' has no scope"
        if tool not in scope.tools:
            return f"tool '{tool}' is not in the scope of user '{user}'"
        return None

    def groups(self, user: str) -> tuple[str, ...]:
        """The assignment groups this user may read, for the backend to filter on."""
        scope = self.users.get(user)
        return tuple(sorted(scope.assignment_groups)) if scope else ()

    def check_ticket(self, user: str, ticket: Ticket) -> str | None:
        """May this user see this ticket?"""
        scope = self.users.get(user)
        if scope is None:
            return f"user '{user}' has no scope"
        if ticket.assignment_group not in scope.assignment_groups:
            return (
                f"ticket {ticket.number} belongs to group '{ticket.assignment_group}', "
                f"outside the scope of user '{user}'"
            )
        return None

    def check_change(self, user: str, change: Change, ticket: Ticket | None = None) -> str | None:
        """May this user request this change? The scope file's rules do not depend on the
        ticket, so ``ticket`` is not read."""
        scope = self.users.get(user)
        if scope is None:
            return f"user '{user}' has no scope"
        if change.work_note is not None and not scope.may_add_work_notes:
            return f"user '{user}' may not add work notes"
        if change.state is not None and change.state not in scope.may_set_states:
            return f"user '{user}' may not set state '{change.state}'"
        return None


def unfit(
    policy: ScopePolicy,
    *,
    states: frozenset[str] | None,
    settable_states: frozenset[str] | None,
    priorities: frozenset[str] | None,
    group_format: re.Pattern[str] | None,
    bad_groups: Mapping[str, str] | None = None,
    any_case: bool = False,
) -> list[str]:
    """What the scope file names that the ticketing system does not have, one line each.

    ``None`` means each site defines its own, so there is nothing to check against. A
    misspelled state or priority in a risk rule would otherwise never match, and the
    changes it was written for would need one approval. ``bad_groups`` maps a group to
    why the live system cannot use it, and ``any_case`` says it matches state names
    whatever their case.
    """
    problems = []
    for name, scope in sorted(policy.users.items()):
        if group_format is not None:
            groups = sorted(g for g in scope.assignment_groups if not group_format.fullmatch(g))
            if groups:
                problems.append(f"users.{name}.assignment_groups: not project keys: {groups}")
        for group in sorted(g for g in scope.assignment_groups if g in (bad_groups or {})):
            why = (bad_groups or {})[group]
            problems.append(f"users.{name}.assignment_groups: {group!r} {why}")
        if settable_states is not None:
            fold = str.casefold if any_case else str
            have = {fold(state) for state in settable_states}
            other = sorted(s for s in scope.may_set_states if fold(s) not in have)
            if other:
                allowed = ", ".join(sorted(settable_states))
                problems.append(f"users.{name}.may_set_states: {other} (use {allowed})")
    rules = policy.approvals
    for label, values, known in (
        ("high_risk_states", rules.high_risk_states, states),
        ("high_risk_priorities", rules.high_risk_priorities, priorities),
        ("low_risk_priorities", rules.low_risk_priorities, priorities),
    ):
        if known is None:
            continue
        other = sorted(value for value in values if value.casefold() not in known)
        if other:
            problems.append(f"approvals.{label}: {other} (there are {', '.join(sorted(known))})")
    return problems


def parse_policy(raw: Mapping[str, Any]) -> ScopePolicy:
    """Build a policy from parsed TOML.

    Raises:
        ScopeConfigError: on an unknown tool, a wrong type, or a non-positive limit.
    """
    users: dict[str, UserScope] = {}
    for name, section in dict(raw.get("users", {})).items():
        if not isinstance(section, Mapping):
            raise ScopeConfigError(f"users.{name} must be a table")
        tools = section.get("tools", [])
        groups = section.get("assignment_groups", [])
        states = section.get("may_set_states", [])
        for label, value in (
            ("tools", tools),
            ("assignment_groups", groups),
            ("may_set_states", states),
        ):
            if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
                raise ScopeConfigError(f"users.{name}.{label} must be a list of strings")
        # "^" separates conditions in a ServiceNow query, and group names go into one.
        if any(not group or "^" in group for group in groups):
            raise ScopeConfigError(f"users.{name}.assignment_groups has an invalid group name")
        unknown = sorted(set(tools) - set(TOOLS))
        if unknown:
            raise ScopeConfigError(f"users.{name}.tools names unknown tools: {unknown}")
        notes = section.get("may_add_work_notes", False)
        if not isinstance(notes, bool):
            raise ScopeConfigError(f"users.{name}.may_add_work_notes must be true or false")
        subject = section.get("subject")
        if subject is not None and (not isinstance(subject, str) or not subject.strip()):
            raise ScopeConfigError(f"users.{name}.subject must be a non-empty string")
        if subject is not None and any(other.subject == subject for other in users.values()):
            raise ScopeConfigError(f"users.{name}.subject is already another user's subject")
        servicenow_user = section.get("servicenow_user")
        if servicenow_user is not None and (
            not isinstance(servicenow_user, str)
            or not servicenow_user.strip()
            or not servicenow_user.isprintable()
        ):
            raise ScopeConfigError(f"users.{name}.servicenow_user must be a non-empty string")
        if servicenow_user is not None and any(
            other.servicenow_user == servicenow_user for other in users.values()
        ):
            raise ScopeConfigError(
                f"users.{name}.servicenow_user is already another user's ServiceNow account"
            )
        may_approve = section.get("may_approve", False)
        if not isinstance(may_approve, bool):
            raise ScopeConfigError(f"users.{name}.may_approve must be true or false")
        slack_user = section.get("slack_user")
        if slack_user is not None and (
            not isinstance(slack_user, str) or not _SLACK_MEMBER.fullmatch(slack_user)
        ):
            raise ScopeConfigError(
                f"users.{name}.slack_user must be a Slack member id, such as U0123ABCD"
            )
        if slack_user is not None and any(o.slack_user == slack_user for o in users.values()):
            raise ScopeConfigError(f"users.{name}.slack_user is already another user's")
        service = section.get("service", False)
        if not isinstance(service, bool):
            raise ScopeConfigError(f"users.{name}.service must be true or false")
        if service and (may_approve or slack_user is not None):
            raise ScopeConfigError(
                f"users.{name} is a service, which approves nothing: remove may_approve "
                "and slack_user"
            )
        push = section.get("push_approvals", False)
        if not isinstance(push, bool):
            raise ScopeConfigError(f"users.{name}.push_approvals must be true or false")
        if push and (not may_approve or subject is None):
            raise ScopeConfigError(f"users.{name}.push_approvals needs may_approve and a subject")
        hint = section.get("push_login_hint")
        if hint is not None and (
            not isinstance(hint, str) or not hint.strip() or not hint.isprintable() or not push
        ):
            raise ScopeConfigError(
                f"users.{name}.push_login_hint must be a non-empty string, with push_approvals"
            )
        users[name] = UserScope(
            frozenset(tools),
            frozenset(groups),
            notes,
            frozenset(states),
            subject,
            servicenow_user,
            may_approve,
            slack_user,
            service,
            push,
            hint,
        )
    limits_raw = dict(raw.get("limits", {}))
    for key, value in limits_raw.items():
        if (
            key not in Limits.__dataclass_fields__
            or isinstance(value, bool)
            or not isinstance(value, int)
        ):
            raise ScopeConfigError(f"limits.{key} is not a known whole-number limit")
        if value <= 0:
            raise ScopeConfigError(f"limits.{key} must be positive")
    return ScopePolicy(
        users=users, limits=Limits(**limits_raw), approvals=_risk_rules(raw.get("approvals", {}))
    )


def _risk_rules(section: Any) -> RiskRules:
    """The ``[approvals]`` section: which changes are high or low risk."""
    if not isinstance(section, Mapping):
        raise ScopeConfigError("approvals must be a table")
    lists = ("high_risk_states", "high_risk_priorities", "low_risk_priorities")
    unknown = sorted(set(section) - {*lists, "high_risk_approvers"})
    if unknown:
        raise ScopeConfigError(f"approvals has unknown keys: {unknown}")
    values: dict[str, Any] = {}
    for key in lists:
        value = section.get(key, [])
        if not isinstance(value, list) or not all(
            isinstance(item, str) and item.strip() for item in value
        ):
            raise ScopeConfigError(f"approvals.{key} must be a list of non-empty strings")
        values[key] = tuple(value)
    approvers = section.get("high_risk_approvers", 2)
    if (
        isinstance(approvers, bool)
        or not isinstance(approvers, int)
        or not 2 <= approvers <= MAX_APPROVERS
    ):
        raise ScopeConfigError(
            f"approvals.high_risk_approvers must be a whole number from 2 to {MAX_APPROVERS}"
        )
    overlap = {p.casefold() for p in values["high_risk_priorities"]} & {
        p.casefold() for p in values["low_risk_priorities"]
    }
    if overlap:
        raise ScopeConfigError(
            f"approvals: a priority cannot be both high and low risk: {sorted(overlap)}"
        )
    return RiskRules(**values, high_risk_approvers=approvers)
