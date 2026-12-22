"""The policy engine the service asks, and the Cedar form of the scope file.

The service asks three questions: may this user call this tool, see this ticket, and
make this change to it. ``ScopePolicy`` answers them from the scope file. The Cedar
engine (``ticketmcp.adapters.cedar``) answers them from Cedar policies: the scope file
compiled by ``compile_scopes`` below, plus any policies an operator writes, such as
rules on which state a ticket may move to from the state it is in.

The Cedar model follows the cedar-for-agents convention, tool = action:

- principal: ``User::"<name>"``, the user the agent acts for, as the scope file names it.
- tools: ``Action::"<tool>"`` on ``Server::"ticket-mcp"``.
- reading a ticket: ``Action::"read_ticket"`` on ``Ticket::"<number>"``, whose
  attributes are its number, assignment_group, state and priority, as the ticketing
  system returned them.
- changing a ticket: ``Action::"change_ticket"`` on the ticket, with the context
  ``adds_work_note`` (Bool) and, when the change sets a state, ``to_state`` (String).
  The ticket's ``state`` is the state it is in now, so a rule on a transition reads
  ``resource.state`` and ``context.to_state``.

Nothing here needs the Cedar library: the schema and the compiled policies are text.
"""

from __future__ import annotations

from typing import Protocol

from ticketmcp.domain.models import TOOLS, Change, Ticket
from ticketmcp.domain.scopes import ScopePolicy

SERVER = "ticket-mcp"
READ_TICKET = "read_ticket"
CHANGE_TICKET = "change_ticket"

# Cedar's own schema syntax. Policies are checked against it when the server starts, so a
# misspelt attribute or action is an error then, not a silent deny later.
SCHEMA = (
    """\
entity User;
entity Server;
entity Ticket = {
  "number": String,
  "assignment_group": String,
  "state": String,
  "priority": String,
};
action """
    + ", ".join(f'"{tool}"' for tool in TOOLS)
    + """ appliesTo {
  principal: [User],
  resource: [Server],
};
action "read_ticket" appliesTo {
  principal: [User],
  resource: [Ticket],
};
action "change_ticket" appliesTo {
  principal: [User],
  resource: [Ticket],
  context: {
    "adds_work_note": Bool,
    "to_state"?: String,
  },
};
"""
)


class PolicyEngine(Protocol):
    """Answers the service's three questions. Each returns ``None`` when allowed, else
    the reason, which goes to the audit log and, for a tool or a change, to the caller."""

    def check_tool(self, user: str, tool: str) -> str | None: ...

    def check_ticket(self, user: str, ticket: Ticket) -> str | None: ...

    def check_change(self, user: str, change: Change, ticket: Ticket | None = None) -> str | None:
        """``ticket`` is the ticket as it is now. An engine whose rules read the ticket
        refuses a change it is not given the ticket for."""
        ...


def cedar_string(text: str) -> str:
    """A Cedar string literal for any text: quotes, backslashes and control characters
    escaped, so a name from the scope file can never end the literal early."""
    out = ['"']
    for char in text:
        if char in ('"', "\\"):
            out.append("\\" + char)
        elif char.isprintable() and char.isascii():
            out.append(char)
        else:
            out.append(f"\\u{{{ord(char):x}}}")
    out.append('"')
    return "".join(out)


def _list(items: frozenset[str]) -> str:
    return "[" + ", ".join(cedar_string(item) for item in sorted(items)) + "]"


def compile_scopes(policy: ScopePolicy) -> str:
    """The scope file's rules as Cedar policies, which decide exactly as ``ScopePolicy``.

    One policy per user and question, each with an ``@id`` naming the user and the rule,
    so a decision's reason names the scope file's line rather than a generated number.
    A user with no tools, groups or rights gets no policy: Cedar denies by default.
    """
    blocks = [
        "// Compiled from the scope file by ticket-mcp. Change the scope file, not this text:\n"
        "// it is compiled again each time the server starts."
    ]
    for name in sorted(policy.users):
        scope = policy.users[name]
        principal = f"User::{cedar_string(name)}"
        tools = [tool for tool in TOOLS if tool in scope.tools]
        if tools:
            actions = ", ".join(f"Action::{cedar_string(tool)}" for tool in tools)
            blocks.append(
                f"@id({cedar_string(f'scope {name}: tools')})\n"
                f"permit (\n  principal == {principal},\n  action in [{actions}],\n"
                f"  resource == Server::{cedar_string(SERVER)}\n);"
            )
        if scope.assignment_groups:
            blocks.append(
                f"@id({cedar_string(f'scope {name}: assignment groups')})\n"
                f"permit (\n  principal == {principal},\n"
                f"  action == Action::{cedar_string(READ_TICKET)},\n  resource\n)\n"
                f"when {{ {_list(scope.assignment_groups)}.contains(resource.assignment_group) }};"
            )
        notes = scope.may_add_work_notes
        states = scope.may_set_states
        if notes or states:
            conditions = []
            if not notes:
                conditions.append("!context.adds_work_note")
            if states:
                # if-then-else, not ||, so that Cedar's validator can see `to_state` is
                # only read where it is present.
                conditions.append(
                    f"(if context has to_state then {_list(states)}.contains(context.to_state)"
                    " else true)"
                )
            else:
                conditions.append("!(context has to_state)")
            blocks.append(
                f"@id({cedar_string(f'scope {name}: changes')})\n"
                f"permit (\n  principal == {principal},\n"
                f"  action == Action::{cedar_string(CHANGE_TICKET)},\n  resource\n)\n"
                f"when {{ {' && '.join(conditions)} }};"
            )
    return "\n\n".join(blocks) + "\n"
