"""Read-only checks against a real ticketing system. Nothing is written.

Run this yourself, with your own developer instance or a test project:

    export TICKET_MCP_BACKEND=...   # servicenow (the default), jira or zendesk
    export ...                      # that system's settings; never commit them
    export LIVE_CHECK_WORD=...      # a word in the title of a ticket in scope
    make live-check

It prints counts, field names and the state names of your scope file, never ticket
text. For Jira it also prints the names of transitions and fields that would stop a
change. A configuration problem is reported with the user, group and project names in
your scope file. It exists because the adapters were built from the vendors' references and
tested against stand-ins; this is how you find out what a live system really returns.
"""

from __future__ import annotations

import os
import sys
import tomllib
from collections.abc import Mapping
from pathlib import Path

import httpx

from ticketmcp import cli
from ticketmcp.domain.models import Change, Ticket
from ticketmcp.domain.scopes import ScopePolicy, parse_policy
from ticketmcp.ports import BackendError, ChangeRefusedError, TicketBackend

# A ServiceNow read returns work notes as one string of entries under this header.
SERVICENOW_NOTES = "(Work notes)"


def _check_states(backend: TicketBackend, policy: ScopePolicy, ticket: Ticket) -> int:
    """Which of the states the scope file allows this ticket could take now. Returns how
    many could not be asked about."""
    failures = 0
    for state in sorted(
        {state for scope in policy.users.values() for state in scope.may_set_states}
    ):
        try:
            backend.check_change(ticket, Change(work_note=None, state=state))
        except ChangeRefusedError as exc:
            print(f"  to {state!r}: {exc}")
        except BackendError as exc:
            print(f"  to {state!r}: FAILED, {exc}")
            failures += 1
        else:
            print(f"  to {state!r}: possible")
    return failures


def _check(backend: TicketBackend, policy: ScopePolicy, kind: str, word: str) -> int:
    groups = sorted({group for user in policy.users for group in policy.groups(user)})
    failures = 0
    tickets = backend.search_tickets(word, 5, groups)
    print(f"search_tickets: {len(tickets)} returned")
    # A system can ignore a condition it does not understand, so check the filter held.
    outside = sum(t.assignment_group not in groups for t in tickets)
    if not tickets:
        print("  group filter: NOT CHECKED, nothing found; set LIVE_CHECK_WORD to a word")
        print("  in the title of a ticket in one of your scope file's groups")
    else:
        print(f"  group filter: {outside} of {len(tickets)} outside the scope file's groups")
    failures += not tickets or outside > 0
    for field in ("number", "sys_id", "state", "assignment_group", "version"):
        filled = sum(bool(getattr(t, field)) for t in tickets)
        print(f"  {field}: filled in {filled} of {len(tickets)}")
        failures += tickets != [] and filled == 0
    if tickets:
        again = backend.get_ticket(tickets[0].number)
        same = again is not None and again.sys_id == tickets[0].sys_id
        print(f"get_ticket: {'matches the search result' if same else 'MISMATCH'}")
        failures += not same
        # The check after every write reads the ticket's notes. Nothing is written here,
        # so this only shows whether the notes already on the ticket come back. Every
        # Jira and Zendesk comment holds the empty string.
        after = backend.read_back(tickets[0], SERVICENOW_NOTES if kind == "servicenow" else "")
        same = after is not None and after.ticket.sys_id == tickets[0].sys_id
        print(f"read_back: {'matches the search result' if same else 'MISMATCH'}")
        failures += not same
        shown = "yes" if after is not None and after.note_found else "no"
        print(f"  internal notes returned: {shown} (no is expected only if it has none)")
        if kind != "servicenow":
            public = "yes" if after is not None and after.exposed else "no"
            print(f"  customer-visible comments returned: {public}")
            failures += _check_states(backend, policy, tickets[0])
    articles = backend.search_knowledge(word, 5)
    print(f"search_knowledge: {len(articles)} returned")
    return failures


def main(env: Mapping[str, str] | None = None, transport: httpx.BaseTransport | None = None) -> int:
    env = os.environ if env is None else env
    kind = env.get("TICKET_MCP_BACKEND") or "servicenow"
    if kind not in ("servicenow", "jira", "zendesk"):
        print("configuration: TICKET_MCP_BACKEND must be 'servicenow', 'jira' or 'zendesk'")
        return 2
    scopes = Path(env.get("TICKET_MCP_SCOPES") or "config/scopes.toml")
    policy = parse_policy(tomllib.loads(scopes.read_text(encoding="utf-8")))
    try:
        # As the server builds it: for Jira and Zendesk this checks the scope file too.
        backend = cli._backend(
            policy, [], {**env, "TICKET_MCP_BACKEND": kind, "SERVICENOW_AUTH": "shared"}, transport
        )
    except cli.CliError as exc:
        print(f"configuration: {exc}")
        return 2
    assert not isinstance(backend, cli.PerUserServiceNow)
    try:
        failures = _check(backend, policy, kind, env.get("LIVE_CHECK_WORD") or "e")
    except BackendError as exc:
        print(f"FAILED: {exc}")
        return 1
    finally:
        backend.close()
    print("live read checks passed" if not failures else f"{failures} check(s) need attention")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
