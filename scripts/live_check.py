"""Read-only checks against a real ServiceNow instance. Nothing is written.

Run this yourself, with your own developer instance:

    export SERVICENOW_INSTANCE_URL=...   # never commit these
    export SERVICENOW_USER=...
    export SERVICENOW_PASSWORD=...
    make live-check

It prints counts and field names only, never ticket text, so its output is safe to
paste into an issue. It exists because the adapter was built from the Table API
reference and tested against a stand-in; this is how you find out what a live
instance really returns.
"""

from __future__ import annotations

import os
import sys
import tomllib
from pathlib import Path

from ticketmcp.adapters.servicenow import ServiceNowBackend
from ticketmcp.domain.scopes import parse_policy
from ticketmcp.ports import BackendError


def main() -> int:
    scopes = Path(os.environ.get("TICKET_MCP_SCOPES", "config/scopes.toml"))
    policy = parse_policy(tomllib.loads(scopes.read_text(encoding="utf-8")))
    groups = sorted({group for user in policy.users for group in policy.groups(user)})
    try:
        backend = ServiceNowBackend(
            os.environ.get("SERVICENOW_INSTANCE_URL", ""),
            os.environ.get("SERVICENOW_USER", ""),
            os.environ.get("SERVICENOW_PASSWORD", ""),
        )
    except BackendError as exc:
        print(f"configuration: {exc}")
        return 2
    failures = 0
    try:
        tickets = backend.search_tickets("e", 5, groups)
        print(f"search_tickets: {len(tickets)} returned")
        # ServiceNow can ignore a condition it does not understand, so check the filter held.
        outside = sum(t.assignment_group not in groups for t in tickets)
        if not tickets:
            print("  group filter: NOT CHECKED, no ticket in the groups your scope file lists")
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
            # The check after every write reads the ticket's work notes as one string of
            # entries, each under a header ending "(Work notes)". Nothing is written here:
            # if this ticket has notes, the header should be found.
            after = backend.read_back(tickets[0], "(Work notes)")
            same = after is not None and after.ticket.sys_id == tickets[0].sys_id
            print(f"read_back: {'matches the search result' if same else 'MISMATCH'}")
            failures += not same
            shown = "yes" if after is not None and after.note_found else "no"
            print(f"  work notes returned: {shown} (no is expected only if it has none)")
        articles = backend.search_knowledge("e", 5)
        print(f"search_knowledge: {len(articles)} returned")
    except BackendError as exc:
        print(f"FAILED: {exc}")
        return 1
    finally:
        backend.close()
    print("live read checks passed" if not failures else f"{failures} check(s) need attention")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
