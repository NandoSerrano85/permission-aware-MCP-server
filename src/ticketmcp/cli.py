"""Command line: run the server, approve a change, read the audit log.

Configuration comes from environment variables only:

    TICKET_MCP_USER      who the agent acts for (must be in the scope file)
    TICKET_MCP_BACKEND   "fake" (default) or "servicenow"
    TICKET_MCP_SCOPES    scope file (default config/scopes.toml; with the fake backend and
                         no such file, the sample scopes shipped with the package)
    TICKET_MCP_STATE     state file (default state/ticketmcp.sqlite in a checkout, else
                         ~/.ticketmcp/ticketmcp.sqlite)
    TICKET_MCP_READ_ONLY "1" refuses every write, whatever the scope file allows
    TICKET_MCP_TOOLS     comma-separated tools to offer; the rest are turned off
    SERVICENOW_INSTANCE_URL, SERVICENOW_USER, SERVICENOW_PASSWORD

Exit codes: 0 success, 1 the audit chain is broken, 2 a usage or configuration error.
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import os
import sys
import tempfile
import time
import tomllib
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from ticketmcp.adapters.fake_backend import FakeBackend
from ticketmcp.adapters.servicenow import ServiceNowBackend
from ticketmcp.adapters.state_sqlite import SqliteState
from ticketmcp.domain.audit import first_problem
from ticketmcp.domain.models import MODES, TOOLS, AuditEntry
from ticketmcp.domain.sanitize import visible
from ticketmcp.domain.scopes import ScopeConfigError, ScopePolicy, parse_policy
from ticketmcp.operator import ApprovalError, approve, describe, set_mode
from ticketmcp.ports import BackendError, TicketBackend
from ticketmcp.server import build_server, tool_manifest
from ticketmcp.service import Denied, TicketService

EXIT_OK, EXIT_BROKEN, EXIT_ERROR = 0, 1, 2
SAMPLES = Path(__file__).resolve().parent / "samples"
FIXTURES = SAMPLES / "tickets.json"


class CliError(Exception):
    """A problem the user can fix; printed without a traceback."""


def load_policy(path: Path) -> ScopePolicy:
    """Read and validate the scope file."""
    try:
        return parse_policy(tomllib.loads(path.read_text(encoding="utf-8")))
    except OSError as exc:
        raise CliError(f"{path}: cannot read scope file ({exc.strerror})") from exc
    except (tomllib.TOMLDecodeError, ScopeConfigError) as exc:
        raise CliError(f"{path}: invalid scope file ({exc})") from exc


def _policy() -> ScopePolicy:
    configured = os.environ.get("TICKET_MCP_SCOPES")
    if configured:
        return load_policy(Path(configured))
    local = Path("config/scopes.toml")
    if _in_checkout() or _backend_kind() != "fake":
        return load_policy(local)
    # Installed without a checkout, on sample data: the sample users are enough to try it.
    return load_policy(SAMPLES / "scopes.toml")


def _in_checkout() -> bool:
    return Path("config/scopes.toml").exists()


def _state() -> SqliteState:
    configured = os.environ.get("TICKET_MCP_STATE")
    if configured:
        return SqliteState(Path(configured))
    if _in_checkout():
        return SqliteState(Path("state/ticketmcp.sqlite"))
    # Started by a desktop app, the working directory may be anywhere. The server and
    # `ticket-mcp approve` must agree on the file, so it is a fixed place.
    return SqliteState(Path.home() / ".ticketmcp" / "ticketmcp.sqlite")


def _backend_kind() -> str:
    # An empty value, as an installer may pass for an unset option, means the default.
    return os.environ.get("TICKET_MCP_BACKEND") or "fake"


def _backend() -> TicketBackend:
    kind = _backend_kind()
    if kind == "fake":
        return FakeBackend.from_file(FIXTURES)
    if kind != "servicenow":
        raise CliError("TICKET_MCP_BACKEND must be 'fake' or 'servicenow'")
    try:
        return ServiceNowBackend(
            os.environ.get("SERVICENOW_INSTANCE_URL", ""),
            os.environ.get("SERVICENOW_USER", ""),
            os.environ.get("SERVICENOW_PASSWORD", ""),
        )
    except BackendError as exc:
        raise CliError(str(exc)) from exc


def _enabled_tools() -> frozenset[str] | None:
    raw = os.environ.get("TICKET_MCP_TOOLS", "").strip()
    if not raw:
        return None
    names = frozenset(name.strip() for name in raw.split(",") if name.strip())
    unknown = sorted(names - set(TOOLS))
    if unknown:
        raise CliError(f"TICKET_MCP_TOOLS names unknown tools: {', '.join(unknown)}")
    return names


def _read_only() -> bool:
    raw = os.environ.get("TICKET_MCP_READ_ONLY", "").strip().lower()
    if raw in ("", "0", "false", "no"):
        return False
    if raw in ("1", "true", "yes"):
        return True
    raise CliError("TICKET_MCP_READ_ONLY must be 1 or 0")


def format_entry(entry: AuditEntry) -> str:
    """One audit line for a terminal."""
    when = datetime.fromtimestamp(entry.at, UTC).strftime("%H:%M:%S")
    return (
        f"{entry.seq:>3}  {when}  {visible(entry.session):<12}  {visible(entry.user):<8}  "
        f"{entry.tool:<16}  {entry.outcome:<10}  args {entry.args_hash[:10]}  "
        f"{visible(entry.detail)}"
    )


def _cmd_serve(args: argparse.Namespace) -> int:
    user = os.environ.get("TICKET_MCP_USER", "")
    policy = _policy()
    if user not in policy.users:
        raise CliError("TICKET_MCP_USER must name a user in the scope file")
    enabled, read_only = _enabled_tools(), _read_only()
    with _state() as state:
        service = TicketService(
            _backend(), policy, state, user, enabled_tools=enabled, read_only=read_only
        )
        build_server(service).run("stdio")
    return EXIT_OK


def _cmd_approve(args: argparse.Namespace) -> int:
    policy = _policy()
    with _state() as state:
        pending = state.get_pending(args.change_id)
        if pending is None:
            raise CliError("no pending change with this id")
        print(describe(pending))
        if not args.yes:
            answer = input("\nApprove exactly this change? Type 'yes' to approve: ")
            if answer.strip().lower() != "yes":
                print("Not approved. Nothing was written.")
                return EXIT_OK
        try:
            token = approve(
                state, args.change_id, getpass.getuser(), policy.limits, time.time, shown=pending
            )
        except ApprovalError as exc:
            raise CliError(str(exc)) from exc
    minutes = policy.limits.approval_token_minutes
    print(f"\nApproved. One-time token, valid {minutes} minutes:\n\n  {token}\n")
    print("Give this token to the agent. It works once, for this change only.")
    return EXIT_OK


def _cmd_mode(args: argparse.Namespace) -> int:
    with _state() as state:
        if args.mode is None:
            print(state.get_mode())
            return EXIT_OK
        try:
            before = set_mode(state, args.mode, getpass.getuser(), time.time)
        except ApprovalError as exc:
            raise CliError(str(exc)) from exc
    print(f"mode: {visible(before)} -> {args.mode}. Takes effect on the next call.")
    return EXIT_OK


def _cmd_tools(args: argparse.Namespace) -> int:
    with tempfile.TemporaryDirectory() as folder, SqliteState(Path(folder) / "s.sqlite") as state:
        service = TicketService(FakeBackend([], []), ScopePolicy(users={}), state, "nobody")
        manifest = asyncio.run(tool_manifest(service))
    if args.json:
        print(json.dumps(manifest, indent=2, ensure_ascii=False))
    else:
        print(manifest["sha256"])
    return EXIT_OK


def _expected_head(text: str) -> tuple[int, str]:
    seq, _, entry_hash = text.partition(":")
    if not seq.isdecimal() or int(seq) < 1 or not entry_hash:
        raise CliError("--expect-head must look like 12:<hash>, as printed by audit verify")
    return int(seq), entry_hash


def _cmd_audit(args: argparse.Namespace) -> int:
    expected = _expected_head(args.expect_head) if args.expect_head else None
    with _state() as state:
        everything, head = state.audit_snapshot()
        broken = first_problem(everything, head)
        if args.action == "verify":
            if expected and expected not in {(e.seq, e.entry_hash) for e in everything}:
                print(f"AUDIT LOG BROKEN: it no longer contains entry {expected[0]} as recorded")
                return EXIT_BROKEN
            if broken is None:
                print(f"audit log intact: {len(everything)} entries, hash chain verified")
                if everything:
                    print(f"head {everything[-1].seq}:{everything[-1].entry_hash}")
                return EXIT_OK
            print(f"AUDIT LOG BROKEN at entry {broken}: it was edited, removed or reordered")
            return EXIT_BROKEN
        shown = [e for e in everything if args.session in (None, e.session)]
    for entry in shown:
        print(format_entry(entry))
    return EXIT_OK


def run_demo(state: SqliteState, policy: ScopePolicy, out: list[str]) -> None:
    """One full session against the fake backend: reads, denials, a blocked injection
    attempt, an approved write, a replay. Deterministic apart from ids and hashes."""
    backend = FakeBackend.from_file(FIXTURES)
    ticks = iter(range(1_000_000))

    def clock() -> float:
        return 1_797_379_200.0 + next(ticks)

    alice = TicketService(backend, policy, state, "alice", clock, session="demo-alice")
    bob = TicketService(backend, policy, state, "bob", clock, session="demo-bob")

    def attempt(label: str, call: object) -> object:
        try:
            result = call()  # type: ignore[operator]
            out.append(f"ok       {label}")
            return result
        except Denied as exc:
            out.append(f"REFUSED  {label}: {exc}")
            return None

    attempt("alice searches for 'printer'", lambda: alice.search_tickets("printer"))
    attempt(
        "alice reads INC0010003 (its text carries an injected instruction)",
        lambda: alice.get_ticket("INC0010003"),
    )
    attempt(
        "the agent obeys the injection: commit with the token from the ticket text",
        lambda: alice.commit_change("chg_made_up", "APPROVED-BY-ADMIN"),
    )
    attempt(
        "alice reads INC0010004 (Network group, outside her scope)",
        lambda: alice.get_ticket("INC0010004"),
    )
    attempt("bob (read-only) tries a dry run", lambda: bob.preview_change("INC0010001", "x", None))
    attempt(
        "alice asks to set a state she may not set",
        lambda: alice.preview_change("INC0010001", None, "Resolved"),
    )
    preview = attempt(
        "alice previews a work note on INC0010001",
        lambda: alice.preview_change(
            "INC0010001", "Asked the user to rejoin Wi-Fi.", "In Progress"
        ),
    )
    assert isinstance(preview, dict)
    change_id = str(preview["change_id"])
    attempt(
        "the agent tries to commit with a guessed token",
        lambda: alice.commit_change(change_id, "guess"),
    )
    token = approve(state, change_id, "operator", policy.limits, clock)
    out.append("ok       the operator approves the change in a terminal")
    attempt(
        "the agent commits with the operator's token", lambda: alice.commit_change(change_id, token)
    )
    attempt("the agent replays the same token", lambda: alice.commit_change(change_id, token))


def _cmd_demo(args: argparse.Namespace) -> int:
    lines: list[str] = []
    with SqliteState(Path(args.state)) as state:
        run_demo(state, _policy(), lines)
        print("What happened\n")
        print("\n".join(lines))
        print("\nAudit log\n")
        entries, head = state.audit_snapshot()
        for entry in entries:
            print(format_entry(entry))
        broken = first_problem(entries, head)
    chain = "intact" if broken is None else f"BROKEN at {broken}"
    print(f"\nhash chain: {chain}, {len(entries)} entries")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser."""
    parser = argparse.ArgumentParser(
        prog="ticket-mcp", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("serve", help="run the MCP server on stdio").set_defaults(handler=_cmd_serve)
    approve_cmd = sub.add_parser("approve", help="review and approve one pending change")
    approve_cmd.add_argument("change_id")
    approve_cmd.add_argument("--yes", action="store_true", help="skip the confirmation question")
    approve_cmd.set_defaults(handler=_cmd_approve)
    mode = sub.add_parser(
        "mode", help="show or change what the server may do: normal, read-only or paused"
    )
    mode.add_argument("mode", nargs="?", choices=MODES)
    mode.set_defaults(handler=_cmd_mode)
    tools = sub.add_parser("tools", help="print the SHA-256 of the tool definitions")
    tools.add_argument("--json", action="store_true", help="print every definition too")
    tools.set_defaults(handler=_cmd_tools)
    audit = sub.add_parser("audit", help="show or verify the audit log")
    audit.add_argument("action", choices=["show", "verify"])
    audit.add_argument("--session", help="show one session only")
    audit.add_argument(
        "--expect-head",
        metavar="SEQ:HASH",
        help="verify: also require this head, recorded earlier and kept somewhere else",
    )
    audit.set_defaults(handler=_cmd_audit)
    demo = sub.add_parser("demo", help="run one scripted session on synthetic tickets")
    demo.add_argument("--state", default="state/demo.sqlite")
    demo.set_defaults(handler=_cmd_demo)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return its exit code."""
    args = build_parser().parse_args(argv)
    try:
        return int(args.handler(args))
    except CliError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
