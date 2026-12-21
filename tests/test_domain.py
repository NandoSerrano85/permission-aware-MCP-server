from __future__ import annotations

import sqlite3
from dataclasses import replace
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from ticketmcp.adapters.state_sqlite import SqliteState
from ticketmcp.domain import sanitize
from ticketmcp.domain.approvals import TOKEN_REFUSED, commit_refusal, fingerprint, hash_token
from ticketmcp.domain.audit import first_broken_link, first_problem, hash_arguments
from ticketmcp.domain.models import AuditHead, Change, PendingChange, Ticket
from ticketmcp.domain.sanitize import InvalidInput
from ticketmcp.domain.scopes import ScopeConfigError, parse_policy
from ticketmcp.operator import ApprovalError, approve, describe

POLICY = parse_policy(
    {
        "users": {
            "alice": {
                "tools": ["get_ticket", "update_ticket"],
                "assignment_groups": ["Service Desk"],
                "may_add_work_notes": True,
                "may_set_states": ["On Hold"],
            },
            "bob": {"tools": ["get_ticket"], "assignment_groups": []},
        },
        "limits": {"calls_per_minute": 5},
    }
)
TICKET = Ticket("INC0010001", "a1", "short", "long", "New", "Service Desk", "3", "1")


def test_scope_is_default_deny() -> None:
    assert POLICY.check_tool("alice", "get_ticket") is None
    assert "not in the scope" in (POLICY.check_tool("alice", "search_tickets") or "")
    for check in (
        POLICY.check_tool("mallory", "get_ticket"),
        POLICY.check_ticket("mallory", TICKET),
        POLICY.check_change("mallory", Change(work_note="x")),
    ):
        assert check == "user 'mallory' has no scope"


def test_scope_checks_group_notes_and_states() -> None:
    assert POLICY.check_ticket("alice", TICKET) is None
    assert "outside the scope" in (
        POLICY.check_ticket("alice", replace(TICKET, assignment_group="Network")) or ""
    )
    assert POLICY.check_change("alice", Change(work_note="x", state="On Hold")) is None
    assert (
        POLICY.check_change("alice", Change(state="Resolved"))
        == "user 'alice' may not set state 'Resolved'"
    )
    assert POLICY.check_change("bob", Change(work_note="x")) == "user 'bob' may not add work notes"
    assert POLICY.limits.calls_per_minute == 5
    assert POLICY.limits.approval_token_minutes == 5


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        ({"users": {"a": {"tools": ["delete_everything"]}}}, "unknown tools"),
        ({"users": {"a": {"tools": "get_ticket"}}}, "list of strings"),
        ({"users": {"a": "admin"}}, "must be a table"),
        ({"users": {"a": {"may_add_work_notes": "yes"}}}, "true or false"),
        ({"users": {"a": {"assignment_groups": ["x^ORactive=true"]}}}, "invalid group name"),
        ({"users": {"a": {"assignment_groups": [""]}}}, "invalid group name"),
        ({"limits": {"calls_per_minute": 0}}, "must be positive"),
        ({"limits": {"calls_per_minute": True}}, "not a known whole-number limit"),
        ({"limits": {"unlimited": 1}}, "not a known whole-number limit"),
    ],
)
def test_bad_scope_files_are_rejected(raw: dict[str, object], message: str) -> None:
    with pytest.raises(ScopeConfigError, match=message):
        parse_policy(raw)


def _pending(**overrides: object) -> PendingChange:
    change = Change(work_note="note")
    base = PendingChange(
        change_id="chg_1",
        user="alice",
        ticket_number="INC0010001",
        ticket_sys_id="a1",
        ticket_version="1",
        change=change,
        fingerprint=fingerprint("alice", "INC0010001", "1", change),
        created_at=0.0,
        expires_at=600.0,
        token_hash=hash_token("good", fingerprint("alice", "INC0010001", "1", change)),
        token_expires_at=300.0,
        approved_by="operator",
    )
    return replace(base, **overrides)  # type: ignore[arg-type]


def test_commit_proceeds_only_with_the_right_live_unused_token() -> None:
    assert commit_refusal(_pending(), "alice", "good", 100.0) is None


@pytest.mark.parametrize(
    ("pending", "user", "token", "now", "message", "detail"),
    [
        (None, "alice", "good", 100.0, "unknown change id", "no pending change"),
        (_pending(), "bob", "good", 100.0, "unknown change id", "belongs to 'alice'"),
        (_pending(), "alice", "good", 600.0, "expired", "pending change expired"),
        (_pending(used_at=50.0), "alice", "good", 100.0, TOKEN_REFUSED, "token replay"),
        (
            _pending(token_hash=None),
            "alice",
            "good",
            100.0,
            TOKEN_REFUSED,
            "no operator has approved",
        ),
        (_pending(), "alice", "good", 300.0, TOKEN_REFUSED, "approval token expired"),
        (_pending(), "alice", "bad", 100.0, TOKEN_REFUSED, "does not match"),
        (_pending(), "alice", "", 100.0, TOKEN_REFUSED, "does not match"),
    ],
)
def test_commit_refusals(
    pending: PendingChange | None, user: str, token: str, now: float, message: str, detail: str
) -> None:
    refusal = commit_refusal(pending, user, token, now)
    assert refusal is not None
    assert message in refusal[0]
    assert detail in refusal[1]


def test_token_failures_share_one_message_so_the_caller_learns_nothing() -> None:
    cases = [_pending(used_at=1.0), _pending(token_hash=None), _pending()]
    messages = {commit_refusal(p, "alice", "bad", 100.0)[0] for p in cases}  # type: ignore[index]
    assert messages == {TOKEN_REFUSED}


@given(st.text(max_size=20), st.text(max_size=20))
def test_fingerprint_changes_with_any_part_of_the_change(note_a: str, note_b: str) -> None:
    same = fingerprint("alice", "INC1", "1", Change(work_note=note_a))
    assert same == fingerprint("alice", "INC1", "1", Change(work_note=note_a))
    other = fingerprint("alice", "INC1", "1", Change(work_note=note_b))
    assert (same == other) == (note_a == note_b)
    assert same != fingerprint("alice", "INC1", "2", Change(work_note=note_a))
    assert same != fingerprint("bob", "INC1", "1", Change(work_note=note_a))
    assert same != fingerprint("alice", "INC2", "1", Change(work_note=note_a))
    assert same != fingerprint("alice", "INC1", "1", Change(work_note=note_a, state="On Hold"))


def test_sanitize_accepts_ordinary_input() -> None:
    assert sanitize.search_term("  printer jam ") == "printer jam"
    assert sanitize.ticket_number(" inc0010001 ") == "INC0010001"
    assert sanitize.work_note(" Rebooted. ") == "Rebooted."
    assert sanitize.limit(20) == 20


@pytest.mark.parametrize(
    "text", ["", "   ", "a^ORactive=true", "line\nbreak", "nul\x00", "x" * 101, "lone \ud800"]
)
def test_search_term_rejects_query_separators_and_junk(text: str) -> None:
    with pytest.raises(InvalidInput):
        sanitize.search_term(text)


@given(st.text(max_size=120))
def test_an_accepted_search_term_never_holds_a_query_separator(text: str) -> None:
    try:
        term = sanitize.search_term(text)
    except InvalidInput:
        return
    assert "^" not in term
    assert "\n" not in term
    assert 0 < len(term) <= 100


@pytest.mark.parametrize("number", ["", "INC1", "../../etc/passwd", "INC0010001; DROP", "1234567"])
def test_ticket_number_rejects_everything_but_a_ticket_number(number: str) -> None:
    with pytest.raises(InvalidInput):
        sanitize.ticket_number(number)


def test_work_note_and_limit_bounds() -> None:
    for bad in ("", " ", "x" * 2001, "bell\x07"):
        with pytest.raises(InvalidInput):
            sanitize.work_note(bad)
    for bad_limit in (0, 21, True):
        with pytest.raises(InvalidInput):
            sanitize.limit(bad_limit)


@pytest.mark.parametrize(
    "hidden",
    ["\r", "\x1b[2K", "\x9b2K", "\u202e", "\u200b", "\u2066", "\u2028", "\ufeff", "\U000e0041"],
)
def test_work_note_refuses_text_that_could_look_different_to_the_operator(hidden: str) -> None:
    with pytest.raises(InvalidInput, match="control or invisible"):
        sanitize.work_note(f"before{hidden}after")


def test_work_note_keeps_ordinary_text() -> None:
    for note in (
        "two\nlines\tand a tab",
        "café, 日本語, \u0645\u06cc\u200c\u062e",
        "ok \U0001f469\u200d\U0001f4bb",
    ):
        assert sanitize.work_note(note) == note
    assert sanitize.work_note("from\r\nWindows") == "from\nWindows"


def test_state_name_is_short_and_printable() -> None:
    assert sanitize.state_name("On Hold") == "On Hold"
    for bad in ("", "x" * 41, "On Hold\r", "a\nb"):
        with pytest.raises(InvalidInput):
            sanitize.state_name(bad)


def test_clean_text_strips_control_characters_and_truncates() -> None:
    assert sanitize.clean_text("a\x00b\x1bc\n") == "abc\n"
    assert sanitize.clean_text("a\r\nb\rc\x9bd") == "a\nb\ncd"
    assert sanitize.clean_text("x" * 5000).endswith(" [truncated]")
    assert len(sanitize.clean_text("x" * 5000)) == 2000 + len(" [truncated]")


def test_argument_hash_is_stable_and_order_independent() -> None:
    assert hash_arguments({"a": 1, "b": "x"}) == hash_arguments({"b": "x", "a": 1})
    assert hash_arguments({"a": 1}) != hash_arguments({"a": 2})


# --- the state store: audit chain and single-use approvals ------------------------


def _state(tmp_path: Path) -> SqliteState:
    return SqliteState(tmp_path / "nested" / "state.sqlite")


def test_audit_chain_verifies_and_filters_by_session(tmp_path: Path) -> None:
    with _state(tmp_path) as state:
        for index in range(4):
            state.append_audit(
                float(index), f"s{index % 2}", "alice", "get_ticket", "h", "allowed", "d"
            )
        entries = state.audit_entries()
        assert [e.seq for e in entries] == [1, 2, 3, 4]
        assert entries[0].prev_hash == "0" * 64
        assert entries[1].prev_hash == entries[0].entry_hash
        assert first_broken_link(entries) is None
        assert [e.seq for e in state.audit_entries("s1")] == [2, 4]


@pytest.mark.parametrize(
    "tamper",
    [
        "UPDATE audit SET outcome = 'allowed' WHERE seq = 2",
        "UPDATE audit SET detail = 'nothing to see' WHERE seq = 2",
        "UPDATE audit SET user = 'someone else' WHERE seq = 2",
        "DELETE FROM audit WHERE seq = 2",
    ],
)
def test_editing_or_deleting_an_audit_line_is_detected(tmp_path: Path, tamper: str) -> None:
    path = tmp_path / "state.sqlite"
    with SqliteState(path) as state:
        for index, outcome in enumerate(["allowed", "denied", "allowed"]):
            state.append_audit(float(index), "s", "alice", "get_ticket", "h", outcome, "d")
    connection = sqlite3.connect(path)
    connection.execute(tamper)
    connection.commit()
    connection.close()
    with SqliteState(path) as state:
        assert first_broken_link(state.audit_entries()) in (2, 3)


def _three_entries(path: Path) -> None:
    with SqliteState(path) as state:
        for index in range(3):
            state.append_audit(float(index), "s", "alice", "get_ticket", "h", "allowed", "d")


def _execute(path: Path, *statements: str) -> None:
    connection = sqlite3.connect(path)
    for statement in statements:
        connection.execute(statement)
    connection.commit()
    connection.close()


@pytest.mark.parametrize(("tamper", "seq"), [("seq = 3", 3), ("seq > 1", 2), ("1", 1)])
def test_deleting_the_newest_lines_is_detected(tmp_path: Path, tamper: str, seq: int) -> None:
    path = tmp_path / "state.sqlite"
    _three_entries(path)
    _execute(path, f"DELETE FROM audit WHERE {tamper}")  # noqa: S608
    with SqliteState(path) as state:
        assert first_broken_link(state.audit_entries()) is None, "the chain alone misses it"
        assert first_problem(*state.audit_snapshot()) == seq
        state.append_audit(9.0, "s", "alice", "get_ticket", "h", "allowed", "d")
        assert first_problem(*state.audit_snapshot()) is not None, "a later entry cannot cover it"


def test_a_missing_head_is_reported_and_stops_new_entries(tmp_path: Path) -> None:
    path = tmp_path / "state.sqlite"
    _three_entries(path)
    _execute(path, "DELETE FROM audit_head")
    with SqliteState(path) as state:
        assert first_problem(*state.audit_snapshot()) == 4
        with pytest.raises(sqlite3.IntegrityError, match="head is missing"):
            state.append_audit(9.0, "s", "alice", "get_ticket", "h", "allowed", "d")


def test_a_file_from_before_the_head_existed_is_upgraded_once(tmp_path: Path) -> None:
    path = tmp_path / "state.sqlite"
    _three_entries(path)
    _execute(path, "DROP TABLE audit_head", "PRAGMA user_version = 0")
    with SqliteState(path) as state:
        entries, head = state.audit_snapshot()
        assert head == AuditHead(3, entries[-1].entry_hash)
        state.append_audit(9.0, "s", "alice", "get_ticket", "h", "allowed", "d")
        assert first_problem(*state.audit_snapshot()) is None


def test_two_connections_share_one_chain(tmp_path: Path) -> None:
    # The server and the operator's approve command are separate processes on one file.
    path = tmp_path / "state.sqlite"
    with SqliteState(path) as server, SqliteState(path) as operator:
        server.append_audit(1.0, "s", "alice", "update_ticket", "h", "previewed", "d")
        operator.append_audit(2.0, "operator", "op", "approve", "h", "approved", "d")
        server.append_audit(3.0, "s", "alice", "update_ticket", "h", "committed", "d")
        assert first_broken_link(operator.audit_entries()) is None
        assert len(server.audit_entries()) == 3


def test_pending_change_round_trip_and_single_use(tmp_path: Path) -> None:
    with _state(tmp_path) as state:
        pending = _pending(token_hash=None, token_expires_at=None, approved_by=None)
        state.add_pending(pending)
        assert state.get_pending("chg_1") == pending
        assert state.get_pending("chg_missing") is None
        assert state.approve("chg_1", "hash", 300.0, "operator") is True
        assert state.approve("chg_1", "other", 300.0, "operator") is False, (
            "cannot be approved twice"
        )
        assert state.approve("chg_missing", "hash", 300.0, "operator") is False
        assert state.mark_used("chg_1", 10.0) is True
        assert state.mark_used("chg_1", 11.0) is False, "an approval is claimed exactly once"
        stored = state.get_pending("chg_1")
        assert stored is not None
        assert (stored.token_hash, stored.approved_by, stored.used_at) == ("hash", "operator", 10.0)


def test_operator_approval_mints_a_token_and_audits_it(tmp_path: Path) -> None:
    with _state(tmp_path) as state:
        pending = _pending(token_hash=None, token_expires_at=None, approved_by=None)
        state.add_pending(pending)
        assert "Add note    note" in describe(pending)
        assert "Set state   On Hold" in describe(replace(pending, change=Change(state="On Hold")))
        token = approve(state, "chg_1", "operator", POLICY.limits, lambda: 100.0)
        stored = state.get_pending("chg_1")
        assert stored is not None
        assert stored.token_hash == hash_token(token, stored.fingerprint)
        assert token not in str(stored), "only the hash is stored"
        assert stored.token_expires_at == 100.0 + 5 * 60
        assert [(e.tool, e.outcome) for e in state.audit_entries()] == [("approve", "approved")]
        with pytest.raises(ApprovalError, match="already approved"):
            approve(state, "chg_1", "operator", POLICY.limits, lambda: 101.0)
        with pytest.raises(ApprovalError, match="no pending change"):
            approve(state, "chg_x", "operator", POLICY.limits, lambda: 101.0)
        state.add_pending(replace(pending, change_id="chg_2"))
        with pytest.raises(ApprovalError, match="expired"):
            approve(state, "chg_2", "operator", POLICY.limits, lambda: 600.0)
