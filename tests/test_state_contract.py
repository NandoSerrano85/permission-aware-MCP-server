"""Every state store keeps the same promises: SQLite, and PostgreSQL when a test database
is given in TICKET_MCP_TEST_POSTGRES_URL (CI starts one; locally, any throwaway server).

Each PostgreSQL test runs in a schema of its own, created and dropped around it.
"""

from __future__ import annotations

import multiprocessing
import os
import secrets
import threading
import time
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from ticketmcp.adapters.fake_backend import FakeBackend
from ticketmcp.adapters.state_postgres import (
    SCHEMA_VERSION,
    AuditIntegrityError,
    PostgresState,
    StateUnavailableError,
    migrate,
)
from ticketmcp.adapters.state_sqlite import PerThreadState, SqliteState
from ticketmcp.cli import load_policy, main
from ticketmcp.domain.audit import first_problem
from ticketmcp.domain.models import Change, PendingChange, SearchCursor
from ticketmcp.operator import approve
from ticketmcp.ports import StateStore
from ticketmcp.service import Denied, TicketService

ROOT = Path(__file__).resolve().parent.parent
PG_URL = os.environ.get("TICKET_MCP_TEST_POSTGRES_URL", "")
needs_postgres = pytest.mark.skipif(not PG_URL, reason="TICKET_MCP_TEST_POSTGRES_URL not set")


def _connect() -> Any:
    import psycopg

    return psycopg.connect(PG_URL, autocommit=True)


@pytest.fixture
def pg_schema() -> Iterator[str]:
    schema = f"t_{secrets.token_hex(6)}"
    migrate(PG_URL, schema)
    yield schema
    with _connect() as conn:
        conn.execute(f"DROP SCHEMA {schema} CASCADE")


def _open(kind: str, where: str) -> Any:
    """A store, from a description a child process can be given."""
    if kind == "sqlite":
        return SqliteState(Path(where))
    if kind == "sqlite-threads":
        return PerThreadState(Path(where))
    return PostgresState(PG_URL, where)


@pytest.fixture(params=["sqlite", pytest.param("postgres", marks=needs_postgres)])
def target(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[tuple[str, str]]:
    if request.param == "sqlite":
        yield "sqlite-threads", str(tmp_path / "state.sqlite")
    else:
        yield "postgres", request.getfixturevalue("pg_schema")


@pytest.fixture
def pg_store(pg_schema: str) -> Iterator[PostgresState]:
    opened = PostgresState(PG_URL, pg_schema)
    yield opened
    opened.close()


@pytest.fixture
def store(target: tuple[str, str]) -> Iterator[StateStore]:
    opened = _open(*target)
    yield opened
    opened.close()


def _pending(change_id: str = "chg_1", expires_at: float = 2_000.0) -> PendingChange:
    return PendingChange(
        change_id=change_id,
        user="alice",
        ticket_number="INC0010001",
        ticket_sys_id="sys1",
        ticket_version="3",
        change=Change(work_note="checked the logs", state=None),
        fingerprint="f" * 64,
        created_at=1_000.0,
        expires_at=expires_at,
    )


# --- the contract ---------------------------------------------------------------------


def test_mode_defaults_to_normal_and_is_a_setting(store: StateStore) -> None:
    assert store.get_mode() == "normal"
    assert store.set_setting("mode", "paused") is None
    assert store.set_setting("mode", "read-only") == "paused"
    assert store.get_mode() == "read-only"


def test_a_pending_change_comes_back_as_it_went_in(store: StateStore) -> None:
    store.add_pending(_pending())
    assert store.get_pending("chg_1") == _pending()
    assert store.get_pending("chg_nope") is None


def test_expired_pending_changes_and_cursors_are_purged(store: StateStore) -> None:
    store.add_pending(_pending("old", expires_at=100.0))
    store.add_pending(_pending("new", expires_at=900.0))
    assert store.purge_pending(500.0) == 1
    assert store.get_pending("old") is None
    assert store.get_pending("new") is not None
    store.add_cursor(SearchCursor("k-old", "alice", "b", 20, 1.0, 100.0))
    store.add_cursor(SearchCursor("k-new", "alice", "b", 40, 1.0, 900.0))
    assert store.purge_cursors(500.0) == 1
    assert store.get_cursor("k-old") is None
    assert store.get_cursor("k-new") == SearchCursor("k-new", "alice", "b", 40, 1.0, 900.0)


def test_a_change_is_approved_once(store: StateStore) -> None:
    store.add_pending(_pending())
    assert store.approve("chg_1", "h" * 64, 1_300.0, "operator")
    assert not store.approve("chg_1", "x" * 64, 1_300.0, "someone else")
    assert not store.approve("chg_nope", "h" * 64, 1_300.0, "operator")
    stored = store.get_pending("chg_1")
    assert stored is not None
    assert (stored.token_hash, stored.approved_by) == ("h" * 64, "operator")


def test_a_commit_outcome_is_kept_once_and_only_after_a_claim(store: StateStore) -> None:
    store.add_pending(_pending())
    assert not store.record_outcome("chg_1", '{"result":{}}'), "not claimed yet"
    assert store.mark_used("chg_1", 1_100.0)
    assert store.record_outcome("chg_1", '{"result":{"written":true}}')
    assert not store.record_outcome("chg_1", '{"refusal":"later"}'), "set once"
    assert not store.record_outcome("chg_nope", '{"result":{}}')
    stored = store.get_pending("chg_1")
    assert stored is not None
    assert stored.outcome == '{"result":{"written":true}}'


def test_of_many_concurrent_claims_exactly_one_wins(store: StateStore) -> None:
    store.add_pending(_pending())
    results: list[bool] = []
    barrier = threading.Barrier(8)

    def claim() -> None:
        barrier.wait()
        results.append(store.mark_used("chg_1", time.time()))

    threads = [threading.Thread(target=claim) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(results) == [False] * 7 + [True]
    assert not store.approve("chg_1", "h" * 64, 1.0, "late"), "a used change cannot be approved"


def test_audit_entries_chain_and_filter_by_session(store: StateStore) -> None:
    for i in range(5):
        store.append_audit(float(i), f"s{i % 2}", "alice", "get_ticket", "h", "allowed", f"d{i}")
    entries, head = store.audit_snapshot()
    assert [e.seq for e in entries] == [1, 2, 3, 4, 5]
    assert head is not None
    assert (head.seq, head.entry_hash) == (5, entries[-1].entry_hash)
    assert first_problem(entries, head) is None
    assert [e.detail for e in store.audit_entries("s1")] == ["d1", "d3"]


def test_concurrent_appends_from_threads_keep_one_chain(store: StateStore) -> None:
    def work(n: int) -> None:
        for i in range(25):
            store.append_audit(time.time(), f"t{n}", "alice", "get_ticket", "h", "allowed", str(i))

    threads = [threading.Thread(target=work, args=(n,)) for n in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    entries, head = store.audit_snapshot()
    assert [e.seq for e in entries] == list(range(1, 201))
    assert first_problem(entries, head) is None


def _append_from_process(kind: str, where: str, n: int, count: int) -> None:
    opened = _open(kind, where)
    try:
        for i in range(count):
            opened.append_audit(
                time.time(), f"p{n}", "bob", "search_tickets", "h", "allowed", str(i)
            )
    finally:
        opened.close()


def _count_from_process(kind: str, where: str, count: int) -> None:
    opened = _open(kind, where)
    try:
        for _ in range(count):
            opened.count_calls([("user:alice", 10_000)], 600.0, 0.0)
    finally:
        opened.close()


def test_calls_counted_from_many_processes_are_counted_exactly(
    store: StateStore, target: tuple[str, str]
) -> None:
    """Replicas share one count: none is lost and none is counted twice."""
    kind = "sqlite" if target[0] == "sqlite-threads" else target[0]
    context = multiprocessing.get_context("spawn")
    workers = [
        context.Process(target=_count_from_process, args=(kind, target[1], 25)) for _ in range(4)
    ]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(timeout=60)
        assert worker.exitcode == 0
    assert store.count_calls([("user:alice", 10_000)], 600.0, 0.0) == [101]


def test_call_counts_are_per_key_and_per_window_and_old_windows_go(store: StateStore) -> None:
    many = 10_000
    assert store.count_calls([("user:alice", many)], 0.0, 0.0) == [1]
    assert store.count_calls([("user:alice", many)], 0.0, 0.0) == [2]
    assert store.count_calls([("user:bob", many)], 0.0, 0.0) == [1]
    assert store.count_calls([("user:alice", many)], 60.0, 0.0) == [1], "a new window at one"
    # A new window forgets the windows before 60; counting in the first starts again.
    assert store.count_calls([("user:bob", many)], 60.0, 60.0) == [1]
    assert store.count_calls([("user:alice", many)], 0.0, 0.0) == [1]


def test_counting_stops_at_the_first_key_over_its_limit(store: StateStore) -> None:
    keys = [("user:alice", 2), ("all-users", 100)]
    assert store.count_calls(keys, 0.0, 0.0) == [1, 1]
    assert store.count_calls(keys, 0.0, 0.0) == [2, 2]
    assert store.count_calls(keys, 0.0, 0.0) == [3], "over its own limit: everyone's is spared"
    assert store.count_calls([("all-users", 100)], 0.0, 0.0) == [3]


def test_a_hold_keeps_the_later_time(store: StateStore) -> None:
    assert store.held_until("account:shared") is None
    store.hold("account:shared", 1_030.0)
    store.hold("account:shared", 1_010.0)
    assert store.held_until("account:shared") == 1_030.0
    store.hold("account:shared", 1_090.0)
    assert store.held_until("account:shared") == 1_090.0
    assert store.held_until("account:user:bob") is None


def test_risk_and_approvals_are_kept_and_each_operator_counts_once(store: StateStore) -> None:
    store.add_pending(replace(_pending(), risk="high", approvals_needed=3))
    kept = store.get_pending("chg_1")
    assert kept is not None
    assert (kept.risk, kept.approvals_needed) == ("high", 3)
    assert store.approvals("chg_1") == []
    assert store.add_approval("chg_1", "bob", 1_001.0) == (True, ["bob"])
    assert store.add_approval("chg_1", "bob", 1_002.0) == (False, ["bob"])
    assert store.add_approval("chg_1", "carol", 1_003.0) == (True, ["bob", "carol"])
    assert store.approvals("chg_1") == ["bob", "carol"]


def test_two_operators_approving_at_once_are_counted_together(store: StateStore) -> None:
    for n in range(40):
        change_id = f"chg_{n}"
        store.add_pending(replace(_pending(change_id), risk="high", approvals_needed=2))
        seen: list[int] = []
        barrier = threading.Barrier(2)

        def approve_as(
            name: str,
            change_id: str = change_id,
            seen: list[int] = seen,
            barrier: threading.Barrier = barrier,
        ) -> None:
            barrier.wait()
            seen.append(len(store.add_approval(change_id, name, 1_001.0)[1]))

        threads = [threading.Thread(target=approve_as, args=(who,)) for who in ("bob", "carol")]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert max(seen) == 2, "someone must see that the change now has both approvals"


def test_approvals_go_with_their_expired_change(store: StateStore) -> None:
    store.add_pending(_pending("chg_old", expires_at=1_500.0))
    store.add_pending(_pending("chg_new", expires_at=5_000.0))
    store.add_approval("chg_old", "bob", 1_001.0)
    store.add_approval("chg_new", "bob", 1_001.0)
    assert store.purge_pending(2_000.0) == 1
    assert store.approvals("chg_old") == []
    assert store.approvals("chg_new") == ["bob"]


def test_the_queue_holds_changes_neither_committed_nor_expired_oldest_first(
    store: StateStore,
) -> None:
    store.add_pending(replace(_pending("chg_new", expires_at=5_000.0), created_at=1_200.0))
    store.add_pending(replace(_pending("chg_old", expires_at=5_000.0), created_at=1_100.0))
    store.add_pending(_pending("chg_gone", expires_at=1_500.0))
    store.add_pending(_pending("chg_done", expires_at=5_000.0))
    assert store.mark_used("chg_done", 1_300.0)
    assert [p.change_id for p in store.open_changes(2_000.0)] == ["chg_old", "chg_new"]
    assert store.open_changes(9_000.0) == []


def test_audit_counts_come_by_bucket_tool_and_outcome(store: StateStore) -> None:
    for at, tool, outcome in [
        (90.0, "get_ticket", "allowed"),  # before the range: not counted
        (100.0, "get_ticket", "allowed"),
        (159.0, "get_ticket", "allowed"),
        (130.0, "update_ticket", "denied"),
        (220.0, "get_ticket", "allowed"),
        (399.0, "approve", "approved"),
    ]:
        store.append_audit(at, "s", "alice", tool, "h", outcome, "d")
    assert sorted(store.audit_counts(100.0, 60)) == [
        (100.0, "get_ticket", "allowed", 2),
        (100.0, "update_ticket", "denied", 1),
        (220.0, "get_ticket", "allowed", 1),
        (340.0, "approve", "approved", 1),
    ]
    assert store.audit_counts(1_000.0, 60) == []


def test_call_counts_are_read_for_one_window(store: StateStore) -> None:
    for _ in range(3):
        store.count_calls([("user:alice", 60), ("all-users", 600)], 120.0, 0.0)
    store.count_calls([("user:bob", 60), ("all-users", 600)], 120.0, 0.0)
    assert store.call_counts(120.0) == {"user:alice": 3, "user:bob": 1, "all-users": 4}
    assert store.call_counts(180.0) == {}


def test_a_review_keeps_its_first_showing_and_its_first_decision(store: StateStore) -> None:
    store.note_shown("chg_1", "carol", "approval page", "normal", 40, 100.0)
    store.note_shown("chg_1", "carol", "terminal", "normal", 40, 150.0)  # shown again
    store.note_decided("chg_1", "carol", "approval page", "normal", 40, 104.0)
    store.note_decided("chg_1", "carol", "approval page", "normal", 40, 300.0)  # never moves
    [review] = store.reviews(0.0)
    assert (review.channel, review.shown_at, review.decided_at, review.seen_at) == (
        "approval page",
        100.0,
        104.0,
        100.0,
    )
    assert review.words == 40


def test_an_approval_never_shown_is_kept_untimed(store: StateStore) -> None:
    store.note_decided("chg_2", "dana", "slack", "high", 30, 200.0)
    [review] = store.reviews(0.0, "dana")
    assert (review.shown_at, review.decided_at, review.seen_at, review.risk) == (
        None,
        200.0,
        200.0,
        "high",
    )


def test_reviews_are_read_by_time_and_operator_and_old_ones_go(store: StateStore) -> None:
    store.note_shown("chg_1", "carol", "terminal", "low", 10, 100.0)
    store.note_shown("chg_2", "dana", "terminal", "low", 10, 200.0)
    store.note_shown("chg_3", "carol", "terminal", "low", 10, 300.0)
    assert [r.change_id for r in store.reviews(150.0)] == ["chg_2", "chg_3"]
    assert [r.change_id for r in store.reviews(0.0, "carol")] == ["chg_1", "chg_3"]
    assert store.purge_reviews(250.0) == 2
    assert [r.change_id for r in store.reviews(0.0)] == ["chg_3"]


def test_settings_return_what_they_replace(store: StateStore) -> None:
    assert store.get_setting("auto_approve") is None
    assert store.set_setting("auto_approve", "on") is None
    assert store.set_setting("auto_approve", "off") == "on"
    assert store.get_setting("auto_approve") == "off"
    assert store.get_mode() == "normal", "other settings are left alone"


def test_a_switch_is_logged_or_not_made(store: StateStore) -> None:
    def switch(value: str, operator: str) -> str | None:
        return store.switch(
            "auto_approve",
            value,
            1.0,
            operator,
            "auto-approve",
            "h",
            lambda was: f"{was} -> {value}",
        )

    assert switch("off", "dana") is None
    # A login name that is not text cannot be logged.
    with pytest.raises((UnicodeError, AuditIntegrityError)):
        switch("on", "da\udcffna")
    assert store.get_setting("auto_approve") == "off"
    assert switch("on", "dana") == "off"
    entries, head = store.audit_snapshot()
    for entry, detail in zip(entries, ("None -> off", "off -> on"), strict=True):
        assert (entry.at, entry.session, entry.user) == (1.0, "operator", "dana")
        assert (entry.tool, entry.args_hash, entry.outcome) == ("auto-approve", "h", "changed")
        assert entry.detail == detail
    assert first_problem(entries, head) is None


def _approve_from_process(kind: str, where: str, approver: str) -> None:
    opened = _open(kind, where)
    try:
        opened.add_approval("chg_1", approver, 1_001.0)
    finally:
        opened.close()


def test_operators_approving_at_once_from_many_processes_are_all_recorded(
    store: StateStore, target: tuple[str, str]
) -> None:
    store.add_pending(replace(_pending(), risk="high", approvals_needed=5))
    kind = "sqlite" if target[0] == "sqlite-threads" else target[0]
    context = multiprocessing.get_context("spawn")
    names = [f"op{i}" for i in range(5)]
    workers = [
        context.Process(target=_approve_from_process, args=(kind, target[1], name))
        for name in names
    ]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(timeout=60)
        assert worker.exitcode == 0
    assert sorted(store.approvals("chg_1")) == names


def test_concurrent_appends_from_processes_keep_one_chain(
    store: StateStore, target: tuple[str, str]
) -> None:
    """Several processes, as several server replicas would be, on one store."""
    kind = "sqlite" if target[0] == "sqlite-threads" else target[0]
    context = multiprocessing.get_context("spawn")
    workers = [
        context.Process(target=_append_from_process, args=(kind, target[1], n, 25))
        for n in range(4)
    ]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(timeout=120)
        assert worker.exitcode == 0
    entries, head = store.audit_snapshot()
    assert len(entries) == 100
    assert first_problem(entries, head) is None


def test_a_call_refused_for_its_shape_is_audited_and_counted_on_the_store(
    store: StateStore,
) -> None:
    policy = load_policy(ROOT / "config/scopes.toml")
    policy = replace(policy, limits=replace(policy.limits, calls_per_minute=2))
    backend = FakeBackend.from_file(ROOT / "src/ticketmcp/samples/tickets.json")
    service = TicketService(backend, policy, store, "alice", lambda: 1_000.0)
    service.reject_malformed(None, {}, "Parse error")
    service.reject_malformed("x\x00\u202e", {"number": "\x00"}, "Invalid request parameters")
    service.reject_malformed("get_ticket", {}, "Parse error")
    entries, head = store.audit_snapshot()
    said = "refused before reaching a tool: "
    assert [(e.tool, e.outcome, e.detail) for e in entries] == [
        ("(no name)", "denied", f"{said}Parse error"),
        ("x\\x00\\u202e", "denied", f"{said}Invalid request parameters"),
        ("get_ticket", "denied", "rate limit exceeded"),
    ]
    assert first_problem(entries, head) is None


def test_a_whole_approved_change_runs_on_the_store(store: StateStore) -> None:
    policy = load_policy(ROOT / "config/scopes.toml")
    backend = FakeBackend.from_file(ROOT / "src/ticketmcp/samples/tickets.json")
    service = TicketService(backend, policy, store, "alice")
    preview = service.preview_change("INC0010001", "checked the VPN logs", None)
    token = approve(store, preview["change_id"], "operator", policy.limits, time.time)
    first = service.commit_change(preview["change_id"], token)
    assert first["confirmed"] is True
    assert service.commit_change(preview["change_id"], token) == {**first, "repeat": True}
    with pytest.raises(Denied):
        service.commit_change(preview["change_id"], "guess")
    assert len(backend.notes["INC0010001"]) == 1
    entries, head = store.audit_snapshot()
    assert [e.outcome for e in entries] == [
        "previewed",
        "approved",
        "committing",
        "committed",
        "repeated",
        "refused",
    ]
    assert first_problem(entries, head) is None


# --- PostgreSQL only ------------------------------------------------------------------


@needs_postgres
def test_a_switch_that_is_not_stored_is_not_said_to_be_the_logs_fault(
    pg_store: PostgresState, pg_schema: str
) -> None:
    with _connect() as conn:
        conn.execute(f"ALTER TABLE {pg_schema}.settings ADD CHECK (value <> 'on')")
    with pytest.raises(AuditIntegrityError, match=r"^the switch was not made: "):
        pg_store.switch("mode", "on", 1.0, "dana", "mode", "h", lambda _: "")
    assert pg_store.audit_entries() == []


@needs_postgres
def test_no_one_can_change_delete_or_truncate_an_audit_entry(
    pg_store: PostgresState, pg_schema: str
) -> None:
    store = pg_store
    store.append_audit(1.0, "s", "alice", "get_ticket", "h", "allowed", "d")
    import psycopg

    with _connect() as conn:  # the owner, a superuser here
        for statement in (
            f"UPDATE {pg_schema}.audit SET detail = 'edited'",
            f"DELETE FROM {pg_schema}.audit",
            f"TRUNCATE {pg_schema}.audit",
            f"UPDATE {pg_schema}.audit_head SET seq = 0",
            f"DELETE FROM {pg_schema}.audit_head",
        ):
            with pytest.raises(psycopg.errors.RaiseException):
                conn.execute(statement)
    entries, head = store.audit_snapshot()
    assert first_problem(entries, head) is None
    assert entries[0].detail == "d"


@needs_postgres
def test_the_server_role_has_only_its_grants(pg_schema: str) -> None:
    role = f"r_{secrets.token_hex(5)}"
    with _connect() as conn:
        conn.execute(f"CREATE ROLE {role} NOLOGIN")
    try:
        migrate(PG_URL, pg_schema, grant_to=role)
        separator = "&" if "?" in PG_URL else "?"
        as_role = f"{PG_URL}{separator}options=-c%20role%3D{role}"
        with PostgresState(as_role, pg_schema) as limited:
            limited.append_audit(1.0, "s", "alice", "get_ticket", "h", "allowed", "d")
            limited.add_pending(_pending())
            assert limited.mark_used("chg_1", 2.0)
            assert limited.record_outcome("chg_1", '{"result":{}}')
            assert limited.count_calls([("user:alice", 5)], 0.0, 0.0) == [1]
            limited.hold("account:shared", 5.0)
            assert limited.held_until("account:shared") == 5.0
            assert limited.add_approval("chg_1", "bob", 3.0) == (True, ["bob"])
            assert limited.approvals("chg_1") == ["bob"]
            assert limited.set_setting("auto_approve", "on") is None
            assert limited.get_setting("auto_approve") == "on"
            limited.note_shown("chg_1", "bob", "terminal", "normal", 20, 3.0)
            limited.note_decided("chg_1", "bob", "terminal", "normal", 20, 4.0)
            assert [r.decided_at for r in limited.reviews(0.0)] == [4.0]
            assert limited.purge_reviews(10.0) == 1
            limited.set_setting("mode", "paused")
        import psycopg

        with psycopg.connect(as_role, autocommit=True) as conn:
            conn.execute(f"SET search_path TO {pg_schema}")
            for statement in (
                "UPDATE audit SET detail = 'x'",
                "DELETE FROM audit",
                "CREATE TABLE sneaky (x int)",
                "DROP TRIGGER audit_append_only ON audit",
            ):
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    conn.execute(statement)
    finally:
        with _connect() as conn:
            conn.execute(f"DROP OWNED BY {role}")
            conn.execute(f"DROP ROLE {role}")


@needs_postgres
def test_a_version_1_schema_is_refused_until_migrated_and_keeps_its_rows() -> None:
    schema = f"t_{secrets.token_hex(6)}"
    import psycopg
    from psycopg import sql

    from ticketmcp.adapters.state_postgres import _script

    try:
        with psycopg.connect(PG_URL, autocommit=True) as conn:
            conn.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
            conn.execute(_script("001_initial.sql", schema=schema))
            conn.execute(
                f'INSERT INTO {schema}.pending (change_id, "user", ticket_number, '
                "ticket_sys_id, ticket_version, fingerprint, created_at, expires_at) "
                "VALUES ('chg_old', 'alice', 'INC1', 's', '1', 'f', 1, 2)"
            )
        with pytest.raises(StateUnavailableError, match="version 1; this server needs 7"):
            PostgresState(PG_URL, schema, timeout_seconds=5)
        assert migrate(PG_URL, schema) == SCHEMA_VERSION == 7
        assert migrate(PG_URL, schema) == SCHEMA_VERSION, "migrating again changes nothing"
        with PostgresState(PG_URL, schema) as upgraded:
            old = upgraded.get_pending("chg_old")
            assert old is not None
            assert old.outcome is None
    finally:
        with _connect() as conn:
            conn.execute(f"DROP SCHEMA IF EXISTS {schema} CASCADE")


@needs_postgres
def test_an_unmigrated_schema_is_refused_with_the_fix() -> None:
    with pytest.raises(StateUnavailableError, match="state migrate"):
        PostgresState(PG_URL, f"t_{secrets.token_hex(6)}", timeout_seconds=5)


@needs_postgres
def test_a_missing_head_stops_appends(pg_store: PostgresState, pg_schema: str) -> None:
    store = pg_store
    with _connect() as conn:
        conn.execute(f"ALTER TABLE {pg_schema}.audit_head DISABLE TRIGGER USER")
        conn.execute(f"DELETE FROM {pg_schema}.audit_head")
    with pytest.raises(AuditIntegrityError):
        store.append_audit(1.0, "s", "alice", "get_ticket", "h", "allowed", "d")


def test_an_unreachable_database_is_reported_without_its_password() -> None:
    url = "postgresql://ticketmcp:s3cret-pw@127.0.0.1:1/nothing?connect_timeout=1"
    with pytest.raises(StateUnavailableError) as caught:
        PostgresState(url, timeout_seconds=1)
    assert "s3cret-pw" not in str(caught.value)


def test_a_bad_schema_name_is_refused() -> None:
    with pytest.raises(StateUnavailableError, match="schema name"):
        PostgresState("postgresql://x@127.0.0.1:1/y", 'public"; DROP TABLE audit; --')


@needs_postgres
def test_the_commands_use_postgres_when_configured(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    schema = f"t_{secrets.token_hex(6)}"
    monkeypatch.setenv("TICKET_MCP_STATE_URL", PG_URL)
    monkeypatch.setenv("TICKET_MCP_STATE_SCHEMA", schema)
    try:
        assert main(["state", "migrate"]) == 0
        assert "version 7" in capsys.readouterr().out
        assert main(["mode", "read-only"]) == 0
        assert main(["mode"]) == 0
        assert "read-only" in capsys.readouterr().out
        assert main(["audit", "verify"]) == 0
        assert "intact" in capsys.readouterr().out
    finally:
        with _connect() as conn:
            conn.execute(f"DROP SCHEMA IF EXISTS {schema} CASCADE")


def test_migrate_needs_a_url(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("TICKET_MCP_STATE_URL", raising=False)
    monkeypatch.delenv("TICKET_MCP_STATE_OWNER_URL", raising=False)
    assert main(["state", "migrate"]) == 2
    assert "TICKET_MCP_STATE_OWNER_URL" in capsys.readouterr().err


@needs_postgres
def test_remote_mode_runs_on_postgres(pg_store: PostgresState, tmp_path: Path) -> None:
    """Two users at once over HTTP, a change bound to its proposer, one audit chain."""
    from test_remote import ALICE, BOB, DRY_RUN, Remote, token

    remote = Remote(tmp_path, state=pg_store)
    with remote.client:
        writer = token(ALICE, "tickets:read tickets:write")
        is_error, preview = remote.call(writer, "update_ticket", DRY_RUN)
        assert not is_error, preview
        approval = approve(
            pg_store, preview["change_id"], "operator", remote.policy.limits, time.time
        )
        commit = {"mode": "commit", "change_id": preview["change_id"], "approval_token": approval}
        assert remote.call(token(BOB, "tickets:read tickets:write"), "update_ticket", commit)[0]

        def read(bearer: str) -> None:
            for _ in range(10):
                remote.call(bearer, "search_tickets", {"text": "vpn"})

        threads = [
            threading.Thread(target=read, args=(token(ALICE if n % 2 else BOB),)) for n in range(6)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert not remote.call(writer, "update_ticket", commit)[0]
    entries, head = pg_store.audit_snapshot()
    assert first_problem(entries, head) is None
    assert sum(e.tool == "search_tickets" for e in entries) == 60
    assert entries[-1].outcome == "committed"
    assert entries[-1].user == "alice"
