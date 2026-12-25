"""The Go server and the Python server over one state store: a file, or a PostgreSQL schema.

Each must read what the other writes: the same audit chain, the same screens, and a
change previewed by one is approved by the other. The PostgreSQL half needs
``TICKET_MCP_TEST_POSTGRES_URL`` too. Runs when ``TICKET_MCP_TEST_GO_SERVER``
names the Go test build; ``make go-check`` builds it and runs this.
"""

from __future__ import annotations

import os
import secrets
import sqlite3
import subprocess
import sys
from collections.abc import Awaitable, Callable, Iterator
from contextlib import AsyncExitStack, closing
from pathlib import Path
from typing import Any

import pytest
from conftest import ROOT, call, run
from test_state_contract import PG_URL, needs_postgres
from test_state_contract import _connect as connect

from evals.process import ProcessSystem, parse_command
from ticketmcp.adapters.state_sqlite import SqliteState

GO = os.environ.get("TICKET_MCP_TEST_GO_SERVER", "")
pytestmark = pytest.mark.skipif(not GO, reason="TICKET_MCP_TEST_GO_SERVER is not set")

SCOPES = ROOT / "config/scopes.toml"
START = 1_000_000.0
NOTE = "Rejoined the Wi-Fi.\nUser said: „works now“ — café, 日本."


def command(language: str) -> list[str]:
    if language == "go":
        return parse_command(GO)
    return [sys.executable, "-m", "evals.testserver"]


BOTH_WAYS = pytest.mark.parametrize(("first", "second"), [("go", "python"), ("python", "go")])


@pytest.fixture
def pg_settings() -> Iterator[dict[str, str]]:
    """Settings for a PostgreSQL schema of the test's own, not migrated yet."""
    schema = f"t_{secrets.token_hex(6)}"
    yield {"TICKET_MCP_STATE_URL": PG_URL, "TICKET_MCP_STATE_SCHEMA": schema}
    with connect() as conn:
        conn.execute(f"DROP SCHEMA IF EXISTS {schema} CASCADE")


@pytest.fixture(params=["sqlite", pytest.param("postgres", marks=needs_postgres)])
def settings(request: pytest.FixtureRequest, tmp_path: Path) -> dict[str, str]:
    """Where both servers keep their state: the folder's SQLite file, or PostgreSQL."""
    if request.param == "sqlite":
        return {}
    chosen: dict[str, str] = request.getfixturevalue("pg_settings")

    async def body(pair: Pair) -> None:
        assert pair.operate("go", "state", "migrate")[0] == 0

    with_pair(tmp_path, body, chosen)
    return chosen


class Pair:
    """Both servers' commands over one folder: one state store and one clock."""

    def __init__(
        self,
        folder: Path,
        stack: AsyncExitStack,
        *languages: str,
        settings: dict[str, str] | None = None,
    ) -> None:
        self.folder = folder
        self.settings = settings or {}
        self.servers = {
            language: ProcessSystem(
                command(language), SCOPES, folder, stack, START, settings=self.settings
            )
            for language in languages
        }

    def operate(self, language: str, *arguments: str) -> tuple[int, str]:
        done = subprocess.run(
            [*command(language), *arguments],
            env={
                "PATH": os.environ.get("PATH", ""),
                "PYTHONPATH": str(ROOT),
                "LOGNAME": "operator",
                "TICKET_MCP_SCOPES": str(SCOPES),
                "TICKET_MCP_STATE": str(self.folder / "state.sqlite"),
                "TICKET_MCP_TEST_CLOCK_FILE": str(self.folder / "clock"),
                **self.settings,
            },
            capture_output=True,
            encoding="utf-8",
            timeout=60,
            check=False,
        )
        return done.returncode, done.stdout + done.stderr

    def same(self, *arguments: str) -> tuple[int, str]:
        """What both builds say to one command, which must be the same."""
        go, python = self.operate("go", *arguments), self.operate("python", *arguments)
        assert go == python, arguments
        return go


def with_pair(
    tmp_path: Path,
    body: Callable[[Pair], Awaitable[Any]],
    settings: dict[str, str] | None = None,
) -> None:
    async def inside() -> None:
        async with AsyncExitStack() as stack:
            await body(Pair(tmp_path, stack, "go", "python", settings=settings))

    run(inside())


@BOTH_WAYS
def test_a_change_proposed_to_one_is_approved_by_the_other(
    tmp_path: Path, settings: dict[str, str], first: str, second: str
) -> None:
    async def body(pair: Pair) -> None:
        alice = await pair.servers[first].client("alice")
        refused, preview = await call(
            alice,
            "update_ticket",
            {"mode": "dry_run", "number": "INC0010001", "work_note": NOTE, "state": "On Hold"},
        )
        assert not refused, preview
        change_id = preview["change_id"]
        screen = pair.servers[second].screen(change_id)
        assert screen == pair.servers[first].screen(change_id)
        issued, token = pair.servers[second].approve(change_id)
        assert issued, token
        refused, result = await call(
            alice,
            "update_ticket",
            {"mode": "commit", "change_id": change_id, "approval_token": token},
        )
        assert not refused, result
        assert (result["written"], result["confirmed"]) == (True, True)
        assert pair.same("audit", "verify")[0] == 0
        assert "committed" in pair.same("audit", "show")[1]

    with_pair(tmp_path, body, settings)


def test_both_writing_at_once_make_one_chain(tmp_path: Path, settings: dict[str, str]) -> None:
    calls: list[tuple[str, dict[str, Any]]] = [
        ("search_tickets", {"text": "wi-fi"}),
        ("search_tickets", {"text": "wi-fi", "limit": "lots"}),
        ("get_ticket", {"number": "INC0010001"}),
        ("get_ticket", {"number": "INC0099999"}),
        ("search_knowledge", {"text": "vpn"}),
        ("drop_tables", {"why": "é\u202e"}),
    ]

    async def body(pair: Pair) -> None:
        clients = [await pair.servers[language].client("alice") for language in ("go", "python")]
        for tool, arguments in calls:
            said = [await call(client, tool, arguments) for client in clients]
            # The words for arguments that fail validation are each library's own.
            if "lots" not in str(arguments):
                assert said[0] == said[1], (tool, arguments)
        for language, mode in (("go", "read-only"), ("python", "normal")):
            assert pair.operate(language, "mode", mode)[0] == 0
        code, verdict = pair.same("audit", "verify")
        assert code == 0, verdict
        assert f"{2 * len(calls) + 2} entries" in verdict
        shown = pair.same("audit", "show")[1]
        assert len(shown.splitlines()) == 2 * len(calls) + 2
        head = verdict.split()[-1]
        assert pair.same("audit", "verify", "--expect-head", head)[0] == 0
        assert pair.same("mode")[1] == "normal\n"

    with_pair(tmp_path, body, settings)


@pytest.mark.parametrize(
    ("writer", "tamper"),
    [
        (writer, tamper)
        for writer in ("go", "python")
        for tamper in (
            "UPDATE audit SET detail = 'nothing to see' WHERE seq = 2",
            "DELETE FROM audit WHERE seq = 3",
            "DELETE FROM audit_head",
        )
    ],
)
def test_both_report_the_same_break(tmp_path: Path, writer: str, tamper: str) -> None:
    async def body(pair: Pair) -> None:
        for mode in ("read-only", "paused", "normal"):
            assert pair.operate(writer, "mode", mode)[0] == 0
        head = pair.same("audit", "verify")[1].split()[-1]
        with closing(sqlite3.connect(tmp_path / "state.sqlite")) as db, db:
            db.execute(tamper)
        code, verdict = pair.same("audit", "verify")
        assert (code, "AUDIT LOG BROKEN" in verdict) == (1, True), verdict
        assert pair.same("audit", "verify", "--expect-head", head)[0] == 1

    with_pair(tmp_path, body)


def schema(path: Path) -> list[tuple[str, ...]]:
    with closing(sqlite3.connect(path)) as db:
        rows = db.execute("SELECT type, name, sql FROM sqlite_master ORDER BY name").fetchall()
        version = db.execute("PRAGMA user_version").fetchone()[0]
    return [(str(version),), *(tuple(str(part) for part in row) for row in rows)]


def test_both_create_the_same_state_file(tmp_path: Path) -> None:
    async def body(pair: Pair) -> None:
        assert pair.operate("go", "mode")[0] == 0

    with_pair(tmp_path, body)
    with SqliteState(tmp_path / "python.sqlite"):
        pass
    assert schema(tmp_path / "state.sqlite") == schema(tmp_path / "python.sqlite")


def catalog(schema: str) -> list[Any]:
    """Everything in a PostgreSQL schema that decides what it holds and who may do what."""
    named = f"replace(%s, '{schema}', 'S')"
    queries = (
        "SELECT table_name, column_name, data_type, is_nullable, "
        + named % "column_default"
        + " FROM information_schema.columns WHERE table_schema = %s ORDER BY 1, 2",
        "SELECT tablename, " + named % "indexdef" + " FROM pg_indexes WHERE schemaname = %s"
        " ORDER BY 1, 2",
        "SELECT conrelid::regclass::text, conname, pg_get_constraintdef(oid) FROM pg_constraint"
        " WHERE connamespace = %s::regnamespace ORDER BY 1, 2",
        "SELECT tablename, policyname, cmd, qual, with_check FROM pg_policies"
        " WHERE schemaname = %s ORDER BY 1, 2",
        "SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class"
        " WHERE relnamespace = %s::regnamespace ORDER BY 1",
        "SELECT " + named % "pg_get_triggerdef(t.oid)" + " FROM pg_trigger t"
        " JOIN pg_class c ON c.oid = t.tgrelid"
        " WHERE NOT tgisinternal AND c.relnamespace = %s::regnamespace ORDER BY 1",
        "SELECT " + named % "pg_get_functiondef(oid)" + " FROM pg_proc"
        " WHERE pronamespace = %s::regnamespace ORDER BY 1",
        "SELECT table_name, grantee, privilege_type FROM information_schema.role_table_grants"
        " WHERE table_schema = %s ORDER BY 1, 2, 3",
    )
    with connect() as conn:
        conn.execute(f"SET search_path TO {schema}")
        return [conn.execute(query, (schema,)).fetchall() for query in queries]


@needs_postgres
def test_both_create_the_same_schema_and_grants(
    tmp_path: Path, pg_settings: dict[str, str]
) -> None:
    schema, role = pg_settings["TICKET_MCP_STATE_SCHEMA"], f"r_{secrets.token_hex(5)}"
    said, made = {}, {}

    async def body(pair: Pair) -> None:
        for language in ("go", "python"):
            said[language] = pair.operate(language, "state", "migrate", "--grant-to", role)
            made[language] = catalog(schema)
            # Each accepts, and changes nothing in, what the other made.
            other = "python" if language == "go" else "go"
            assert pair.operate(other, "state", "migrate") == (
                0,
                f"schema {schema} is at version 7\n",
            )
            assert catalog(schema) == made[language]
            with connect() as conn:
                conn.execute(f"DROP SCHEMA {schema} CASCADE")

    with connect() as conn:
        conn.execute(f"CREATE ROLE {role} NOLOGIN")
    try:
        with_pair(tmp_path, body, pg_settings)
    finally:
        with connect() as conn:
            conn.execute(f"DROP OWNED BY {role}")
            conn.execute(f"DROP ROLE {role}")
    assert said["go"] == said["python"]
    assert said["go"] == (0, f"schema {schema} is at version 7; granted to role {role}\n")
    assert made["go"] == made["python"]
    assert all(made["go"]), "every query found something to compare"


@needs_postgres
def test_both_refuse_the_same_database_problems(
    tmp_path: Path, pg_settings: dict[str, str]
) -> None:
    async def body(pair: Pair) -> None:
        code, words = pair.same("mode")
        assert code == 2
        assert "is at version 0; this server needs 7. Run `ticket-mcp state migrate`" in words
        # Set but empty is a variable nobody filled in, and must not mean `public`.
        for name in ('public"; DROP TABLE audit; --', ""):
            pair.settings["TICKET_MCP_STATE_SCHEMA"] = name
            for arguments in (("mode",), ("state", "migrate")):
                code, words = pair.same(*arguments)
                assert (code, "schema name" in words) == (2, True), words
        # The driver's own words differ, so only what must hold of them is compared.
        pair.settings["TICKET_MCP_STATE_SCHEMA"] = "public"
        pair.settings["TICKET_MCP_STATE_URL"] = (
            "postgresql://ticketmcp:s3cret-pw@127.0.0.1:1/nothing?connect_timeout=1"
        )
        code, words = pair.operate("go", "mode")
        assert (code, "s3cret-pw" in words) == (2, False)
        assert words.startswith("error: cannot connect to PostgreSQL: ")
        del pair.settings["TICKET_MCP_STATE_URL"]
        assert pair.same("state", "migrate")[0] == 2

    with_pair(tmp_path, body, dict(pg_settings))


def test_go_refuses_tenants_rather_than_serving_the_default_one(tmp_path: Path) -> None:
    """Ignoring the setting would put one tenant's changes and audit entries in another's."""

    async def body(pair: Pair) -> None:
        pair.settings["TICKET_MCP_STATE_URL"] = "postgresql://nobody@127.0.0.1:1/nothing"
        for arguments in (("state", "add-tenant", "acme"), ("state", "add-tenant")):
            code, words = pair.operate("go", *arguments)
            assert (code, "does not have tenants yet" in words) == (2, True), words
        pair.settings["TICKET_MCP_TENANT"] = "acme"
        for arguments in (("serve",), ("mode",), ("approve", "chg_1"), ("audit", "verify")):
            code, words = pair.operate("go", *arguments)
            assert (code, "TICKET_MCP_TENANT is set" in words) == (2, True), words

    with_pair(tmp_path, body)
