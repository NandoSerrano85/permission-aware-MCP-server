"""``auto-approve``, ``reviews`` and ``demo`` of the Go server and the Python server.

Both must say the same about one state store, a file or a PostgreSQL schema, and the switch
one sets must be the one the other obeys. Runs when ``TICKET_MCP_TEST_GO_SERVER`` names the
Go test build; ``make go-check`` builds it and runs this.
"""

from __future__ import annotations

import random
import re
from pathlib import Path

from conftest import call
from test_go_port import (
    BOTH_WAYS,
    SCOPES,
    START,
    Pair,
    pg_settings,  # noqa: F401  (a fixture that settings asks for)
    pytestmark,  # noqa: F401  (skips this file without the Go build)
    settings,  # noqa: F401  (a fixture)
    with_pair,
)
from test_state_contract import PG_URL

from ticketmcp.adapters.state_postgres import PostgresState
from ticketmcp.adapters.state_sqlite import SqliteState
from ticketmcp.domain.oversight import WINDOW_SECONDS
from ticketmcp.ports import StateStore

LOW_RISK = '\n[approvals]\nlow_risk_priorities = ["4 - Low"]\n'


def opened(pair: Pair) -> SqliteState | PostgresState:
    """The state store both commands are given."""
    schema = pair.settings.get("TICKET_MCP_STATE_SCHEMA")
    if schema:
        return PostgresState(PG_URL, schema=schema)
    return SqliteState(pair.folder / "state.sqlite")


def begun(pair: Pair) -> None:
    """Makes the state file, as a server does: the Go commands look into no file that is not
    there."""
    with opened(pair):
        pass


@BOTH_WAYS
def test_a_switch_set_by_one_is_obeyed_and_shown_by_the_other(
    tmp_path: Path,
    settings: dict[str, str],  # noqa: F811
    first: str,
    second: str,
) -> None:
    async def body(pair: Pair) -> None:
        said = {}
        begun(pair)
        for language in (first, second):
            assert pair.same("auto-approve") == (0, "off\n")
            said[language] = pair.operate(language, "auto-approve", "on")
            assert pair.same("auto-approve") == (0, "on\n")
            assert pair.operate(language, "auto-approve", "on")[0] == 0
            assert pair.operate(language, "auto-approve", "off")[0] == 0
        assert said[first] == said[second]
        assert "off -> on" in said[first][1]
        code, shown = pair.same("audit", "show")
        entries = [line.split(maxsplit=2)[2] for line in shown.splitlines()]  # not seq and time
        assert (code, len(entries)) == (0, 6), shown
        assert entries[:3] == entries[3:], "the same entries, argument hashes too"
        assert all(entry.split()[:3] == ["operator", "dana", "auto-approve"] for entry in entries)
        assert pair.same("audit", "verify")[0] == 0

    with_pair(tmp_path, body, settings | {"LOGNAME": "dana"})


def _reviews(state: StateStore, rng: random.Random, now: float) -> None:
    """Approvals of every kind by eight operators, some of whom barely look."""
    names = ["carol", "dana", "érin", "日本", "bo\u202eb", "zoe\x1b[2J", "ann", "x" * 40]
    for who, name in enumerate(names):
        hasty = who % 2 == 0
        for number in range(rng.choice([1, 3, 10, 14])):
            change, words = f"chg_{who}_{number}", rng.choice([3, 80, 400, 2500])
            began = now - rng.choice([0, 300, 599, 600, 86_400, WINDOW_SECONDS, WINDOW_SECONDS + 1])
            kind = rng.random()
            if kind < 0.1 or (not hasty and kind < 0.3):
                state.note_shown(change, name, "terminal", "normal", words, began)
            elif kind < 0.4:
                state.note_decided(change, name, "slack", "normal", words, began)
            else:
                took = rng.uniform(0, 3) if hasty else rng.choice([2.5, 89.5, 90.0, 150.0, 4000.0])
                state.note_shown(change, name, "approval page", "high", words, began)
                state.note_decided(change, name, "approval page", "high", words, began + took)


def test_both_report_the_same_reviews(
    tmp_path: Path,
    settings: dict[str, str],  # noqa: F811
) -> None:
    async def body(pair: Pair) -> None:
        begun(pair)
        code, nobody = pair.same("reviews")
        assert (code, "No approvals by people in this time." in nobody) == (0, True)
        reports = []
        for seed in range(12):
            with opened(pair) as state:
                state.purge_reviews(float("inf"))
                _reviews(state, random.Random(seed), START)  # noqa: S311
            code, report = pair.same("reviews")
            assert code == 0, report
            reports.append(report)
        everything = "".join(reports)
        for words in ("RUBBER-STAMPING", "Flagged: at least", "not timed", " min to ", "median - "):
            assert words in everything, f"the made-up reviews never showed {words!r}"
        assert any("Flagged" not in report for report in reports)
        assert "\x1b" not in everything

    with_pair(tmp_path, body, settings)


def test_both_run_the_same_demo(tmp_path: Path) -> None:
    async def body(pair: Pair) -> None:
        said = {}
        for language in ("go", "python"):
            path = tmp_path / f"{language}.sqlite"
            code, out = pair.operate(language, "demo", "--state", str(path))
            out = re.sub(r"chg_[A-Za-z0-9_-]{16}", "chg_X", out)
            said[language] = code, re.sub(r"args [0-9a-f]{10}", "args x", out)
            pair.settings["TICKET_MCP_STATE"] = str(path)
            go, python = (pair.operate(reader, "audit", "verify") for reader in ("go", "python"))
            note = "note: this is the demo's log, with made-up approvals in it\n"
            assert go == (0, python[1] + (note if language == "go" else ""))
        assert said["go"] == said["python"]
        assert said["go"][1].count("REFUSED") == 5
        # The Go demo leaves a file alone that it did not make, and a server one it did.
        code, words = pair.operate("go", "demo", "--state", str(tmp_path / "python.sqlite"))
        assert (code, "is not a file that this demo made" in words) == (2, True), words
        pair.settings["TICKET_MCP_STATE"] = str(tmp_path / "go.sqlite")
        code, words = pair.operate("go", "mode")
        assert (code, "this state store is the demo's" in words) == (2, True), words

    with_pair(tmp_path, body)


def test_both_refuse_the_same_arguments(tmp_path: Path) -> None:
    async def body(pair: Pair) -> None:
        for arguments in (("auto-approve", "maybe"), ("auto-approve", "ON"), ("reviews", "x")):
            said = [pair.operate(language, *arguments) for language in ("go", "python")]
            assert [code for code, _ in said] == [2, 2], said
            assert all(arguments[1] in words for _, words in said), said

    with_pair(tmp_path, body)


@BOTH_WAYS
def test_a_low_risk_change_needs_no_person_once_the_other_switched_it_on(
    tmp_path: Path, first: str, second: str
) -> None:
    async def body(pair: Pair) -> None:
        dry_run = {"mode": "dry_run", "number": "INC0010003", "work_note": "Changed the toner."}
        alice = await pair.servers[first].client("alice")
        for switch in ("on", "off"):
            assert pair.operate(second, "auto-approve", switch)[0] == 0
            refused, preview = await call(alice, "update_ticket", dry_run)
            assert not refused, preview
            assert (preview["risk"], "approval_token" in preview) == ("low", switch == "on")

    scopes = tmp_path / "scopes.toml"
    scopes.write_text(SCOPES.read_text(encoding="utf-8") + LOW_RISK, encoding="utf-8")
    with_pair(tmp_path, body, {"TICKET_MCP_SCOPES": str(scopes)})
