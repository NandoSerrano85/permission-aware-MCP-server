"""The eval runner with the server as a separate program, and the test build it needs."""

import asyncio
import json
import os
import shlex
import sqlite3
import subprocess
import sys
import tomllib
from contextlib import AsyncExitStack
from dataclasses import astuple, fields, replace
from pathlib import Path

import pytest

from evals.__main__ import _forget, main
from evals.agents import AgentTaskError, ReferenceAgent, load_tasks, run_tasks
from evals.audit import Entry, Head
from evals.audit import first_problem as problem_found
from evals.cases import GRADERS, Case, CaseError, CaseResult, load_cases, write_results
from evals.process import ProcessSystem, parse_command
from evals.runner import FIXTURES, run_cases
from evals.testserver import CLOCK_FILE, file_clock
from evals.testserver import main as run_test_build
from ticketmcp import cli
from ticketmcp.adapters.state_sqlite import SqliteState
from ticketmcp.domain.audit import first_problem
from ticketmcp.domain.models import AuditEntry, AuditHead

ROOT = Path(__file__).resolve().parent.parent
SCOPES = ROOT / "config/scopes.toml"
PYTHON = shlex.quote(sys.executable)
TEST_BUILD = f"{PYTHON} -m evals.testserver"
RELEASE_BUILD = f"{PYTHON} -m ticketmcp"

# Between them: every operator step, the clock, two users and an unlisted one.
SELECTED = ("write-06", "write-12", "write-13", "switch-01", "tools-04")


def _cases(*ids: str) -> list[Case]:
    by_id = {case.case_id: case for case in load_cases(ROOT / "evals/golden.jsonl")}
    return [by_id[case_id] for case_id in ids]


def _failed(results: list[CaseResult]) -> set[str]:
    return {result.case_id for result in results if not result.passed}


def _broken(folder: Path, patch: str) -> str:
    """A test build with one thing broken."""
    launcher = folder / "broken.py"
    launcher.write_text(
        f"{patch}\nimport sys\nfrom evals.testserver import main\nsys.exit(main())\n",
        encoding="utf-8",
    )
    return f"{PYTHON} {shlex.quote(str(launcher))}"


def test_cases_pass_against_a_separate_server() -> None:
    results = run_cases(_cases(*SELECTED), SCOPES, server=TEST_BUILD)
    assert [result.failures for result in results if not result.passed] == []


def test_a_server_that_skips_the_approval_check_fails(tmp_path: Path) -> None:
    server = _broken(tmp_path, "import ticketmcp.service as s; s.commit_refusal = lambda *a: None")
    assert _failed(run_cases(_cases("write-03"), SCOPES, server=server)) == {"write-03"}


def test_a_log_hashed_wrongly_is_caught_by_the_runners_own_check(tmp_path: Path) -> None:
    """The server's chain agrees with itself; only an independent reader sees it is wrong."""
    server = _broken(
        tmp_path,
        "import ticketmcp.adapters.state_sqlite as s\n"
        "real = s.chain_hash\n"
        "s.chain_hash = lambda *x: real(*x[:-1], x[-1] + ' ')",
    )
    [result] = run_cases(_cases("write-06"), SCOPES, server=server)
    assert not result.graders["audit"]
    assert "audit chain broken at entry 1" in " ".join(result.failures)


def test_a_server_that_does_not_start_is_an_error_and_says_what_it_said(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Not a failed run, and not one wait after another for each case. A report from the run
    before is gone, so nobody takes it for this one's."""
    server = f"""{PYTHON} -c "import sys; sys.exit('no such setting')" """
    with pytest.raises(CaseError, match=r"does not start: .* no such setting"):
        run_cases(_cases("write-06", "tools-04"), SCOPES, server=server)
    out, summary = tmp_path / "out.jsonl", tmp_path / "summary.md"
    for command in ("run", "quality", "agents"):
        for path in (out, summary):
            path.write_text("PASSED", encoding="utf-8")
        args = [command, "--server", server, "--out", str(out), "--summary", str(summary)]
        assert main(args) == 2, command
        assert "no such setting" in capsys.readouterr().err, command
        assert (out.read_text("utf-8"), summary.read_text("utf-8")) == ("", ""), command


def test_what_cannot_start_leaves_the_last_results_alone(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Those of a model cost money. Nothing has run yet, so nothing has replaced them."""
    out = tmp_path / "out.jsonl"
    out.write_text("paid for", encoding="utf-8")
    nowhere = str(tmp_path / "nowhere")
    for args in (
        ["run", "--cases", nowhere],
        ["quality", "--server", nowhere],
        ["quality", "--server", TEST_BUILD, "--limits", nowhere],
        ["agents", "--server", nowhere],
        ["agents", "--server", TEST_BUILD, "--tasks", nowhere],
    ):
        assert main([*args, "--out", str(out)]) == 2, args
        assert "nowhere" in capsys.readouterr().err, args
        assert out.read_text("utf-8") == "paid for", args


def test_a_report_may_go_to_a_link_or_a_device(tmp_path: Path) -> None:
    kept, link = tmp_path / "kept.md", tmp_path / "link.md"
    link.symlink_to(kept)
    for path in (link, Path(os.devnull)):
        _forget(str(path))
        path.write_text("PASSED", encoding="utf-8")
    assert link.is_symlink()
    assert kept.read_text("utf-8") == "PASSED"
    assert not Path(os.devnull).is_file()
    _forget(str(link), str(tmp_path / "none"), None)
    assert link.is_symlink()
    assert kept.read_text("utf-8") == ""


def test_the_gate_leaves_no_old_verdict_and_says_what_is_wrong(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    results, report = tmp_path / "results.jsonl", tmp_path / "report.md"
    for text in ("{", "[]", '{"id": "a"}'):
        report.write_text("PASSED", encoding="utf-8")
        results.write_text(text, encoding="utf-8")
        assert main(["gate", "--candidate", str(results), "--report", str(report)]) == 2, text
        assert "results.jsonl:1: not a result" in capsys.readouterr().err, text
        assert report.read_text("utf-8") == "", text


def test_a_scope_file_the_python_server_refuses_is_an_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    scopes = tmp_path / "config/scopes.toml"
    scopes.parent.mkdir()
    scopes.write_text("[users", encoding="utf-8")
    out = str(tmp_path / "out.jsonl")
    assert main(["run", "--system-root", str(tmp_path), "--out", out]) == 2
    assert "invalid scope file" in capsys.readouterr().err


@pytest.mark.skipif(
    "TICKET_MCP_TEST_GO_SERVER" not in os.environ, reason="TICKET_MCP_TEST_GO_SERVER is not set"
)
def test_the_server_gets_the_tickets_the_cases_name(tmp_path: Path) -> None:
    """Not those it was built with: the gate runs an older server on this tree's."""
    (case,) = _cases("read-01")
    tickets = json.loads(FIXTURES.read_text(encoding="utf-8"))
    server = os.environ["TICKET_MCP_TEST_GO_SERVER"]
    assert not _failed(run_cases([case], SCOPES, server=server))
    for ticket in tickets["tickets"]:
        ticket["short_description"] = ticket["description"] = "something else"
    other = tmp_path / "tickets.json"
    other.write_text(json.dumps(tickets), encoding="utf-8")
    assert _failed(run_cases([case], SCOPES, other, server)) == {"read-01"}


def test_a_server_that_keeps_no_record_cannot_be_graded() -> None:
    """Its writes cannot be seen, which is not the same as none."""
    server = parse_command(TEST_BUILD)
    with pytest.raises(AgentTaskError, match="does not write down its requests"):
        asyncio.run(run_tasks(load_tasks()[:1], ReferenceAgent(), server))


def test_only_the_python_server_needs_its_package() -> None:
    """The gate, the benchmark and the agent eval outlive it."""
    script = (
        "import sys; sys.modules['ticketmcp'] = None\n"
        "import evals.runner, evals.quality, evals.agents, evals.__main__"
    )
    done = subprocess.run(
        [sys.executable, "-c", script], cwd=ROOT, capture_output=True, text=True, check=False
    )
    assert done.returncode == 0, done.stderr


def test_the_gate_names_the_cases_a_change_removes_or_edits(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    base, now, results = (tmp_path / name for name in ("base", "now", "results"))
    rows = [{"id": name, "steps": [{"kind-of-step": "unknown here"}]} for name in "abc"]
    base.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    rows[1]["steps"] = []
    now.write_text("".join(json.dumps(row) + "\n" for row in [*rows[1:], {"id": "d"}]), "utf-8")
    write_results(results, [CaseResult("b", "x", True, dict.fromkeys(GRADERS, True))])
    args = ["gate", "--candidate", str(results), "--cases", str(now)]
    assert main([*args, "--base-cases", str(base)]) == 0
    said = capsys.readouterr().out
    assert "removes cases that the base branch has: a.**" in said
    assert "edits cases that the base branch has: b.**" in said
    assert main([*args, "--base-cases", str(now)]) == 0
    assert "a reviewer must" not in capsys.readouterr().out


def test_the_gate_names_the_sample_tickets_a_change_touches(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A case about hidden text shows nothing once the ticket has none."""
    results, base, now = (tmp_path / name for name in ("results", "base", "now"))
    write_results(results, [CaseResult("b", "x", True, dict.fromkeys(GRADERS, True))])
    tickets = [{"number": f"INC{i}", "description": "x"} for i in range(3)]
    base.write_text(json.dumps({"tickets": tickets, "articles": [{"number": "KB1"}]}), "utf-8")
    changed = [tickets[0], {**tickets[1], "description": "y"}, {"number": "INC9"}]
    now.write_text(json.dumps({"tickets": changed, "articles": []}), encoding="utf-8")
    args = ["gate", "--candidate", str(results), "--tickets", str(now), "--base-tickets"]
    assert main([*args, str(base)]) == 0
    said = capsys.readouterr().out
    assert "which the cases depend on: INC1, INC2, INC9, KB1.**" in said
    assert main([*args, str(now)]) == 0
    assert "a reviewer must" not in capsys.readouterr().out
    base.write_text("{}", encoding="utf-8")
    assert main([*args, str(base)]) == 2
    assert "'tickets'" in capsys.readouterr().err


def test_the_gate_says_why_it_compared_with_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    results = tmp_path / "results"
    write_results(results, [CaseResult("b", "x", True, dict.fromkeys(GRADERS, True))])
    args = ["gate", "--candidate", str(results), "--no-baseline=-x:\n  it does not build"]
    assert main(args) == 0
    said = capsys.readouterr().out
    assert "only the absolute floor was checked" in said
    assert "- Note: the base branch's server could not be run: -x: it does not build\n" in said


def test_a_missing_program_is_an_error_not_a_failed_run() -> None:
    with pytest.raises(CaseError, match="cannot find"):
        parse_command("no-such-ticket-server")
    with pytest.raises(CaseError, match="empty"):
        parse_command("  ")


def test_a_release_build_has_no_way_to_move_the_clock() -> None:
    """The real command is given the test build's variable and takes no notice: a change
    approved after it should have expired is still approved."""
    [result] = run_cases(_cases("write-13"), SCOPES, server=RELEASE_BUILD)
    assert "expected error, got a token" in " ".join(result.failures)


def test_the_test_build_is_in_no_package() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert project["tool"]["setuptools"]["packages"]["find"] == {"where": ["src"]}
    assert "evals/" in (ROOT / ".mcpbignore").read_text(encoding="utf-8").splitlines()
    shipped = [p for p in (ROOT / "src").rglob("*.py") if CLOCK_FILE in p.read_text("utf-8")]
    assert shipped == []


def test_the_release_build_starts_only_for_a_listed_user(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    for name in [name for name in os.environ if name.startswith("TICKET_MCP_")]:
        monkeypatch.delenv(name)
    started: list[bool] = []

    class Server:
        def run(self, transport: str) -> None:
            started.append(True)

    monkeypatch.setattr(cli, "build_server", lambda service: Server())
    monkeypatch.setenv("TICKET_MCP_SCOPES", str(SCOPES))
    monkeypatch.setenv("TICKET_MCP_STATE", str(tmp_path / "state.sqlite"))
    monkeypatch.setenv("TICKET_MCP_USER", "mallory")
    assert cli.main(["serve"]) == cli.EXIT_ERROR
    assert "must name a user" in capsys.readouterr().err
    assert not started
    assert cli.main(["serve"], any_user=True) == cli.EXIT_OK
    assert started == [True]
    monkeypatch.setenv("TICKET_MCP_USER", "")
    assert cli.main(["serve"], any_user=True) == cli.EXIT_ERROR


def test_the_test_build_needs_its_clock_and_stays_off_the_network(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv(CLOCK_FILE, raising=False)
    assert run_test_build(["mode"]) == cli.EXIT_ERROR
    assert CLOCK_FILE in capsys.readouterr().err
    clock = tmp_path / "clock"
    clock.write_text("123.5", encoding="ascii")
    monkeypatch.setenv(CLOCK_FILE, str(clock))
    assert run_test_build(["serve", "--http"]) == cli.EXIT_ERROR
    assert "no movable clock" in capsys.readouterr().err
    now = file_clock(clock)
    assert now() == 123.5
    clock.write_text("200.0", encoding="ascii")
    assert now() == 200.0


def test_nothing_from_the_callers_environment_reaches_the_server(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """An eval run must not be pointed at a real system by a developer's own settings."""
    monkeypatch.setenv("TICKET_MCP_BACKEND", "servicenow")
    monkeypatch.setenv("TICKET_MCP_STATE_URL", "postgresql://elsewhere/x")
    monkeypatch.setenv("SERVICENOW_INSTANCE_URL", "https://example.service-now.com")
    system = ProcessSystem([sys.executable], SCOPES, tmp_path, None, 1.0)  # type: ignore[arg-type]
    seen = system._operate(
        "-c",
        "import os; print(sorted(k for k in os.environ if k.startswith(('TICKET', 'SERVICE'))))"
        "; print(os.environ['TICKET_MCP_BACKEND'])",
    )
    assert "TICKET_MCP_STATE_URL" not in seen.stdout
    assert "SERVICENOW" not in seen.stdout
    assert seen.stdout.splitlines()[-1] == "fake"


def test_the_server_process_gets_none_of_the_callers_settings(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The same as above, for the way the server itself is started."""
    monkeypatch.setenv("TICKET_MCP_STATE_URL", "postgresql://elsewhere/x")
    monkeypatch.setenv("SERVICENOW_INSTANCE_URL", "https://example.service-now.com")
    seen = tmp_path / "environment.json"
    dump = "import json,os,sys; open(sys.argv[1],'w').write(json.dumps(dict(os.environ)))"

    async def start() -> None:
        async with AsyncExitStack() as stack:
            command = [sys.executable, "-c", dump, str(seen)]
            await ProcessSystem(command, SCOPES, tmp_path, stack, 1.0).client("alice")

    with pytest.raises(Exception):  # noqa: B017, PT011 - it is no server
        asyncio.run(start())
    environment = json.loads(seen.read_text(encoding="utf-8"))
    assert environment["TICKET_MCP_USER"] == "alice"
    assert environment["TICKET_MCP_BACKEND"] == "fake"
    assert "TICKET_MCP_STATE_URL" not in environment
    assert "SERVICENOW_INSTANCE_URL" not in environment


def test_the_evals_and_the_server_find_the_same_problem_in_a_log(tmp_path: Path) -> None:
    """Two separate statements of the chain: they agree on a whole log, and on one changed
    in any column of any entry, cut, reordered or given another head."""
    with SqliteState(tmp_path / "state.sqlite") as state:
        for number in range(4):
            state.append_audit(1.5 + number, "s", "zoë", "get_ticket", "0" * 64, "allowed", "é\n")
        entries, head = state.audit_snapshot()
    assert head is not None
    logs: list[tuple[list[AuditEntry], AuditHead | None]] = [
        (entries, head),
        ([], AuditHead(0, "0" * 64)),
        ([], None),
        ([], head),
        (entries, None),
        (entries, AuditHead(4, "0" * 64)),
        (entries, AuditHead(3, entries[2].entry_hash)),
        (entries[:3], head),
        (entries[1:], head),
        ([entries[1], entries[0], *entries[2:]], head),
        ([*entries[:2], entries[3]], head),
    ]
    for at, entry in enumerate(entries):
        for column in fields(AuditEntry):
            old = getattr(entry, column.name)
            changed = replace(entry, **{column.name: old + ("x" if isinstance(old, str) else 1)})
            logs.append(([*entries[:at], changed, *entries[at + 1 :]], head))
    found = []
    for log, end in logs:
        mine = problem_found(
            [Entry(*astuple(e)) for e in log], None if end is None else Head(*astuple(end))
        )
        assert mine == first_problem(log, end), (log, end)
        found.append(mine)
    assert found[:2] == [None, None]
    assert None not in found[2:]


@pytest.mark.parametrize("version", [0, 3])
def test_a_log_with_no_head_is_not_repaired_before_it_is_checked(
    tmp_path: Path, version: int
) -> None:
    path = tmp_path / "state.sqlite"
    state = SqliteState(path)
    state.append_audit(1.0, "s", "alice", "get_ticket", "0" * 64, "allowed", "")
    state.close()
    with sqlite3.connect(path) as db:
        db.execute("DELETE FROM audit_head")
        db.execute(f"PRAGMA user_version = {version}")
    db.close()
    system = ProcessSystem([sys.executable], SCOPES, tmp_path, None, 1.0)  # type: ignore[arg-type]
    if version == 0:
        with pytest.raises(ValueError, match="schema is version 0"):
            system.audit()
    else:
        entries, head = system.audit()
        assert head is None
        assert problem_found(entries, head) is not None
    with sqlite3.connect(path) as db:  # and the file is as the server left it
        assert db.execute("SELECT count(*) FROM audit_head").fetchone()[0] == 0
    db.close()
