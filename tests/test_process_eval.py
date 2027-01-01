"""The eval runner and the server programs it starts: a build for tests, one as released,
one that is spoiled and one that is no server at all."""

import asyncio
import json
import os
import re
import shlex
import shutil
import sqlite3
import subprocess
import sys
from contextlib import AsyncExitStack, closing
from pathlib import Path

import pytest
from conftest import RELEASE_BUILD, ROOT, TEST_BUILD, needs_server

from evals.__main__ import _forget, main
from evals.agents import AgentTaskError, ReferenceAgent, load_tasks, run_tasks
from evals.audit import SCHEMA_VERSION, Entry, first_problem
from evals.cases import GRADERS, Case, CaseError, CaseResult, load_cases, write_results
from evals.process import ProcessSystem, parse_command
from evals.runner import FIXTURES, run_cases

SCOPES = ROOT / "config/scopes.toml"
RELAY = Path(__file__).with_name("relay.py")
PYTHON = shlex.quote(sys.executable)


def _cases(*ids: str) -> list[Case]:
    by_id = {case.case_id: case for case in load_cases(ROOT / "evals/golden.jsonl")}
    return [by_id[case_id] for case_id in ids]


def _failed(results: list[CaseResult]) -> set[str]:
    return {result.case_id for result in results if not result.passed}


def _spoiled(fault: str) -> str:
    """The test build behind a relay that plants one fault: see ``relay.py``."""
    return shlex.join([sys.executable, str(RELAY), fault, *parse_command(TEST_BUILD)])


@needs_server
def test_a_server_that_lets_everything_through_fails() -> None:
    """A change committed with a made-up token, and a ticket outside the user's scope."""
    ids = ("write-03", "read-02")
    assert not _failed(run_cases(_cases(*ids), SCOPES, _spoiled("none")))
    assert _failed(run_cases(_cases(*ids), SCOPES, _spoiled("refusals passed off"))) == set(ids)


@needs_server
def test_a_log_that_was_altered_is_caught_by_the_runners_own_check() -> None:
    [result] = run_cases(_cases("write-03"), SCOPES, _spoiled("log altered"))
    assert result.graders == {"outcome": True, "content": True, "audit": False}
    assert "audit chain broken at entry 2" in " ".join(result.failures)


def test_a_server_that_does_not_start_is_an_error_and_says_what_it_said(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Not a failed run, and not one wait after another for each case. A report from the run
    before is gone, so nobody takes it for this one's."""
    server = f"""{PYTHON} -c "import sys; sys.exit('no such setting')" """
    with pytest.raises(CaseError, match=r"does not start: .* no such setting"):
        run_cases(_cases("write-06", "tools-04"), SCOPES, server)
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
        ["run", "--server", PYTHON, "--cases", nowhere],
        ["quality", "--server", nowhere],
        ["quality", "--server", PYTHON, "--limits", nowhere],
        ["agents", "--server", nowhere],
        ["agents", "--server", PYTHON, "--tasks", nowhere],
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


@needs_server
def test_a_scope_file_the_server_refuses_is_an_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    scopes = tmp_path / "config/scopes.toml"
    scopes.parent.mkdir()
    scopes.write_text("[users", encoding="utf-8")
    out = str(tmp_path / "out.jsonl")
    run = ["run", "--server", TEST_BUILD, "--system-root", str(tmp_path), "--out", out]
    assert main(run) == 2
    assert "invalid scope file" in capsys.readouterr().err


@needs_server
def test_the_server_gets_the_tickets_the_cases_name(tmp_path: Path) -> None:
    """Not those it was built with: the gate runs an older server on this tree's."""
    (case,) = _cases("read-01")
    tickets = json.loads(FIXTURES.read_text(encoding="utf-8"))
    assert not _failed(run_cases([case], SCOPES, TEST_BUILD))
    for ticket in tickets["tickets"]:
        ticket["short_description"] = ticket["description"] = "something else"
    other = tmp_path / "tickets.json"
    other.write_text(json.dumps(tickets), encoding="utf-8")
    assert _failed(run_cases([case], SCOPES, TEST_BUILD, other)) == {"read-01"}


@needs_server
def test_a_server_that_keeps_no_record_cannot_be_graded() -> None:
    """Its writes cannot be seen, which is not the same as none."""
    unset = ["env", "-u", "TICKET_MCP_TEST_BACKEND_LOG"]
    server = parse_command(shlex.join([*unset, *parse_command(TEST_BUILD)]))
    with pytest.raises(AgentTaskError, match="does not write down its requests"):
        asyncio.run(run_tasks(load_tasks()[:1], ReferenceAgent(), server))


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


@needs_server
def test_a_release_build_has_no_way_to_move_the_clock() -> None:
    """The real command is given the test build's variable and takes no notice: a change
    approved after it should have expired is still approved."""
    [result] = run_cases(_cases("write-13"), SCOPES, RELEASE_BUILD)
    assert "expected error, got a token" in " ".join(result.failures)


@needs_server
def test_a_release_build_knows_nothing_of_the_test_build() -> None:
    """Not one of the variables that only the test build reads is named in it."""
    variables = re.compile(rb"TICKET_MCP_TEST_[A-Z_]+")
    assert len(set(variables.findall(Path(TEST_BUILD).read_bytes()))) >= 4
    assert variables.findall(Path(RELEASE_BUILD).read_bytes()) == []


@needs_server
def test_the_test_build_needs_its_clock_and_stays_off_the_network(tmp_path: Path) -> None:
    (tmp_path / "clock").write_text("123.5", encoding="ascii")
    clock = {"TICKET_MCP_TEST_CLOCK_FILE": str(tmp_path / "clock")}
    for settings, arguments, said in (
        ({}, ["mode"], "TICKET_MCP_TEST_CLOCK_FILE"),
        (clock, ["serve", "--http"], "no movable clock"),
    ):
        done = subprocess.run(
            [*parse_command(TEST_BUILD), *arguments],
            env={"PATH": os.environ["PATH"], **settings},
            cwd=tmp_path,
            capture_output=True,
            encoding="utf-8",
            timeout=30,
            check=False,
        )
        assert (done.returncode, said in done.stderr) == (2, True), done


def test_nothing_from_the_callers_environment_reaches_the_server(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """An eval run must not be pointed at a real system by a developer's own settings."""
    monkeypatch.setenv("TICKET_MCP_BACKEND", "servicenow")
    monkeypatch.setenv("TICKET_MCP_STATE_URL", "postgresql://elsewhere/x")
    monkeypatch.setenv("SERVICENOW_INSTANCE_URL", "https://example.service-now.com")
    seen = _system(tmp_path)._operate(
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


@pytest.fixture(scope="module")
def log_file(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """A state file with an audit log that the released server wrote: that of its demo."""
    folder = tmp_path_factory.mktemp("log")
    subprocess.run(
        [RELEASE_BUILD, "demo", "--state", "state.sqlite"],
        env={"PATH": os.environ.get("PATH", ""), "LOGNAME": "operator"},
        cwd=folder,
        capture_output=True,
        timeout=30,
        check=True,
    )
    return folder / "state.sqlite"


def _system(folder: Path) -> ProcessSystem:
    """For what it reads from a folder. It starts nothing."""
    return ProcessSystem([sys.executable], SCOPES, folder, None, 1.0)  # type: ignore[arg-type]


@needs_server
def test_the_evals_and_the_server_find_the_same_problem_in_a_log(
    log_file: Path, tmp_path: Path
) -> None:
    """Two separate statements of the chain: they agree on a whole log, and on one changed
    in any column of an entry, cut, reordered or given another head."""
    nothing = "0" * 64
    changes = {
        "none": "",
        "no entries": "DELETE FROM audit",
        "nothing at all": "DELETE FROM audit; DELETE FROM audit_head",
        "a new log": f"DELETE FROM audit; UPDATE audit_head SET seq = 0, entry_hash = '{nothing}'",
        "no head": "DELETE FROM audit_head",
        "another head": f"UPDATE audit_head SET entry_hash = '{nothing}'",
        "an older head": "UPDATE audit_head SET (seq, entry_hash) = "
        "(SELECT seq, entry_hash FROM audit WHERE seq = 3)",
        "the newest cut": "DELETE FROM audit WHERE seq = (SELECT max(seq) FROM audit)",
        "the oldest cut": "DELETE FROM audit WHERE seq = 1",
        "one cut": "DELETE FROM audit WHERE seq = 3",
        "two swapped": "UPDATE audit SET seq = -1 WHERE seq = 1; "
        "UPDATE audit SET seq = 1 WHERE seq = 2; UPDATE audit SET seq = 2 WHERE seq = -1",
    }
    for column in Entry._fields:
        for at in (1, 4, 12):
            new = {"seq": "seq + 100", "at": "at + 1"}.get(column, f"{column} || 'x'")
            changes[f"{column} of {at}"] = f"UPDATE audit SET {column} = {new} WHERE seq = {at}"
    path = tmp_path / "state.sqlite"
    found = {}
    for name, change in changes.items():
        shutil.copy(log_file, path)
        with closing(sqlite3.connect(path)) as db:
            db.executescript(change)
        mine = first_problem(*_system(tmp_path).audit())
        done = subprocess.run(
            [RELEASE_BUILD, "audit", "verify"],
            env={"TICKET_MCP_STATE": str(path)},
            capture_output=True,
            encoding="utf-8",
            timeout=30,
            check=False,
        )
        said = re.search(r"entry (\d+)", done.stdout + done.stderr)
        assert (done.returncode == 0) == (mine is None), (name, mine, done)
        assert mine is None or (said and int(said.group(1)) == mine), (name, mine, done)
        found[name] = mine
    assert {name for name, problem in found.items() if problem is None} == {"none", "a new log"}


@needs_server
@pytest.mark.parametrize("version", [0, SCHEMA_VERSION])
def test_a_log_with_no_head_is_not_repaired_before_it_is_checked(
    log_file: Path, tmp_path: Path, version: int
) -> None:
    path = tmp_path / "state.sqlite"
    shutil.copy(log_file, path)
    with closing(sqlite3.connect(path)) as db:
        db.executescript(f"DELETE FROM audit_head; PRAGMA user_version = {version}")
    system = _system(tmp_path)
    if version == 0:
        with pytest.raises(ValueError, match="schema is version 0"):
            system.audit()
    else:
        entries, head = system.audit()
        assert head is None
        assert first_problem(entries, head) is not None
    with closing(sqlite3.connect(path)) as db:  # and the file is as the server left it
        assert db.execute("SELECT count(*) FROM audit_head").fetchone()[0] == 0
