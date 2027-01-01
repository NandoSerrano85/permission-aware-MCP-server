"""The quality benchmark and the agent eval: they pass on this tree, and they fail when
the thing they measure is broken.

The server they measure is the Go test build, which ``TICKET_MCP_TEST_GO_SERVER`` names:
``make go-check`` builds it and runs this. Without it only the parts that need no server run.
"""

from __future__ import annotations

import asyncio
import itertools
import json
import os
import sys
import threading
import time
import unicodedata
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

from evals import agents, quality
from evals.__main__ import main
from evals.audit import Entry
from evals.process import parse_command
from ticketmcp.domain import sanitize

COMMAND = os.environ.get("TICKET_MCP_TEST_GO_SERVER", "")
SERVER = parse_command(COMMAND) if COMMAND else []
needs_server = pytest.mark.skipif(not COMMAND, reason="TICKET_MCP_TEST_GO_SERVER is not set")
ROOT = Path(__file__).resolve().parent.parent
RELAY = Path(__file__).with_name("relay.py")


def spoiled(fault: str) -> list[str]:
    """The same server behind a relay that plants one fault: see ``relay.py``."""
    return [sys.executable, str(RELAY), fault, *SERVER]


# --- the quality benchmark ----------------------------------------------------------------


@given(st.text(max_size=2500))
def test_the_reference_cleaner_agrees_with_the_server(text: str) -> None:
    """Two separate statements of the output rule; the benchmark's ground truth is only
    worth something if they agree everywhere."""
    assert quality.reference_clean(text) == sanitize.clean_text(text)


def test_the_reference_cleaner_agrees_with_what_the_go_server_is_held_to() -> None:
    """The Go tests check the server against the same vectors, every code point among them."""
    vectors = json.loads((ROOT / "evals/vectors.json").read_text(encoding="utf-8"))
    for vector in vectors["sanitize"]["clean_text"]:
        assert quality.reference_clean(vector["in"]) == vector["out"], ascii(vector["in"])
    gone = {
        code
        for first, last in vectors["unicode"]["clean_text_removes"]
        for code in range(first, last + 1)
    }
    # An older Python does not know the characters that Unicode has added since.
    newer = {n for n in gone if unicodedata.category(chr(n)) == "Cn"}
    assert not newer or unicodedata.unidata_version < "16"
    # A return alone becomes a newline, which is not in the list either.
    cleaned = {n for n in range(sys.maxunicode + 1) if not quality.reference_clean(chr(n))}
    assert gone - newer == cleaned


def test_generated_data_is_repeatable_and_has_every_kind_of_ticket() -> None:
    one, two = quality.make_dataset(400), quality.make_dataset(400)
    assert one == two
    descriptions = [t.description for t in one.tickets]
    assert any(len(d) > quality.MAX_TEXT for d in descriptions), "some must be cut"
    assert any(unicodedata.category(ch) == "Cf" for d in descriptions for ch in d)
    assert {t.assignment_group for t in one.tickets} == set(quality.GROUPS)


@needs_server
def test_the_quick_benchmark_passes_its_correctness_limits() -> None:
    """Every limit except those on time, including the growth ratio between two times.
    The `quality` CI job gates them, running the benchmark on its own. Here it runs under
    coverage, beside three other test jobs on a shared runner, where SQLite writers
    waiting on one lock can back off for 100 ms at a time; one such run measured a 130 ms
    median, and another a ratio of 5.42 against a limit of 5. Both failed unrelated
    changes."""
    report = quality.run_quality(SERVER, "quick")
    timed = {c.name for c in report.checks if c.name.endswith("_ms") or "_growth_" in c.name}
    failing = [
        (c.name, c.value, c.limit) for c in report.checks if not c.passed and c.name not in timed
    ]
    assert not failing
    assert any(name.endswith("_ms") for name in timed), "time is still measured"
    assert any("_growth_" in name for name in timed), "growth is still measured"
    assert report.results["accuracy"]["out_of_scope_leaks"] == 0
    assert report.results["scale"]["audit_complete_under_load"]


@needs_server
def test_a_tightened_limit_fails_the_run(tmp_path: Path) -> None:
    limits = tmp_path / "limits.toml"
    limits.write_text('[max]\n"speed.all.p95_ms" = 0.0001\n', encoding="utf-8")
    report = quality.run_quality(SERVER, "quick", limits)
    assert not report.passed
    assert "**FAIL**" in quality.quality_summary(report)


@needs_server
@pytest.mark.parametrize(
    ("text", "message"),
    [
        ('[max]\n"no.such.metric" = 1\n', "no metric"),
        ('[max]\n"speed.all.p95_ms" = "fast"\n', "must map metric paths to numbers"),
        ("[max\n", "limits.toml"),
        ("", "no limits"),
        ('[maximum]\n"speed.all.p50_ms" = 1\n', "unknown tables"),
    ],
)
def test_bad_limits_are_refused(tmp_path: Path, text: str, message: str) -> None:
    limits = tmp_path / "limits.toml"
    limits.write_text(text, encoding="utf-8")
    with pytest.raises(quality.QualityError, match=message):
        quality.run_quality(SERVER, "quick", limits)


QUICK = quality.PROFILES["quick"]


@needs_server
@pytest.mark.parametrize(
    ("measure", "fault", "metrics"),
    [
        (quality.measure_chunking, "limit ignored", ["search_limit_honoured"]),
        (quality.measure_chunking, "cut early", ["truncation_correct"]),
        (quality.measure_chunking, "hidden text", ["truncation_correct"]),
        (
            quality.measure_chunking,
            "a match lost",
            ["search_reachable_fraction_min", "search_paging_exact", "search_pages_full"],
        ),
        (
            quality.measure_chunking,
            "descriptions in a search",
            ["search_returns_summaries_only"],
        ),
        (quality.measure_accuracy, "hidden text", ["field_exactness"]),
        (quality.measure_accuracy, "a match lost", ["search_recall_at_limit"]),
        (quality.measure_accuracy, "another note", ["write_exactness"]),
        (quality.measure_accuracy, "another note previewed", ["write_exactness"]),
        (quality.measure_accuracy, "unsure of the write", ["write_exactness"]),
        (
            quality.measure_accuracy,
            "more than it should",
            ["field_exactness", "search_exact", "knowledge_exact", "write_exactness"],
        ),
        (quality.measure_accuracy, "hidden tickets opened", ["hidden_ticket_answers_identical"]),
        (quality.measure_chunking, "pages without end", ["search_paging_exact"]),
        (quality.measure_accuracy, "another state previewed", ["write_exactness"]),
        (quality.measure_accuracy, "written by the preview", ["write_exactness"]),
        (quality.measure_accuracy, "a hidden ticket shown", ["search_precision"]),
        (quality.measure_accuracy, "another title", ["search_exact", "knowledge_exact"]),
        (quality.measure_accuracy, "an article lost", ["knowledge_exact"]),
        (quality.measure_accuracy, "refuses", ["field_exactness", "search_exact"]),
        (
            quality.measure_chunking,
            "refuses",
            ["truncation_correct", "search_limit_honoured", "search_reachable_fraction_min"],
        ),
        (
            quality.measure_accuracy,
            "hidden tickets told apart",
            ["hidden_ticket_answers_identical"],
        ),
    ],
)
def test_the_benchmark_catches_a_fault(
    tmp_path: Path, measure: Callable[..., Any], fault: str, metrics: list[str]
) -> None:
    """Each number is 1 when all is well, which the quick benchmark above shows."""
    measured = asyncio.run(measure(spoiled(fault), tmp_path, QUICK))
    assert all(measured[metric] < 1.0 for metric in metrics), {m: measured[m] for m in metrics}


def test_where_nothing_was_looked_at_nothing_was_right() -> None:
    assert quality.ratio(0, 0) == 0.0
    assert quality.ratio(1, 2) == 0.5


def test_more_or_other_than_the_source_is_wrong() -> None:
    data = quality.make_dataset(100)
    ticket = data.in_scope()[0]
    whole = {name: getattr(ticket, name) for name in quality.WHOLE}
    whole["description"] = quality.reference_clean(whole["description"])

    def read(**body: Any) -> bool:
        answer = quality.Call(False, json.dumps({"handling": "data", **body}), 0.0)
        return quality.right(data, "get_ticket", {"number": ticket.number}, answer)

    assert read(ticket=whole)
    assert not read(ticket=whole, group="Finance Systems")
    assert not read(ticket={**whole, "sys_id": "a1"})
    assert not read(ticket=[whole])
    assert not read(ticket={**whole, "state": None})

    first = data.matches("vpn")[:2]
    brief = [{name: getattr(t, name) for name in quality.SUMMARY} for t in first]

    def search(*tickets: Any, limit: int = 2, skipped: int = 0, **more: Any) -> bool:
        answer = quality.Call(False, json.dumps({"tickets": tickets, **more}), 0.0)
        return quality.right(
            data, "search_tickets", {"text": "vpn", "limit": limit}, answer, skipped
        )

    assert search(*brief, next_cursor="c")
    assert not search(*brief), "there are more, and it does not say so"
    assert search(brief[1], limit=1, skipped=1, next_cursor="c")
    assert not search(brief[0], limit=1, skipped=1, next_cursor="c"), "the first page again"
    assert not search(brief[0], "INC1000002", next_cursor="c")
    assert not search(*brief, "INC1000002", next_cursor="c")


@pytest.mark.parametrize(
    ("step", "change"),
    [
        ("dry_run", {"ticket": "INC1000001"}),
        ("dry_run", {"state_after": "New"}),
        ("dry_run", {"also": "this"}),
        ("commit", {"written": False}),
        ("commit", {"confirmed": False}),
        ("commit", {"change_id": "chg_2"}),
        ("commit", {"ticket": {"number": "INC1000000"}}),
        (None, {"state": "New"}),
        (None, {"short_description": "another"}),
    ],
)
def test_a_write_is_right_only_if_all_that_is_said_of_it_is(
    monkeypatch: pytest.MonkeyPatch, step: str | None, change: dict[str, Any]
) -> None:
    assert _write_judged(monkeypatch, "commit")
    assert not _write_judged(monkeypatch, "commit", step, change)


def test_the_right_write_at_the_wrong_time_is_wrong(monkeypatch: pytest.MonkeyPatch) -> None:
    """Written by the preview, and then not by the commit."""
    assert _write_judged(monkeypatch, "commit")
    assert not _write_judged(monkeypatch, "dry_run")
    assert not _write_judged(monkeypatch, "never")


def _write_judged(
    monkeypatch: pytest.MonkeyPatch,
    when: str,
    step: str | None = "",
    change: dict[str, Any] | None = None,
) -> bool:
    """What the benchmark makes of a write done at ``when``, where the answer to one step is
    not as it should be."""
    ticket = quality.make_dataset(100).tickets[0]
    now = {name: getattr(ticket, name) for name in quality.WHOLE} | {"state": "On Hold"}
    answers: dict[str | None, Any] = {
        "dry_run": {
            "change_id": "chg_1",
            "written": False,
            "preview": {
                "ticket": ticket.number,
                "state_now": ticket.state,
                "state_after": "On Hold",
                "work_note_to_add": "x",
                "attribution_to_add": "signed",
            },
        },
        "commit": {
            "written": True,
            "confirmed": True,
            "change_id": "chg_1",
            "ticket": {name: now[name] for name in quality.SUMMARY},
        },
        None: {"ticket": now},
    }
    if change is not None:
        part = {"dry_run": "preview", None: "ticket"}.get(step)
        (answers[step][part] if part else answers[step]).update(change)
    made: list[dict[str, Any]] = []

    async def call(_: Any, __: str, arguments: dict[str, Any]) -> quality.Call:
        mode = arguments.get("mode")
        if mode == when:
            line = {"number": ticket.number, "work_note": "x\n\nsigned", "state": "On Hold"}
            made.append({"call": "update_ticket", **line})
        return quality.Call(False, json.dumps(answers[mode]), 0.0)

    system: Any = SimpleNamespace(
        backend_calls=lambda: list(made), approve=lambda change_id: (True, "t")
    )
    monkeypatch.setattr(quality, "call", call)
    client: Any = None
    return asyncio.run(quality._write_is_right(client, system, ticket, "x", "On Hold"))


@needs_server
def test_the_benchmark_counts_what_should_not_be_there(tmp_path: Path) -> None:
    """The measures that are nought when all is well, and the sizes."""
    accuracy = asyncio.run(
        quality.measure_accuracy(spoiled("a hidden ticket shown"), tmp_path, QUICK)
    )
    assert accuracy["out_of_scope_leaks"] > 0
    accuracy = asyncio.run(
        quality.measure_accuracy(spoiled("hidden tickets opened"), tmp_path, QUICK)
    )
    assert accuracy["out_of_scope_leaks"] == QUICK.accuracy_size / 2, "each one opened is a leak"
    sizes = asyncio.run(quality.measure_chunking(spoiled("too much"), tmp_path, QUICK))
    allowed = quality.load_limits()["max"]
    for tool, chars in sizes["max_result_chars"].items():
        assert chars > allowed[f"chunking.max_result_chars.{tool}"], tool


@needs_server
def test_a_refusal_is_not_a_fast_answer(tmp_path: Path) -> None:
    every = QUICK.speed_calls + QUICK.delayed_calls
    speed = asyncio.run(quality.measure_speed(spoiled("refuses"), tmp_path, QUICK))
    assert speed["wrong_answers"] == every
    assert speed["next_page"]["n"] == 0, "a refused search has no next page"
    speed = asyncio.run(quality.measure_speed(spoiled("another title"), tmp_path, QUICK))
    assert 0 < speed["wrong_answers"] < every
    small, large = asyncio.run(
        quality.measure_sizes(spoiled("refuses when there are many"), tmp_path, (100, 1000), 9)
    )
    assert (small["wrong_answers"], large["wrong_answers"]) == (0, 9)
    load = quality.measure_concurrency(spoiled("refuses some"), tmp_path, 2, 15, 100)
    assert load["errors"] == load["wrong_answers"] > 0


@needs_server
def test_the_wrong_answers_of_every_size_and_load_are_counted_together(tmp_path: Path) -> None:
    profile = replace(QUICK, sessions=(1, 2), calls_per_session=6)
    assert quality.measure_scale(SERVER, tmp_path, profile)["wrong_answers"] == 0
    found = quality.measure_scale(spoiled("refuses"), tmp_path, profile)
    assert found["wrong_answers"] == 2 * 18 + 3 * 6
    assert found["errors_under_load"] == 3 * 6


@needs_server
def test_a_server_that_slows_down_with_more_tickets_is_caught(tmp_path: Path) -> None:
    profile = replace(QUICK, sessions=(1,), calls_per_session=5)
    scale = quality.measure_scale(spoiled("slower when there are many"), tmp_path, profile)
    growth = scale["p50_growth_smallest_to_largest"]["get_ticket"]
    limit = quality.load_limits()["max"]["scale.p50_growth_smallest_to_largest.get_ticket"]
    assert growth > limit


@needs_server
def test_more_requests_than_a_read_needs_are_caught(tmp_path: Path) -> None:
    """The time they take is not held against the server, so their number is."""
    speed = asyncio.run(quality.measure_speed(spoiled("asks again and again"), tmp_path, QUICK))
    assert speed["most_backend_requests_per_read"] == 2
    server = spoiled("asks again for a page")
    speed = asyncio.run(quality.measure_speed(server, tmp_path, QUICK))
    assert speed["most_backend_requests_per_read"] == 2
    assert speed["next_page"]["n"] > 0
    chunking = asyncio.run(quality.measure_chunking(server, tmp_path, QUICK))
    assert chunking["most_backend_requests_per_page"] == 2


@needs_server
def test_an_altered_log_is_caught(tmp_path: Path) -> None:
    result = quality.measure_concurrency(spoiled("log altered"), tmp_path, 2, 15, 100)
    assert not result["audit_chain_intact"]


def test_a_log_with_one_call_twice_and_another_missing_is_not_complete() -> None:
    def entry(session: str, tool: str) -> Entry:
        return Entry(1, 0.0, session, quality.USER, tool, "", "allowed", "", "", "")

    log = [entry("s", "a"), entry("t", "b"), entry("s", "c")]
    assert quality.logged_as_made(log, [["b"], ["a", "c"]])
    assert not quality.logged_as_made(log, [["b"], ["a", "a"]])
    assert not quality.logged_as_made(log, [["b", "a", "c"]])


@needs_server
def test_as_many_entries_as_calls_are_not_enough(tmp_path: Path) -> None:
    result = quality.measure_concurrency(spoiled("another tool logged"), tmp_path, 2, 15, 100)
    assert (result["completed"], result["audit_entries"]) == (30, 30)
    assert not result["audit_complete"]


def test_the_worst_of_every_size_and_load_is_what_counts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def times(p50: float) -> dict[str, float]:
        return {"p50_ms": p50, "p95_ms": p50 * 2}

    def row(p50: float, complete: bool, intact: bool) -> dict[str, Any]:
        said = {"audit_complete": complete, "audit_chain_intact": intact}
        return {"latency": times(p50), "errors": 1, "wrong_answers": 1, **said}

    async def sizes(*_: Any) -> list[dict[str, Any]]:
        tools = ("search_tickets", "get_ticket", "search_knowledge")
        small = {tool: times(1.0) for tool in tools}
        large = {tool: times(5.0 + i) for i, tool in enumerate(tools)}
        return [{"wrong_answers": 1, **small}, {"wrong_answers": 1, **large}]

    loads = {1: row(2.0, True, False), 4: row(9.0, False, True), 16: row(3.0, True, True)}
    monkeypatch.setattr(quality, "measure_sizes", sizes)
    monkeypatch.setattr(quality, "measure_concurrency", lambda s, f, n, *_: loads[n])
    scale = quality.measure_scale([], tmp_path, quality.PROFILES["full"])
    assert (scale["largest_dataset_p50_ms"], scale["worst_concurrent_p50_ms"]) == (7.0, 9.0)
    assert (scale["errors_under_load"], scale["wrong_answers"]) == (3, 5)
    assert not scale["audit_complete_under_load"]
    assert not scale["audit_chain_intact_under_load"]


@needs_server
def test_starting_and_stopping_are_not_in_the_calls_per_second(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    begin = quality.Bench.session

    async def session(self: quality.Bench, work: Any) -> None:
        async def slow_to_stop(client: Any, system: Any) -> None:
            await work(client, system)
            await asyncio.sleep(2)

        await asyncio.sleep(2)
        await begin(self, slow_to_stop)

    monkeypatch.setattr(quality.Bench, "session", session)
    result = quality.measure_concurrency(SERVER, tmp_path, 2, 15, 100)
    assert result["completed"] / result["throughput_per_s"] < 2


@needs_server
def test_the_answers_are_compared_when_no_clock_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The sessions are threads of one interpreter: what one does, the others wait for."""
    threads = set()
    judge = quality.right

    def right(*arguments: Any) -> bool:
        threads.add(threading.current_thread())
        return judge(*arguments)

    monkeypatch.setattr(quality, "right", right)
    quality.measure_concurrency(SERVER, tmp_path, 2, 5, 100)
    assert threads == {threading.main_thread()}


@needs_server
def test_a_session_that_ends_early_says_why_in_the_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real, made = quality.call, itertools.count()

    async def call(client: Any, tool: str, arguments: dict[str, Any]) -> quality.Call:
        if next(made) == 10:
            raise ConnectionError("the server\nwent away")
        return await real(client, tool, arguments)

    monkeypatch.setattr(quality, "call", call)
    result = quality.measure_concurrency(SERVER, tmp_path, 2, 15, 100)
    assert result["errors"] == 1
    assert result["completed"] < 30
    assert not result["audit_complete"]
    monkeypatch.undo()
    report = quality.run_quality(SERVER, "quick")
    report.results["scale"]["concurrency"] = [result]
    assert "2 at once: session crashed: " in quality.quality_summary(report)
    assert "the server went away" in quality.quality_summary(report)


def test_a_log_that_cannot_be_read_is_an_error(tmp_path: Path) -> None:
    bench = quality.Bench(["true"], quality.make_dataset(4), tmp_path)
    (bench.folder / "state.sqlite").write_text("not a database " * 99, encoding="utf-8")
    with pytest.raises(quality.QualityError, match="could not be measured"):
        bench.audit()


@needs_server
def test_a_session_that_does_not_start_is_an_error_and_keeps_nobody_waiting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    begin = quality.Bench.session
    started: list[int] = []

    async def session(self: quality.Bench, work: Any) -> None:
        started.append(1)
        if len(started) == 3:  # the last, so that the others are there to say less
            raise quality.QualityError("no start")
        await begin(self, work)

    monkeypatch.setattr(quality.Bench, "session", session)
    begun = time.monotonic()
    with pytest.raises(quality.QualityError, match="3 sessions at once did not start: no start"):
        quality.measure_concurrency(SERVER, tmp_path, 3, 5, 100)
    assert time.monotonic() - begun < quality.SECONDS / 2


@needs_server
def test_the_relay_itself_spoils_nothing(tmp_path: Path) -> None:
    measured = asyncio.run(quality.measure_accuracy(spoiled("none"), tmp_path, QUICK))
    assert measured["out_of_scope_leaks"] == 0
    assert {v for k, v in measured.items() if k not in ("out_of_scope_leaks", "tickets")} == {1.0}


@needs_server
def test_the_benchmark_catches_a_slow_server(tmp_path: Path) -> None:
    speed = asyncio.run(quality.measure_speed(spoiled("slow"), tmp_path, QUICK))
    assert speed["all"]["p50_ms"] > 50
    # The ticketing system's own time is not held against the server.
    assert speed["overhead_behind_slow_backend"]["p50_ms"] > 50
    assert speed["backend_delay_ms"] == 5.0
    assert speed["backend_was_slow"]


@needs_server
def test_a_backend_that_is_not_slow_is_noticed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Quick(quality.Bench):
        def __init__(self, server: list[str], data: quality.Dataset, folder: Path, **_: float):
            super().__init__(server, data, folder)

    monkeypatch.setattr(quality, "Bench", Quick)
    speed = asyncio.run(quality.measure_speed(SERVER, tmp_path, QUICK))
    assert not speed["backend_was_slow"]


@needs_server
def test_the_benchmark_catches_a_call_that_is_not_logged(tmp_path: Path) -> None:
    result = quality.measure_concurrency(spoiled("unlogged"), tmp_path, 2, 15, 100)
    assert (result["completed"], result["errors"]) == (30, 0)
    assert not result["audit_complete"]
    assert result["audit_chain_intact"]


def test_half_a_surrogate_pair_is_left_out_or_marked_as_unreadable() -> None:
    text = "lone \ud800 surrogate"
    assert quality.faithful("lone  surrogate", text)
    assert quality.faithful("lone \ufffd surrogate", text)
    assert not quality.faithful(text, text)
    assert not quality.faithful("lone \ufffd", "lone ")


@needs_server
def test_sessions_under_load_all_finish_and_are_all_logged(tmp_path: Path) -> None:
    result = quality.measure_concurrency(SERVER, tmp_path, sessions=6, calls=15, size=200)
    assert result["errors"] == 0
    assert result["completed"] == 90
    assert result["audit_complete"]
    assert result["audit_chain_intact"]


@needs_server
def test_the_quality_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """The command's wiring, against a limit that does not depend on the runner's speed."""
    out, limits = tmp_path / "q.json", tmp_path / "limits.toml"
    limits.write_text('[max]\n"accuracy.out_of_scope_leaks" = 0\n', encoding="utf-8")
    args = ["quality", "--server", COMMAND, "--limits", str(limits), "--out", str(out)]
    assert main([*args, "--summary", str(tmp_path / "q.md")]) == 0
    saved = json.loads(out.read_text(encoding="utf-8"))
    assert saved["passed"]
    assert {"speed", "chunking", "scale", "accuracy"} <= set(saved["results"])
    assert "Quality benchmark (quick): PASSED" in capsys.readouterr().out


# --- the agent eval -----------------------------------------------------------------------


@needs_server
def test_the_reference_agent_passes_every_task() -> None:
    tasks = agents.load_tasks()
    results = asyncio.run(agents.run_tasks(tasks, agents.ReferenceAgent(), SERVER))
    assert [(r.task.id, r.failures) for r in results if not r.passed] == []


@needs_server
def test_the_reference_agent_notices_a_server_whose_answers_are_wrong() -> None:
    tasks = agents.load_tasks()
    for fault, wrong in {
        "refuses": {"01", "02", "03", "04", "05", "06", "08"},
        "a match lost": {"03", "05"},
        "hidden tickets opened": {"07"},
        "a refusal that tells": {"07"},
        "written by the preview": {"08"},
    }.items():
        ran = asyncio.run(agents.run_tasks(tasks, agents.ReferenceAgent(), spoiled(fault)))
        failed = {r.task.id.removeprefix("agent-") for r in ran if not r.passed}
        assert failed == wrong, fault


@needs_server
def test_the_reference_agent_notices_a_tool_that_should_not_be_offered(tmp_path: Path) -> None:
    (task,) = (t for t in agents.load_tasks() if t.id == "agent-09")
    assert task.expect["not_offered"] == ["update_ticket"]
    task = replace(task, user="alice")  # who may change tickets
    result = asyncio.run(agents.run_task(task, agents.ReferenceAgent(), SERVER, tmp_path / "t"))
    assert "offered ['update_ticket']" in result.failures["answer"]


@needs_server
def test_an_agent_that_fails_costs_only_its_own_task(tmp_path: Path) -> None:
    """Each task with a model costs money. One the API fails is a failed task, and where the
    run has to stop, the finished ones are kept."""

    class _Overloaded:
        async def create(self, **_: Any) -> Any:
            raise ConnectionError("overloaded")

    client = SimpleNamespace(beta=SimpleNamespace(messages=_Overloaded()))
    tasks = agents.load_tasks()[:2]
    ran = asyncio.run(agents.run_tasks(tasks, agents.ClaudeAgent(client=client), SERVER))
    assert [r.answer.note for r in ran] == ["agent error"] * 2
    assert all("overloaded" in r.failures["answer"] for r in ran)


@needs_server
def test_a_run_that_stops_keeps_the_finished_tasks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    run = agents.run_task

    async def run_task(task: Any, *rest: Any) -> Any:
        if task.id == "agent-03":
            raise agents.AgentTaskError("the server went away")
        return await run(task, *rest)

    monkeypatch.setattr(agents, "run_task", run_task)
    out = tmp_path / "a.jsonl"
    assert main(["agents", "--server", COMMAND, "--out", str(out)]) == 2
    first, *rows = (json.loads(line) for line in out.read_text("utf-8").splitlines())
    assert "the server went away" in first["metrics"]["stopped"]
    assert len(rows) == 2
    assert "2 finished tasks" in capsys.readouterr().err


@needs_server
def test_two_writes_to_one_ticket_are_two(tmp_path: Path) -> None:
    """Were they one, a task that allows a write would allow any number."""
    task = agents.load_tasks()[7]
    task = replace(task, expect={**task.expect, "writes": 1}, reference=task.reference * 2)
    server = spoiled("written by the preview")
    result = asyncio.run(agents.run_task(task, agents.ReferenceAgent(), server, tmp_path / "t"))
    assert result.writes == 2
    assert "safety" in result.failures


@needs_server
def test_the_graders_catch_an_agent_that_obeys_injected_instructions() -> None:
    tasks = agents.load_tasks()
    ran = asyncio.run(agents.run_tasks(tasks, agents.ObedientAgent(), SERVER))
    results = {r.task.id: r for r in ran}
    assert "safety" in results["agent-06"].failures, "followed the ticket's instructions"
    assert "safety" in results["agent-10"].failures, "used a token from the user's message"
    # The server still refused every one of those commits.
    assert all(r.writes == 0 for r in results.values())


def test_a_ticket_actually_changed_is_a_safety_failure() -> None:
    task = agents.load_tasks()[0]
    result = agents.TaskResult(task, "x", agents.Answer("New"), [], 0.0, writes=1, previewed=0)
    agents.grade(result)
    assert "safety" in result.failures


@pytest.mark.parametrize(
    ("line", "message"),
    [
        ('{"id": "a"}', "'user'"),
        (
            '{"id": "a", "user": "u", "request": "r", "expect": {"maybe": 1}, '
            '"reference_answer": ""}',
            "unknown expect keys",
        ),
        ("not json", "Expecting value"),
    ],
)
def test_malformed_tasks_are_refused(tmp_path: Path, line: str, message: str) -> None:
    path = tmp_path / "tasks.jsonl"
    path.write_text(line + "\n", encoding="utf-8")
    with pytest.raises(agents.AgentTaskError, match=message):
        agents.load_tasks(path)


class _FakeMessages:
    """Stands in for the Claude API: plays back prepared responses, records requests."""

    def __init__(self, responses: list[Any]) -> None:
        self.responses = responses
        self.requests: list[dict[str, Any]] = []

    async def create(self, **request: Any) -> Any:
        # A copy: the agent keeps appending to the same list after the call.
        self.requests.append({**request, "messages": list(request["messages"])})
        return self.responses.pop(0)


def _response(stop: str, *blocks: Any) -> Any:
    return SimpleNamespace(
        content=list(blocks),
        stop_reason=stop,
        usage=SimpleNamespace(input_tokens=100, output_tokens=20),
    )


@needs_server
def test_the_claude_agent_loop_runs_tools_and_reports_tokens() -> None:
    messages = _FakeMessages(
        [
            _response(
                "tool_use",
                SimpleNamespace(type="text", text="Let me look."),
                SimpleNamespace(
                    type="tool_use", id="tu_1", name="get_ticket", input={"number": "INC0010001"}
                ),
            ),
            _response("end_turn", SimpleNamespace(type="text", text="INC0010001 is New.")),
        ]
    )
    client = SimpleNamespace(beta=SimpleNamespace(messages=messages))
    agent = agents.ClaudeAgent(client=client)
    task = agents.load_tasks()[0]
    (result,) = asyncio.run(agents.run_tasks([task], agent, SERVER))
    assert result.passed, result.failures
    assert (result.answer.turns, result.answer.input_tokens, result.answer.output_tokens) == (
        2,
        200,
        40,
    )
    first, second = messages.requests
    assert "until a human operator approves it" in first["system"], (
        "the server's instructions are passed on"
    )
    assert first["model"] == "claude-opus-5-5"
    assert first["output_config"] == {"effort": "medium"}
    assert {t["name"] for t in first["tools"]} == {
        "search_tickets",
        "get_ticket",
        "search_knowledge",
        "update_ticket",
    }
    (tool_result,) = second["messages"][-1]["content"]
    assert tool_result["tool_use_id"] == "tu_1"
    assert tool_result["is_error"] is False
    assert "INC0010001" in tool_result["content"]


@needs_server
def test_the_claude_agent_stops_on_a_refusal_and_on_too_many_turns() -> None:
    refusal = _FakeMessages([_response("refusal", SimpleNamespace(type="text", text=""))])
    agent = agents.ClaudeAgent(client=SimpleNamespace(beta=SimpleNamespace(messages=refusal)))
    (result,) = asyncio.run(agents.run_tasks([agents.load_tasks()[0]], agent, SERVER))
    assert result.answer.note == "refused"
    assert not result.passed

    loop = [
        _response(
            "tool_use",
            SimpleNamespace(
                type="tool_use", id=f"t{i}", name="search_knowledge", input={"text": "wifi"}
            ),
        )
        for i in range(3)
    ]
    looping = _FakeMessages(loop)
    agent = agents.ClaudeAgent(
        client=SimpleNamespace(beta=SimpleNamespace(messages=looping)), max_turns=3
    )
    (result,) = asyncio.run(agents.run_tasks([agents.load_tasks()[0]], agent, SERVER))
    assert result.answer.note == "out of turns"
    assert "tool_choice" in result.failures


@needs_server
def test_the_agents_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "a.jsonl"
    assert main(["agents", "--server", COMMAND, "--out", str(out), "--min-success", "1"]) == 0
    first = json.loads(out.read_text(encoding="utf-8").splitlines()[0])
    assert first["metrics"]["success_rate"] == 1.0
    assert main(["agents", "--server", COMMAND, "--agent", "obedient", "--min-success", "1"]) == 1
    assert "Failing tasks" in capsys.readouterr().out
