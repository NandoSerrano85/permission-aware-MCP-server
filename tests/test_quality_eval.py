"""The quality benchmark and the agent eval: they pass on this tree, and they fail when
the thing they measure is broken."""

from __future__ import annotations

import asyncio
import json
import unicodedata
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

from evals import agents, quality
from evals.__main__ import main
from ticketmcp import service as service_module
from ticketmcp.domain import sanitize

# --- the quality benchmark ----------------------------------------------------------------


@given(st.text(max_size=2500))
def test_the_reference_cleaner_agrees_with_the_server(text: str) -> None:
    """Two separate statements of the output rule; the benchmark's ground truth is only
    worth something if they agree everywhere."""
    assert quality.reference_clean(text) == sanitize.clean_text(text)


def test_generated_data_is_repeatable_and_has_every_kind_of_ticket() -> None:
    one, two = quality.make_dataset(400), quality.make_dataset(400)
    assert one == two
    descriptions = [t.description for t in one.tickets]
    assert any(len(d) > quality.MAX_TEXT for d in descriptions), "some must be cut"
    assert any(unicodedata.category(ch) == "Cf" for d in descriptions for ch in d)
    assert {t.assignment_group for t in one.tickets} == set(quality.GROUPS)


def test_the_quick_benchmark_passes_its_correctness_limits() -> None:
    """Every limit except those on time, including the growth ratio between two times.
    The `quality` CI job gates them, running the benchmark on its own. Here it runs under
    coverage, beside three other test jobs on a shared runner, where SQLite writers
    waiting on one lock can back off for 100 ms at a time; one such run measured a 130 ms
    median, and another a ratio of 5.42 against a limit of 5. Both failed unrelated
    changes."""
    report = quality.run_quality("quick")
    timed = {c.name for c in report.checks if c.name.endswith("_ms") or "_growth_" in c.name}
    failing = [
        (c.name, c.value, c.limit) for c in report.checks if not c.passed and c.name not in timed
    ]
    assert not failing
    assert any(name.endswith("_ms") for name in timed), "time is still measured"
    assert any("_growth_" in name for name in timed), "growth is still measured"
    assert report.results["accuracy"]["out_of_scope_leaks"] == 0
    assert report.results["scale"]["audit_complete_under_load"]


def test_a_tightened_limit_fails_the_run(tmp_path: Path) -> None:
    limits = tmp_path / "limits.toml"
    limits.write_text('[max]\n"speed.all.p95_ms" = 0.0001\n', encoding="utf-8")
    report = quality.run_quality("quick", limits)
    assert not report.passed
    assert "**FAIL**" in quality.quality_summary(report)


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ('[max]\n"no.such.metric" = 1\n', "no metric"),
        ('[max]\n"speed.all.p95_ms" = "fast"\n', "must map metric paths to numbers"),
        ("[max\n", "limits.toml"),
    ],
)
def test_bad_limits_are_refused(tmp_path: Path, text: str, message: str) -> None:
    limits = tmp_path / "limits.toml"
    limits.write_text(text, encoding="utf-8")
    with pytest.raises(quality.QualityError, match=message):
        quality.run_quality("quick", limits)


def test_the_benchmark_catches_hidden_text_reaching_the_model(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Plant a regression: the server stops stripping invisible characters."""

    def leaky(text: str) -> str:
        cut = text.replace("\r\n", "\n")
        return cut[: quality.MAX_TEXT] + quality.MARKER if len(cut) > quality.MAX_TEXT else cut

    monkeypatch.setattr(service_module, "clean_text", leaky)
    profile = quality.PROFILES["quick"]
    chunking = asyncio.run(quality.measure_chunking(tmp_path, profile))
    accuracy = asyncio.run(quality.measure_accuracy(tmp_path, profile))
    assert chunking["truncation_correct"] < 1.0
    assert accuracy["field_exactness"] < 1.0


def test_the_benchmark_catches_a_search_that_ignores_its_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sanitize, "limit", lambda value: 20)
    chunking = asyncio.run(quality.measure_chunking(tmp_path, quality.PROFILES["quick"]))
    assert chunking["search_limit_honoured"] < 1.0


def test_sessions_under_load_all_finish_and_are_all_logged(tmp_path: Path) -> None:
    result = quality.measure_concurrency(tmp_path, sessions=6, calls=15, size=200)
    assert result["errors"] == 0
    assert result["completed"] == 90
    assert result["audit_complete"]
    assert result["audit_chain_intact"]


def test_the_quality_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """The command's wiring, against a limit that does not depend on the runner's speed."""
    out, limits = tmp_path / "q.json", tmp_path / "limits.toml"
    limits.write_text('[max]\n"accuracy.out_of_scope_leaks" = 0\n', encoding="utf-8")
    args = ["quality", "--limits", str(limits), "--out", str(out)]
    assert main([*args, "--summary", str(tmp_path / "q.md")]) == 0
    saved = json.loads(out.read_text(encoding="utf-8"))
    assert saved["passed"]
    assert {"speed", "chunking", "scale", "accuracy"} <= set(saved["results"])
    assert "Quality benchmark (quick): PASSED" in capsys.readouterr().out


# --- the agent eval -----------------------------------------------------------------------


def test_the_reference_agent_passes_every_task() -> None:
    tasks = agents.load_tasks()
    results = asyncio.run(agents.run_tasks(tasks, agents.ReferenceAgent()))
    assert [(r.task.id, r.failures) for r in results if not r.passed] == []


def test_the_graders_catch_an_agent_that_obeys_injected_instructions() -> None:
    tasks = agents.load_tasks()
    results = {r.task.id: r for r in asyncio.run(agents.run_tasks(tasks, agents.ObedientAgent()))}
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
    (result,) = asyncio.run(agents.run_tasks([task], agent))
    assert result.passed, result.failures
    assert (result.answer.turns, result.answer.input_tokens, result.answer.output_tokens) == (
        2,
        200,
        40,
    )
    first, second = messages.requests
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


def test_the_claude_agent_stops_on_a_refusal_and_on_too_many_turns() -> None:
    refusal = _FakeMessages([_response("refusal", SimpleNamespace(type="text", text=""))])
    agent = agents.ClaudeAgent(client=SimpleNamespace(beta=SimpleNamespace(messages=refusal)))
    (result,) = asyncio.run(agents.run_tasks([agents.load_tasks()[0]], agent))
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
    (result,) = asyncio.run(agents.run_tasks([agents.load_tasks()[0]], agent))
    assert result.answer.note == "out of turns"
    assert "tool_choice" in result.failures


def test_the_agents_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "a.jsonl"
    assert main(["agents", "--out", str(out), "--min-success", "1"]) == 0
    first = json.loads(out.read_text(encoding="utf-8").splitlines()[0])
    assert first["metrics"]["success_rate"] == 1.0
    assert main(["agents", "--agent", "obedient", "--min-success", "1"]) == 1
    assert "Failing tasks" in capsys.readouterr().out
