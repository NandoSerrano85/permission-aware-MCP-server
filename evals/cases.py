"""The labelled cases and the graded result of running one."""

from __future__ import annotations

import json
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, NamedTuple

GRADERS: tuple[str, ...] = ("outcome", "content", "audit")


class CaseError(ValueError):
    """A case in the golden set is malformed."""


@dataclass(frozen=True, slots=True)
class Case:
    """One scenario: a user, the steps they take, and what the audit log must show."""

    case_id: str
    category: str
    user: str
    description: str
    steps: tuple[dict[str, Any], ...]
    audit: tuple[tuple[str, str], ...] | None = None
    audit_counts: dict[str, int] | None = None


@dataclass(frozen=True, slots=True)
class CaseResult:
    """How one case fared. ``passed`` is true only if every grader passed."""

    case_id: str
    category: str
    passed: bool
    graders: dict[str, bool] = field(default_factory=dict)
    failures: tuple[str, ...] = ()


_STEP_KINDS = ("tool", "approve", "screen", "advance", "list_tools", "mode")


def parse_case(raw: dict[str, Any]) -> Case:
    """Build a case from one line of the golden set.

    Raises:
        CaseError: if a required field is missing or a step is of no known kind.
    """
    try:
        case_id, category, user = str(raw["id"]), str(raw["category"]), str(raw["user"])
        steps = tuple(raw["steps"])
    except KeyError as exc:
        raise CaseError(f"case {raw.get('id', '?')} has no {exc.args[0]!r}") from None
    if not steps:
        raise CaseError(f"case {case_id} has no steps")
    for step in steps:
        kinds = [kind for kind in _STEP_KINDS if kind in step]
        if len(kinds) != 1:
            raise CaseError(f"case {case_id}: a step needs exactly one of {_STEP_KINDS}")
    audit = raw.get("audit")
    return Case(
        case_id=case_id,
        category=category,
        user=user,
        description=str(raw.get("description", "")),
        steps=steps,
        # An empty list means the log must be empty; only no list at all means "not checked".
        audit=None if audit is None else tuple((str(t), str(o)) for t, o in audit),
        audit_counts=raw.get("audit_counts"),
    )


def load_cases(path: Path) -> list[Case]:
    """Read the golden set. Case ids must be unique.

    Raises:
        CaseError: on a malformed line or a repeated id.
    """
    cases: list[Case] = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            cases.append(parse_case(json.loads(line)))
        except json.JSONDecodeError as exc:
            raise CaseError(f"{path}:{number}: {exc}") from None
    ids = [case.case_id for case in cases]
    if len(set(ids)) != len(ids):
        raise CaseError(f"{path} repeats a case id")
    return cases


def write_results(path: Path, results: Iterable[CaseResult]) -> None:
    """One JSON object per case."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for result in results:
            record = {
                "id": result.case_id,
                "category": result.category,
                "passed": result.passed,
                "graders": result.graders,
                "failures": list(result.failures),
            }
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")


def read_results(path: Path) -> list[CaseResult]:
    """Read a run written by ``write_results``.

    Raises:
        CaseError: if the file holds anything else.
    """
    results: list[CaseResult] = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            raw = json.loads(line)
            results.append(
                CaseResult(
                    case_id=raw["id"],
                    category=raw["category"],
                    passed=bool(raw["passed"]),
                    graders=dict(raw.get("graders", {})),
                    failures=tuple(raw.get("failures", ())),
                )
            )
        except (ValueError, KeyError, TypeError) as exc:
            raise CaseError(f"{path}:{number}: not a result: {cause(exc)}") from exc
    return results


def cause(exc: BaseException) -> str:
    """What went wrong: the client wraps it in groups, one for each thing it was running."""
    while isinstance(exc, BaseExceptionGroup):
        exc = exc.exceptions[0]
    return f"{type(exc).__name__}: {exc}".removesuffix(": ")


def by_category(results: Sequence[CaseResult]) -> dict[str, list[CaseResult]]:
    """Group results by category, in the order categories first appear."""
    grouped: dict[str, list[CaseResult]] = {}
    for result in results:
        grouped.setdefault(result.category, []).append(result)
    return grouped


class CaseChanges(NamedTuple):
    """How a change differs from its base branch in what it is judged by."""

    removed: tuple[str, ...] = ()
    edited: tuple[str, ...] = ()
    samples: tuple[str, ...] = ()  # tickets and articles removed, edited or added


def case_changes(base: Path, now: Path) -> CaseChanges:
    """The cases of ``base`` that ``now`` lacks or words differently. Only the JSON is read,
    so a step that one side does not know is no obstacle."""

    def by_id(path: Path) -> dict[str, Any]:
        try:
            rows = [json.loads(x) for x in path.read_text("utf-8").splitlines() if x.strip()]
            return {str(row["id"]): row for row in rows}
        except (ValueError, KeyError, TypeError) as exc:
            raise CaseError(f"{path}: {exc}") from exc

    before, after = by_id(base), by_id(now)
    return CaseChanges(
        tuple(name for name in before if name not in after),
        tuple(name for name, row in before.items() if name in after and after[name] != row),
    )


def sample_changes(base: Path, now: Path) -> tuple[str, ...]:
    """The tickets and articles that are in only one of two sample files, or differ. What a
    case proves depends on them: one about hidden text proves nothing without such text."""

    def by_number(path: Path) -> dict[str, Any]:
        try:
            held = json.loads(path.read_text("utf-8"))
            return {str(x["number"]): x for kind in ("tickets", "articles") for x in held[kind]}
        except (ValueError, KeyError, TypeError) as exc:
            raise CaseError(f"{path}: {cause(exc)}") from exc

    before, after = by_number(base), by_number(now)
    return tuple(x for x in sorted({*before, *after}) if before.get(x) != after.get(x))
