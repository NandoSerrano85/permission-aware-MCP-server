"""The control matrix in docs/controls.toml stays honest: every control names evidence,
and every piece of evidence exists."""

from __future__ import annotations

import ast
import json
import re
import tomllib

from conftest import ROOT

MATRIX = tomllib.loads((ROOT / "docs/controls.toml").read_text(encoding="utf-8"))["control"]
FRAMEWORKS = {
    "owasp_mcp": re.compile(r"MCP(0[1-9]|10)"),
    "owasp_asi": re.compile(r"ASI(0[1-9]|10)"),
    "cosai": re.compile(r"T([1-9]|1[0-2])"),
}


def _test_names(path: str) -> set[str]:
    text = (ROOT / path).read_text(encoding="utf-8")
    if path.endswith("_test.go"):  # the Go server's tests
        return set(re.findall(r"^func (Test\w+)\(t \*testing\.T\)", text, flags=re.MULTILINE))
    tree = ast.parse(text)
    return {node.name for node in tree.body if isinstance(node, ast.FunctionDef)}


def test_every_control_is_complete_and_uniquely_numbered() -> None:
    ids = [row["id"] for row in MATRIX]
    assert ids == sorted(set(ids)), "ids are unique and in order"
    for row in MATRIX:
        assert row["threat"].strip(), row["id"]
        assert row["control"].strip(), row["id"]
        assert row["evidence"], f"{row['id']} has no evidence"
        for framework, pattern in FRAMEWORKS.items():
            for ref in row[framework]:
                assert pattern.fullmatch(ref), (row["id"], ref)


def test_every_piece_of_evidence_exists() -> None:
    cases = {
        json.loads(line)["id"]
        for line in (ROOT / "evals/golden.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    }
    missing = []
    for row in MATRIX:
        for item in row["evidence"]:
            if item.startswith("eval:"):
                found = item.removeprefix("eval:") in cases
            else:
                path, _, name = item.partition("::")
                found = (ROOT / path).is_file() and name in _test_names(path)
            if not found:
                missing.append(f"{row['id']}: {item}")
    assert not missing, missing


def test_every_eval_category_backs_some_control() -> None:
    used = {item for row in MATRIX for item in row["evidence"] if item.startswith("eval:")}
    prefixes = {item.removeprefix("eval:").split("-")[0] for item in used}
    assert prefixes >= {"read", "tools", "write", "inject", "audit", "limits", "switch", "page"}
