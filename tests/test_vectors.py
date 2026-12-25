"""The golden vectors a port is checked against stay true to this server."""

import copy
import json
from pathlib import Path

import pytest

from evals.__main__ import main
from evals.vectors import PATH, build, differences, render


@pytest.fixture(scope="module")
def current() -> dict:
    return build()


@pytest.fixture(scope="module")
def written() -> dict:
    return json.loads(PATH.read_text(encoding="utf-8"))


def test_the_committed_vectors_match_the_code(current: dict, written: dict) -> None:
    assert differences(current, written) == [], "run: python -m evals vectors"


def test_every_kind_of_change_is_noticed(current: dict, written: dict) -> None:
    changed = copy.deepcopy(written)
    changed["audit_chain"][0]["hash"] = "0" * 64
    changed["tool_arguments"].pop()
    changed["extra"] = []
    assert differences(current, changed) == ["audit_chain", "tool_arguments", "extra"]


def test_unicode_tables_are_compared_only_between_the_same_versions(
    current: dict, written: dict
) -> None:
    changed = copy.deepcopy(written)
    changed["unicode"]["version"] = current["unicode"]["version"]
    changed["unicode"]["not_printable"] = []
    assert differences(current, changed) == ["unicode"]
    changed["unicode"]["version"] = "1.0.0"
    assert differences(current, changed) == []
    del changed["unicode"]
    assert differences(current, changed) == ["unicode"]


def test_no_library_version_is_written_into_the_vectors() -> None:
    assert "pydantic" not in PATH.read_text(encoding="utf-8")


def test_the_file_is_plain_ascii_and_says_it_is_synthetic(written: dict) -> None:
    """Hidden characters stay escaped, where an editor cannot silently change them."""
    text = PATH.read_text(encoding="utf-8")
    assert text.isascii()
    assert "Synthetic" in written["about"]
    assert json.loads(render(written)) == written


def test_check_on_the_command_line(
    written: dict, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "vectors.json"
    assert main(["vectors", "--out", str(path)]) == 0
    assert main(["vectors", "--check", "--out", str(path)]) == 0
    broken = dict(written, risk={})
    path.write_text(render(broken), encoding="utf-8")
    assert main(["vectors", "--check", "--out", str(path)]) == 1
    assert "no longer matches the code: risk" in capsys.readouterr().err
