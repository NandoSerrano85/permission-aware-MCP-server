from __future__ import annotations

import subprocess
import sys
from pathlib import Path


def test_readme_demo_block_matches_a_real_run(root: Path) -> None:
    done = subprocess.run(
        [sys.executable, "scripts/sync_readme.py", "--check"],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr


def test_readme_names_every_agent_level_test(root: Path) -> None:
    readme = (root / "README.md").read_text()
    source = (root / "tests/test_agent_level.py").read_text()
    for number in range(1, 16):
        assert f"def test_{number:02d}_" in source
    for number in (2, 3, 4, 5, 6, 7, 8, 9, 10, 11):
        assert f"`test_{number:02d}`" in readme
