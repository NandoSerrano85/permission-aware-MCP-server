"""Regenerate the demo block in README.md from a real run of `ticket-mcp demo`.

    python scripts/sync_readme.py          rewrite the block
    python scripts/sync_readme.py --check  exit 1 if README.md is out of date

Change ids and argument hashes are random per run, so they are masked before the
output is stored or compared.
"""

from __future__ import annotations

import io
import re
import sys
import tempfile
from contextlib import redirect_stdout
from pathlib import Path

from ticketmcp.cli import main as cli_main

ROOT = Path(__file__).resolve().parent.parent


def demo_output() -> str:
    """Run the demo into a scratch state file and mask what differs between runs."""
    buffer = io.StringIO()
    with tempfile.TemporaryDirectory() as scratch, redirect_stdout(buffer):
        cli_main(["demo", "--state", str(Path(scratch) / "demo.sqlite")])
    text = re.sub(r"chg_[A-Za-z0-9_-]{16}", "chg_XXXXXXXXXXXXXXXX", buffer.getvalue())
    return re.sub(r"args [0-9a-f]{10}", "args xxxxxxxxxx", text)


def render(readme: str) -> str:
    block = "```text\n" + demo_output() + "```\n"
    pattern = re.compile(r"(<!-- BEGIN:demo -->\n).*?(<!-- END:demo -->)", flags=re.DOTALL)
    if not pattern.search(readme):
        raise SystemExit("README.md has no demo block")
    return pattern.sub(lambda m: m.group(1) + block + m.group(2), readme)


def main() -> int:
    path = ROOT / "README.md"
    current = path.read_text(encoding="utf-8")
    updated = render(current)
    if "--check" in sys.argv:
        if current != updated:
            print("README.md is out of date; run: make readme", file=sys.stderr)
            return 1
        return 0
    path.write_text(updated, encoding="utf-8")
    return 0


if __name__ == "__main__":
    import os

    os.chdir(ROOT)
    sys.exit(main())
