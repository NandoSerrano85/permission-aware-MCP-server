"""The Python server as the eval runner needs it. A test build: never shipped.

``python -m evals.testserver <ticket-mcp arguments>`` is ``ticket-mcp`` with two
differences:

- it reads the time from the file ``TICKET_MCP_TEST_CLOCK_FILE`` names, which holds
  seconds since 1970;
- its stdio server starts for a user the scope file does not list, so that a case can
  show such a user is offered nothing and refused everything.

``ticket-mcp`` itself has no setting that does either, and ``evals/`` is in none of the
packages built from this repository. A server in another language offers the same in
its own test build, reading the clock file again on every use of the time; the Go one also
lets a run bring its own tickets and see what was asked for (``process.py``).
"""

from __future__ import annotations

import os
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from ticketmcp import cli

CLOCK_FILE = "TICKET_MCP_TEST_CLOCK_FILE"


def file_clock(path: Path) -> Callable[[], float]:
    """The time written in ``path``, read afresh on every call."""
    return lambda: float(path.read_text(encoding="ascii"))


def main(argv: Sequence[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    configured = os.environ.get(CLOCK_FILE)
    if not configured:
        print(f"error: this test build needs {CLOCK_FILE}", file=sys.stderr)
        return cli.EXIT_ERROR
    if "--http" in arguments:
        print("error: remote mode has no movable clock", file=sys.stderr)
        return cli.EXIT_ERROR
    return cli.main(arguments, clock=file_clock(Path(configured)), any_user=True)


if __name__ == "__main__":
    sys.exit(main())
