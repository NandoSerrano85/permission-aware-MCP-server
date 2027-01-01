"""The server programs that the tests run, and where the repository is.

``TICKET_MCP_TEST_GO_SERVER`` names the test build, and the release build is beside it, as
``make go-build`` leaves them; ``make test`` sets it. Without it, the tests that run a server
are skipped.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
TEST_BUILD = os.environ.get("TICKET_MCP_TEST_GO_SERVER", "")
RELEASE_BUILD = str(Path(TEST_BUILD).parent / "ticket-mcp")
needs_server = pytest.mark.skipif(
    not TEST_BUILD, reason="TICKET_MCP_TEST_GO_SERVER is not set: run make test"
)
