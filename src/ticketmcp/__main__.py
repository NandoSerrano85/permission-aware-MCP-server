"""`python -m ticketmcp`: the same commands as `ticket-mcp`; with none, serve over stdio."""

import sys

from ticketmcp.cli import main

sys.exit(main(sys.argv[1:] or ["serve"]))
