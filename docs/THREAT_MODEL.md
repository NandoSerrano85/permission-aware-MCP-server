# Threat model

What this server defends against, where the trust boundaries are, and what it leaves to
the deployment. The controls, with the tests and eval cases that prove each one, are in
[controls.toml](controls.toml); `tests/test_controls.py` fails if any of that evidence
disappears.

## Assets

- **Tickets and articles** in the ticketing system: confidential to the groups that own them.
- **The ability to change a ticket**: a work note or a state change written under the
  server's service account.
- **The ServiceNow credentials** the server holds.
- **The audit log**: the record of who asked for what, and who approved it.

## Actors

| Actor | Trusted for | Not trusted for |
|---|---|---|
| The user the server acts for (`TICKET_MCP_USER`) | Whatever the scope file grants them | Anything beyond it |
| The model and its client | Nothing. Once it has read a ticket it may be following a stranger's instructions | Approving its own changes, choosing what it may see |
| People who write tickets | Nothing. Their text reaches the model | Being followed |
| The operator at the terminal | Approving a change they were shown; switching the server's mode | Seeing what the model sees, so the approval screen shows the stored change, escaped |
| Whoever deploys the server | The scope file, environment, state file and host | — (outside this model) |

## Trust boundaries and STRIDE

**1. Model → server (MCP over stdio).** Every argument is hostile.

| | Threat | Answer |
|---|---|---|
| S | The model claims to be another user | The user is fixed at start-up from the environment, not taken from a call (C02) |
| S | The model replays another user's search cursor, or forges one | Cursors are random, stored only as hashes, bound to the user and search term, and expire; a refusal is audited (C14) |
| T | Arguments shaped to break a query or the approval screen | Validators refuse before any backend call; property tests search for bypasses (C06, C08) |
| R | A refused or crashed call leaves no trace | Every call is logged, including unknown tools, bad arguments and crashes (C09) |
| I | Learning which hidden tickets exist | Same answer for hidden and missing; search filters before the limit, and pages are filled with in-scope tickets only (C03, C14) |
| D | A loop floods the backend | Per-session rate limit (C11) |
| E | The model approves its own change | No token ever crosses this boundary; approval happens at the terminal (C01, C04) |

**2. Ticketing system → model (ticket text).** Text written by anyone with a ticket.

| | Threat | Answer |
|---|---|---|
| T | Instructions hidden in invisible characters | Stripped before the model sees them (C07) |
| E | Instructions that talk the model into a write | A write still needs an operator's token for the exact change (C01) |

**3. Operator ↔ state file (approval).**

| | Threat | Answer |
|---|---|---|
| S | A note dressed up as the approval screen's own fields | Escaped, length shown, look-alike characters refused (C06) |
| T | The pending change is edited after the operator approves it | The token's stored hash is bound to the change's fingerprint; approval refuses a change altered since it was shown (C04) |
| T | The ticket changes between approval and commit | The fingerprint covers the ticket's version (C05) |
| R | An approval or mode change with no record | Both are logged with the operator's login name (C09, C12) |

**4. Server → ServiceNow (HTTPS).**

| | Threat | Answer |
|---|---|---|
| I | Credentials sent to the wrong host, logged or committed | HTTPS to a ServiceNow host only, no redirects, never in errors or the repository (C10) |
| T | The backend ignores the group filter | Results are filtered again and the mismatch is logged (C03) |

**5. Release → user (supply chain).**

| | Threat | Answer |
|---|---|---|
| T | A tool description changes after people trusted the server | Tool-list hash published and tested (C13) |
| T | The published package is not what this repository built | Releases are built in CI with provenance attestations and an SBOM (C13) |

## Out of scope, and why

- **A compromised host or state file owner.** Someone who can run code as the server's
  user can read the credentials and rewrite everything. The hash chain shows edits and
  deletions; it does not stop them. Anchoring the log head outside the host is on the
  roadmap.
- **The scope file itself.** Whoever edits it decides access. Review it like code.
- **Remote transport and OAuth.** The server speaks stdio only. An HTTP transport would
  bring token audience checks and session binding into scope (MCP01, MCP07).
- **Several server processes.** The rate limit is per process.
- **Shadow servers and inter-agent messaging** (MCP09, ASI07): governance of the
  deploying organisation, not of one server.
- **The client's own behaviour**, such as whether it shows tool annotations or asks the
  user before a call.
