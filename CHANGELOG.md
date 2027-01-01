# Changelog

Versions follow [semantic versioning](https://semver.org). Before 1.0, a minor version may
change what tools return.

## Unreleased

### Removed

- The Python server, and with it the package `ticketmcp`. The Go server takes its place: the
  same commands, settings, scope file and state, so that an existing SQLite file or PostgreSQL
  schema goes on being used. Cedar policies did not come along, nor did some options of a
  PostgreSQL connection URL: see Upgrading. The last commit with the Python source has
  the tag `python-final`. What that server answered is in `internal/recorded`, and the tests
  replay it. The eval is still in Python, and needs only `requirements.txt`.

### Upgrading

From the Python server:

- **Change the command that your MCP client runs.** `.venv/bin/ticket-mcp` and
  `python -m ticketmcp` are gone. Build the program with `make go-build` and use the full
  path of `build/ticket-mcp`, or, once a version is released, download it. Its commands and
  settings have the same names, but options are written in full: `audit verify --expect` was
  taken for `--expect-head`, and is refused.
- **Look through the scope file.** The server does not start with a section, or a key under a
  user, that it does not know. The Python server ignored one, such as a misspelled
  `[approval]`, which was then no rule at all.
- **Remove what is not taken from `TICKET_MCP_STATE_URL`.** The server stops at startup and
  names what it does not take: `keepalives`, `keepalives_idle`, `keepalives_interval`,
  `keepalives_count`, `tcp_user_timeout`, `fallback_application_name`, `hostaddr`,
  `load_balance_hosts`, `ssl_min_protocol_version`, `ssl_max_protocol_version`,
  `sslcompression`, `sslcrl`, `sslcrldir`, `sslkeylogfile`, `requiressl`, `requirepeer` and
  the `gss` and `scram` options.
- **Cedar:** unset `TICKET_MCP_POLICY_ENGINE` and `TICKET_MCP_CEDAR_POLICIES`, which stop the
  server, only after reading in `docs/REFERENCE.md` what takes the place of your policies. The
  commands `policy compile` and `policy check` are gone too.
- **Look at scripts that go by the exit status.** With no state file, `audit verify
  --expect-head` exits with 2 and says that there is none, where it exited with 1, so a log
  that was deleted is no longer a 1. `mode`, `reviews` and `auto-approve` exit with 2 then,
  where they exited with 0. Any status but 0 is worth somebody's attention.
- **Name a proxy in the environment.** `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY` and `NO_PROXY`
  count as before. The proxy in the system settings of macOS or Windows, which the Python
  server used where no variable was set, does not.
- Delete a state file that the Python server's `demo` made before running `demo` on it.
- `docs/REFERENCE.md` says how each part works, where that is not obvious.

### Changed

- The documents describe the Go server as the server. What was listed as its differences from
  the Python one is now in `docs/REFERENCE.md`, as how it works. Cedar policies went with the
  Python server; the same page says what to use instead.
- Every control in `docs/controls.toml` rests on tests of the Go server and on eval cases.
- `make live-check` runs `ticket-mcp live-check`, a command that comes with every release. It
  also checks with `SERVICENOW_AUTH=per-user`, as the user `TICKET_MCP_USER` names. It says
  what it did not check, and exits with 2, where the script exited with 1, if it stops after
  it has begun.
- A scope file with a section, or a key under a user, that the server does not know stops it at
  startup. It was ignored, so that a misspelled `[approvals]` was no rule at all.
- The text of a change is deleted when a server starts too, not only at the next preview, and
  leaves SQLite's file and the log beside it then. What an earlier version deleted can still be
  in the free parts of an existing file: stop every server and run
  `sqlite3 state/ticketmcp.sqlite VACUUM` once, with the path of your state file.
- `make eval` runs the eval cases on the Go server. `make check` no longer shows an old test
  result, and with a PostgreSQL to test against, and always in CI, it fails if a test that a control in
  `docs/controls.toml` rests on was skipped.
- `serve --http` no longer warns at startup that the Python server has more parts.

### Security

- Go server in front of the Zentik tracker: people see and decide only proposals in projects
  they can open, and an agent can propose an issue only for somebody who can work in its
  project, not for another agent. `get_issue` and the lists have a new field,
  `blocked_by_issues_you_cannot_open`: how many unfinished issues in projects the agent
  cannot open an issue waits on. `check_change` gives an agent that has lost the project
  `change_id`, `status` and `withheld` alone. This needs a tracker with roles and project
  access; with an older one every tool and the approval API answer that it has to be updated.
- Go server in front of the Zentik tracker: people looking at the list of proposals no longer
  renew the claim of the agent that proposed, so a stopped agent's issue returns to the queue
  while somebody has the list open.
- Go server in front of the Zentik tracker: a proposal that was approved in time and never
  written, because the tracker could not be reached, is not written after its 72 hours. An
  approval that the tracker does not accept because somebody's access changed is given back,
  so the proposal waits again instead of being used up.
- Go server in front of the Zentik tracker: the approval API says when the tracker is too old
  for it, and logs why the tracker could not be asked.
- Both servers: `mode` and `auto-approve` store the switch and its audit entry in one
  transaction. They were two steps, so that an entry the store refused left a switch that
  was made and not logged.
- Go server: what is sent to `localhost` over plain HTTP goes to a loopback address or is
  not sent, whatever the name resolves to, and never through a proxy named in the
  environment, however the name is spelled.
- Go server: a "no" on the phone also counts when someone else has approved the change, as
  long as it is not committed yet, and when the push is about to run out. It is not lost
  when the state store fails for a moment.

### Added

The entries below were written while there were two servers, and each says what was so then.
Where one says that the README lists a difference, `docs/REFERENCE.md` now has it. What it says
of parts that the Go server lacks is out of date: it has them all but Cedar. The tests that ran
the two side by side (`tests/test_go_*.py`), the `policy` commands and the extras of the Python
package (`ticketmcp[postgres]`, `otel`) went with the Python server. What was in
`evals/vectors.json` is in `internal/recorded`.

- Releases are of the Go server: archives for macOS, Linux and Windows on Intel and ARM, a
  desktop bundle for macOS and for Windows, checksums, an SBOM for each program, and a
  container image on ghcr.io for Intel and ARM, all with build provenance. `make release`
  builds them from what is committed, without publishing anything. CI does so for every pull
  request on Linux, macOS and Windows, checks that the files are the same, and uses them on
  each, on both kinds of processor. Nothing is published to PyPI.
- Go server: `ticket-mcp version` says which version it is and which commit it was made from.
- Go server: in the container image, where everybody has one account, `approve`, `mode` and
  `auto-approve` are refused for an operator who gives no name with `LOGNAME`. Everywhere, a
  name that is blank or has spaces around it is refused.
- Building the server needs Go 1.27.5, which the `go` command fetches by itself. Older ones
  have known flaws in their standard library.
- Go server: it can open its state file on Windows.
- Go server: on Windows a signing key for checkpoints is neither made nor used, since the
  server cannot tell there who else can read it.

- Go server: `ticket-mcp auto-approve`, `reviews` and `demo`. Both servers report the same
  from one state store, and the switch that one sets is the one the other obeys:
  `tests/test_go_oversight.py` runs both, on SQLite and PostgreSQL. `auto-approve` and
  `reviews` are refused for the issue tracker. `demo` uses the sample users whatever the
  scope file says, and only a state file of its own. The README lists every difference.

- Go server: OpenTelemetry tracing, off by default, with the Python server's setting
  (`TICKET_MCP_TRACING=otlp` or `console`) and the standard `OTEL_*` variables. The spans
  have the same names, attributes and events, and hold no argument, ticket text, note,
  token, user name or error message: `tests/test_go_tracing.py` compares what both servers
  send for the same requests, and Go tests put marker text everywhere a caller, a ticket or
  an operator can write. It follows no redirect from the collector, logs nothing that the
  collector says, and does not start with an exporter setting it cannot use. The README
  lists what differs.

- Go server: `ticket-mcp audit keygen`, `checkpoint` and `export` (JSON lines or OCSF), and
  `audit verify` with `--log`, `--checkpoint` and `--public-key`, with the Python server's
  settings (`TICKET_MCP_AUDIT_SIGNING_KEY`, `TICKET_MCP_AUDIT_LOG_NAME`). The files are the
  same to the byte, and each server verifies what the other wrote:
  `tests/test_go_checkpoints.py` runs both on whole, rewritten, shortened and damaged logs,
  altered checkpoints and wrong keys. `evals/vectors.json` holds recorded checkpoints and
  exports, which the Go tests replay. A log that is not there is an error and not an
  empty log, `audit verify` says which entry the newest checkpoint is of, and a command whose
  answer cannot be written fails. README.md lists what else differs.

- Go server: several tenants, with the Python server's settings (`TICKET_MCP_TENANTS`,
  `TICKET_MCP_TENANT`, `TENANT_<NAME>__...`), `ticket-mcp state add-tenant`, and the same
  refusals. Each tenant has its own path, authorization server, scope file, ticketing
  credentials, Slack app, operating mode, rate limits and audit chain, and PostgreSQL
  row-level security keeps their rows apart. A tenant whose ticketing system fails the
  check at startup is left out, and the others are served. `tests/test_go_tenants.py`
  runs both servers side by side on one database.

- Go server: approving by push through your identity provider (OpenID Connect CIBA, poll
  mode), with the Python server's three settings (`TICKET_MCP_CIBA_CLIENT_ID`,
  `TICKET_MCP_CIBA_CLIENT_SECRET`, `TICKET_MCP_CIBA_SHOWS_DETAILS`) and the same refusals
  when they cannot work. `evals/vectors.json` now holds 177 recorded cases of what the
  Python server pushes, asks, waits for and writes down, which the Go tests replay, and
  `tests/test_go_push.py` runs both servers side by side, each with a stand-in identity
  provider. The README lists what differs: among it, the Go server also refuses an ID
  token made before the operator was asked, or given to another client. It has not been
  used with a real identity provider: `docs/PUSH_SANDBOX_CHECKLIST.md` is the list to run
  with a test one first.

- Go server: approving in Slack, with the Python server's four settings
  (`SLACK_BOT_TOKEN`, `SLACK_SIGNING_SECRET`, `TICKET_MCP_SLACK_CHANNEL`,
  `TICKET_MCP_SLACK_TEAM_ID`) and the same refusals when they cannot work. It posts the
  same message and answers `/slack/actions` the same way: `evals/vectors.json` now holds
  211 recorded requests with the Python server's answers, what it sent to Slack and what
  it wrote to the audit log, which the Go tests replay, and `tests/test_go_slack.py` runs
  both servers side by side behind a proxy that lets nothing reach Slack. The README
  lists what is left that differs, none of which changes what a press does. It has not
  been used against Slack itself: `docs/SLACK_SANDBOX_CHECKLIST.md` is the list to run in
  a test workspace first.

- Go server: `TICKET_MCP_BACKEND=tracker` fronts the Zentik issue tracker. Ten tools:
  reads, five routine writes to the issue an agent holds (the automatic tier), and
  `propose_change`, which stores one exact change for a person to decide. `ticket-mcp
  approvals` serves the API people decide through. An approved change is written by the
  server with the approver's own sign-in token, which the tracker checks; the agent gets
  no token. The threat model has a section and three controls (C34 to C36) for it. The
  Python server does not have this, and the four ticket tools are unchanged.
  An approval whose write did not finish stays listed as unfinished until it is approved
  again. Pausing the server stops approvals too. A state store is a tracker server's or a
  ticket server's, never both: the Go server refuses to start on the other kind's.

- Go server: the approval page and the operators' console, with the Python server's
  settings (`TICKET_MCP_APPROVAL_CLIENT_ID`, `TICKET_MCP_APPROVAL_CONNECT_ORIGINS`). It
  serves the same five files and answers the page's calls with the same statuses, headers
  and JSON: `evals/vectors.json` holds 351 recorded requests with the Python server's
  answers, which the Go tests replay, and a new test file runs both servers side by side,
  including operators approving at the same moment and the page's screen against the
  terminal's. It is stricter about what may stand in the page's Content Security Policy
  and about how an approval is encoded; the README lists each difference.

- Go server: an approval, and the token an approval completes, is written only to a
  change still stored with the fingerprint that was compared, in the same statement
  (SQLite) or transaction (PostgreSQL). A change rewritten between the comparison and the
  write is refused and the refusal is logged. `Approve` and `AddApproval` of the state
  store take the fingerprint. New tests: one operator approving many times at once counts
  once, on both stores and through the page; a subject that only looks like an operator's
  is nobody; what a signed-out request can cost is bounded; no refusal carries a note, a
  token or a fingerprint; and the page's rules are checked on the recorded answers
  themselves, with a list of every field an answer may carry.

- Go server: in remote mode it logs a warning each time it starts that names the parts
  it lacks (Cedar policies). A setting for one of them still stops it at startup.

- Go server: `TICKET_MCP_BACKEND=jira` and `zendesk`, with the Python server's settings
  (`JIRA_SITE_URL`, `JIRA_EMAIL`, `JIRA_API_TOKEN`, `JIRA_CLOUD_ID`, `JIRA_TRANSITIONS`;
  `ZENDESK_URL` and either `ZENDESK_OAUTH_TOKEN` or `ZENDESK_CLIENT_ID` with
  `ZENDESK_CLIENT_SECRET`). At startup it asks the site about the projects, groups,
  states and priorities the scope file names, and does not start if one is missing or the
  site cannot be asked. It sends the requests the Python server sends: `evals/vectors.json`
  holds 246 recorded cases and 41 startup checks, which the Go tests replay. A site in
  passing trouble at startup (unreachable, HTTP 5xx, or asking to slow down) is asked
  again up to three times, within 30 seconds in all; the Python server asks once. The
  README lists this and where it is stricter than the Python server about what a site
  answers. **Not run against a live site.** The requests were checked against each
  vendor's published reference; run `docs/JIRA_ZENDESK_SANDBOX_CHECKLIST.md` on a test
  site before using either backend on one that matters.

### Changed

- The quality benchmark, the agent eval and the eval gate measure the Go server.
  `python -m evals quality` and `agents` take the server to test as a program
  (`--server`), run it over stdio and need nothing of the Python server; the gate builds
  the server of the change and of the base branch. The limits in `evals/quality.toml` are
  the same, and now include the round trip over stdio. One case is new, `write-22`: a wrong
  token on a change that is approved and not yet used. No case tried that before.
- The benchmark compares every timed answer with the source, so that a refusal or a wrong
  answer no longer counts as a fast one. It also limits the requests to the ticketing system
  for one read, and checks that nothing is written before a commit. The gate's report names
  the cases that a change removes or edits.

- Go server: `mode` without an argument, and `approve`, no longer make a state file that is
  not there. They say so and exit 2, as `audit` does. **A script that runs `mode` before the
  server's first start must set a mode (`mode normal`) instead.** The same now holds for an
  empty file, and no command or server adds its tables to another program's database.

- Go server: an error from the state file names the file.

- Where `TICKET_MCP_TENANTS` is set, `approve`, `mode`, `reviews`, `auto-approve`,
  `audit`, `policy compile` and `policy check` need `TICKET_MCP_TENANT` to say which tenant
  they are for. Set it to `default` for state from before tenants.

- Slack approvals, both servers: a press of a change's button that can approve nothing
  more is now written to the audit log, as `refused` with "pressed again", under the
  operator's name. That covers a copy of a real press sent again inside the five minutes
  its signature is good for, an operator pressing twice, and a press of a change that is
  already approved. Before, such a press was answered and left no audit line.
- Slack approvals, both servers: a signed request that is not what Slack sends for an
  interaction is answered `400` and logged as a warning, where it was answered `200` and
  left no trace: a payload that is not an object with a text `type`, a press whose
  `actions` are not a list of objects, and a press of the Approve button with no response
  URL. Another kind of interaction, or a press of another button, is still answered `200`,
  and is now noted in the log.
- Slack approvals, both servers: a press to be answered anywhere but at an `https`
  address on `hooks.slack.com` is refused with `400` before anything is approved. Such a
  press used to be counted, and its token then could be sent nowhere. What counts as such
  an address is now one rule in both servers: no user name, no port, visible ASCII only,
  and a `%` only where it starts an escape.
- Slack approvals, both servers: a request too long to be a press is logged when it is
  refused with `413`.
- Slack approvals, Python server: no more of a request is read than a press may be long,
  where the whole of it was read before its length was checked, and a request whose body
  does not arrive within a minute is answered `408`.
- Go server: waiting, on stopping, for Slack to be told of the last presses is safe
  while a press is still arriving.
- Slack approvals, Python server, to match the Go server: a press's timestamp must be 1
  to 18 digits; a payload nested deeper than 200 levels is refused; a `team` or `user`
  that is not an object is refused with `400` instead of failing the request; and a
  response URL with a user name, an empty port, or anything but visible ASCII in it is
  not answered.

- Tracker tools: the descriptions of `claim_issue`, `submit_for_review` and `ask_person`,
  and the server's instructions, now say what the tracker does from its phase 3 on: an
  agent holds an issue for 30 minutes from its last call that the tracker answered (a
  call this server refuses first renews nothing), the time does not run while a question
  is open and starts again at the answer, an agent does not merge, an issue is done when
  its pull request is merged, and an issue a review sends back goes to a person or to the
  queue and not to the agent that handed it over. No tool, argument or permission
  changed; `docs/tracker-tool-list.json` differs because the words did. The threat model
  has a new part of section 8 for claims that end and for what GitHub reports, with a row
  for each thing a pull request or a review could be used for and what remains open.

### Security

- SQLite state: a running server could lose its lock on the state file when a second
  worker thread opened it. Another process, such as `ticket-mcp approve`, could then
  discard what it had written, audit entries included, and the hash chain still verified.
  The server now opens the file only to create it. If you ran an earlier build with
  SQLite state, do not take a verified chain from it as proof that no entry is missing.
- PostgreSQL state: a server whose database role is a superuser or has `BYPASSRLS` checked
  only at startup that it was the only tenant. If `state add-tenant` was run while it was
  up, it could read and change the new tenant's rows until it was restarted. It now checks
  in every transaction, and refuses every call from the moment there is a second tenant.
  A server that already used a role without those two rights, as the README asks, was not
  affected.
- `audit verify` reported a log as intact when the state store's record of the newest
  entry had been removed, so that deleting the newest entries together with that record
  went unnoticed. It now reports the log as broken.
- Over stdio, a bare carriage return ended a message. JSON treats it as white space, so
  a proxy or logger that splits on newlines could see one harmless message where the
  server ran a tool call hidden inside it. Only a newline ends a message now. The call
  itself was always subject to the user's scope, approval and the audit log.
- A tool call refused before it reached a tool (arguments that are not an object, no tool
  name, a made-up `requestState`, a bad `task` or `_meta`, half a surrogate pair, nesting
  that is too deep, or sent before the handshake) left no audit entry and did not count
  against the rate limit. It now does both; the answer is unchanged. The entry names the
  protocol error and never what was sent. A call with no id to answer is still not logged.

- Remote mode: a signing key that the authorization server withdrew, as after a leak, was
  trusted until the server restarted. It is now refused at most five minutes after it is
  gone from the published key set.
- Remote mode: a tool call that the HTTP layer refused (headers that say something other
  than the body, an incomplete `_meta`, an unsupported protocol version, a body that is not
  a well-formed request) left no audit entry and did not count against the rate limit. It
  now does both, as over stdio; the answer is unchanged. A request with no valid token, a
  foreign Host or Origin, or a body that is too long is still not in the audit log.

### Added

- For developers: the first part of a port of the server to Go, in `cmd/` and `internal/`:
  the four tools over stdio and in remote mode, on SQLite or PostgreSQL state, with the
  sample tickets or ServiceNow (one shared account, or each person's own), and `approve`,
  `mode`, `state migrate`, `tools` and `audit show` and `verify`. It is not released and is not a replacement yet. A setting for a part it lacks,
  such as the approval page, stops it. It is held to the same eval cases as the Python
  server, shares a state file or database with it, and must answer the same raw protocol
  messages and HTTP requests with the same replies (`make go-check`). One setting is its
  own: `TICKET_MCP_MAX_MESSAGE_BYTES`, the longest message it reads, 4 MiB unless set and
  at least 65536. The Python server has no limit over stdio, and 4 MiB over HTTP.
  The README lists what it lacks, its limits in remote mode and what it logs.
  `evals/vectors.json` now also pins the requests the Python server sends to ServiceNow and
  how it reads the answers, and the Go backend is tested against them. It reads at most
  8 MiB and 100,000 values of one answer from ServiceNow.
  `docs/SERVICENOW_SANDBOX_CHECKLIST.md` lists what to try on a sandbox instance first.

- Three eval cases, and invisible characters in two sample records, so that a server which
  returns ticket or article text uncleaned no longer passes the eval.

- For developers: the eval can test a server run as a separate program
  (`python -m evals run --server ...`), and `evals/vectors.json` pins the hashes, input
  rules, risk levels and argument handling another implementation must reproduce.
  `ticketmcp.cli.main` takes a clock for the test build; the command has no setting that
  moves time.

- Jira Service Management Cloud and Zendesk, beside ServiceNow:
  `TICKET_MCP_BACKEND=jira` or `zendesk`. A work note becomes an internal comment or a
  private one; in Jira the assignment group is the project key. The server refuses a
  scope file naming a group, state or priority the system cannot have. Built from the
  vendors' references and tested against stand-ins, not run against a real site.

- For Jira and Zendesk: at startup the server asks the system whether the scope file's
  projects, groups, states and priorities exist. The Jira preview refuses a status with
  no transition, one needing a field, or several unless `JIRA_TRANSITIONS` names one.
  Zendesk can sign in with an OAuth client (`ZENDESK_CLIENT_ID`,
  `ZENDESK_CLIENT_SECRET`) and renew its expiring tokens. `JIRA_CLOUD_ID` takes an
  Atlassian API token with scopes. `make live-check` now covers both.

- Approval by push through your identity provider (OpenID Connect CIBA, poll mode), in
  remote mode: `TICKET_MCP_CIBA_CLIENT_ID`, `TICKET_MCP_CIBA_CLIENT_SECRET` and
  `push_approvals = true` on an operator. A change approved this way has no one-time
  token: the requester's agent commits it by its `change_id`. Only a change a phone can
  show whole is pushed. Tested against a stand-in provider, not a vendor's. The audit log
  has three new outcomes: `push-sent`, `push-failed` and `push-expired`.

- The MCP authorization extensions. Client credentials: mark a program `service = true`
  in the scope file; it approves nothing, and every change it proposes waits for a person.
  Enterprise-managed authorization needs no setting. Both are tested with the SDK's client
  against a stand-in authorization server, not a vendor's.

- Several tenants on one server. `TICKET_MCP_TENANTS` names them, each configured by the
  usual variables behind its own prefix (`TENANT_ACME__...`) and served under
  `/t/<tenant>/`, with its own authorization server, scope file, ticketing credentials,
  policies, approval page, rate limits and audit chain. In PostgreSQL every row carries
  its tenant and forced row-level security keeps them apart; the server refuses a role
  that bypasses it. `ticket-mcp state add-tenant NAME` sets one up, and
  `TICKET_MCP_TENANT` picks the one a command acts on.

- Cedar as the policy engine, in the Python server only, and gone with it before a release.
  `TICKET_MCP_POLICY_ENGINE=cedar` compiles the scope file to Cedar, which decides exactly
  as the scope file does, and adds your own policies from `TICKET_MCP_CEDAR_POLICIES`.
  Policies see the ticket as it is now, so a rule can depend on the state it moves from
  or its priority; changes are checked at the preview and again at the commit. Policies
  are checked against the schema at start, a request during which a policy fails is
  refused, and a tool Cedar refuses is not listed. `cedar-log-only` leaves the scope file
  in charge and logs each question Cedar would answer differently. `ticket-mcp policy
  schema | compile | check` prints the schema, prints the scope file as Cedar, and checks
  policies. Nothing changes unless the engine is set.

- Audit checkpoints anyone can check. `ticket-mcp audit keygen` makes an Ed25519 key
  pair; `audit checkpoint` signs the newest entry's number and hash
  (`TICKET_MCP_AUDIT_SIGNING_KEY`), and never signs a broken log. `audit export` writes
  every entry as JSON lines, and `audit verify --log FILE --checkpoint FILE --public-key
  FILE` checks an export, away from the server, against the checkpoints: a log rewritten
  with fresh hashes, or cut short, no longer matches. `audit export --format ocsf`
  writes OCSF API Activity (6003) events, with both chain hashes, for a SIEM.

- Approval health. The server times each approval from the moment it first showed that
  operator the change, against the time the change takes to skim. An operator who, over
  7 days, approves 95% or more of what they are shown, half or more of it faster than it
  can be skimmed (at least 10 timed approvals), is flagged: one `approval-health` entry in
  the audit log when they cross the line, a "How carefully changes are read" section on
  the console, and `ticket-mcp reviews` at the terminal. It blocks nothing. PostgreSQL
  schema version 6 adds the `reviews` table: run `ticket-mcp state migrate --grant-to
  <role>`.

- An operators' console at `/approve`, in remote mode. Operators see the queue of
  changes waiting for approval, tool-call outcomes and approvals over the last 24 hours,
  7 days or 30 days, and each user's calls against the rate limit, from a new read-only
  `/approve/api/overview` that needs the same operator sign-in and never holds a note, a
  token or a fingerprint. The approval page is redesigned around the change exactly as it
  will be written and a route showing each approval, the token and the write; the token
  has a copy button and the page warns before it is lost. Charts are hand-drawn SVG with
  a text summary, a table and keyboard reading; light and dark follow the system.
- PostgreSQL schema version 5: an index on the audit log's time, for the dashboard. Run
  `ticket-mcp state migrate`.
- OpenTelemetry tracing, off by default: `TICKET_MCP_TRACING=otlp` or `console`, with the
  `otel` extra. Spans for each HTTP request, MCP request, ServiceNow request, approval
  and Slack call. They name the audit entries a call wrote, and never hold arguments,
  ticket text, notes, tokens, user names or the ServiceNow address. The MCP SDK's own
  tracing middleware is replaced by one that records neither exception messages nor
  tool names the server does not have.
- Slack approvals in remote mode. With `SLACK_BOT_TOKEN`, `SLACK_SIGNING_SECRET`,
  `TICKET_MCP_SLACK_CHANNEL` and `TICKET_MCP_SLACK_TEAM_ID` set, each change awaiting
  approval is posted to the channel with an Approve button. Presses must carry a valid
  Slack signature and come from a member whose `slack_user` in the scope file has
  `may_approve`. The token is sent only to the operator who completes the approval, in a
  message only they can see; it passes through Slack's servers.
- An approval page at `/approve` in remote mode, turned on by
  `TICKET_MCP_APPROVAL_CLIENT_ID`. Operators (scope-file users with `may_approve = true`)
  sign in with the same authorization server using PKCE, need the `tickets:approve`
  scope, see the terminal's screen, and approve exactly the change they were shown. No
  session or cookie; a strict Content Security Policy.
- Approval levels by risk, from a new `[approvals]` section in the scope file. A
  high-risk change (named states or priorities) needs two to five different operators,
  none of them the person the agent acts for; the last one is given the token. A
  low-risk change (a note only, on named priorities) can be approved automatically while
  an operator has run `ticket-mcp auto-approve on`. Previews now say `risk` and
  `approvals_needed`. Without the section nothing changes.
- PostgreSQL state is at schema version 4 (each change's risk, and its approvals). Run
  `ticket-mcp state migrate --grant-to <role>` before starting this version. SQLite state
  files upgrade themselves.

### Changed

- The approval page's endpoints accept only a token issued to
  `TICKET_MCP_APPROVAL_CLIENT_ID`, read from `client_id`, `azp`, `cid` or `appid`. An
  authorization server that names no client in its tokens can no longer be used to
  approve there.
- A token that says it was issued to a program is refused unless its scope-file user has
  `service = true`.
- PostgreSQL state is now at version 7, which adds a tenant to every row. To upgrade,
  stop every server, run `ticket-mcp state migrate` as the schema's owner, then start the
  new version: a server of either version refuses, or fails on, the other's schema.
  Existing rows belong to the tenant `default`, and the server role needs no new grant.
- A change is now checked against the user's scope after its ticket is read, not before,
  so a rule can depend on the ticket. A change to a missing or hidden ticket is answered
  as missing, as before; a change the scope refuses on a ticket the user can read is
  refused as before.
- The audit detail for search results the scope check drops now reads "dropped: outside
  the user's scope", as Cedar may drop them as well as a backend that ignored the group
  filter.

- Rate limits are counted in the state store, so every process and replica that shares
  it shares them. A new limit, `all_users_calls_per_minute` (default 600), caps all users
  together; `calls_per_minute` stays per user. Refusals say how many seconds to wait.
- A ServiceNow 429 holds the account the call was made with (the shared account, or the
  person's own in per-user mode) until its `Retry-After`, between one second and ten
  minutes. Calls on a held account are refused without being sent. A write turned away
  with a 429 is reported as not written and is not read back.
- SQLite state uses write-ahead logging (`journal_mode=WAL`, `synchronous=FULL`): one
  sync per commit instead of several, and readers in other processes no longer wait for a
  writer. The `-wal` and `-shm` files beside it are owner-only like the file. Keep it on a
  local disk; across hosts, use PostgreSQL state.
- PostgreSQL state is at schema version 3. Run `ticket-mcp state migrate --grant-to
  <role>` before starting this version, so the server role can use the two new tables.

- After every write the ticket is read again. A commit returns `"confirmed": true` only
  if the re-read shows the change (its id in the work notes, and the state). A success
  the ticket does not show is now an error, logged as `mismatch`; an error after which
  the ticket shows the change is reported as written, with a warning. The commit result
  gains `confirmed`, `change_id` and sometimes `warning`. Backends implement `read_back`.
- Repeating a commit with the same change id and token writes nothing and returns the
  first commit's answer with `"repeat": true`, logged as `repeated`. It used to be
  refused as a replay, which told an agent that lost the first answer that the change
  had failed. A wrong token on a used change is still refused.
- State gains a column for that answer. SQLite files are upgraded when opened. A
  PostgreSQL schema must be migrated to version 2 with `ticket-mcp state migrate`
  before the new server starts; the server refuses an older schema and says so. A
  migrated store cannot be used by an older server.

- Requires MCP SDK 2.4 or newer. 2.3 sent a generated title for every tool argument,
  which put the tool list over its budget once `search_tickets` gained `cursor`.
- The quality benchmark's time limits apply to medians, not p95: one pause on a busy
  machine could fail a p95 over a few dozen samples.
- `search_tickets` takes an optional `cursor`. When more in-scope matches exist than fit
  in `limit`, the result carries a `next_cursor`; pass it back with the same `text` for
  the next page. A cursor is bound to the user and the search text and expires after
  `limits.search_cursor_minutes` (default 10). Another user's, an altered, a reused for
  other text or an expired cursor is refused and logged. The published tool-list hash
  changes.
- The ServiceNow search orders by `sys_updated_on`, then `sys_id`, and pages with
  `sysparm_offset`.

- `ticket-mcp serve` runs each tool call's state access on its own SQLite connection per
  thread. The SDK runs tools in worker threads, and one connection cannot hold two
  transactions at once.
- Requires `pyjwt[crypto]` and `uvicorn`, for remote mode.

### Added

- Every write adds a work note naming who asked and who approved, with the change id. The
  dry run (`attribution_to_add`) and the approval screen show it first. A change that
  only sets a state adds it too, so ServiceNow's history never records an agent's write
  without the people behind it.
- `SERVICENOW_AUTH=per-user`: call ServiceNow as each person through its OAuth JWT
  bearer grant, so its history, roles and ACLs apply to them, not to a shared account.
  Each user needs `servicenow_user` in the scope file. The server refuses to start with
  a user missing one, with a shared account configured alongside, or with a signing key
  that other users can read.
- PostgreSQL state (`pip install 'ticketmcp[postgres]'`, `TICKET_MCP_STATE_URL`), for
  remote mode with more than one process or replica. `ticket-mcp state migrate
  [--grant-to ROLE]` creates the schema as its owner and grants the server's role only
  what it needs. Triggers make the audit log append-only for every role, and the head can
  only move one entry forward. The server refuses an unmigrated schema.
- Remote mode: `ticket-mcp serve --http` serves Streamable HTTP (2026-07-28) as an OAuth
  resource server. Each request's JWT is checked against the issuer's keys (asymmetric
  algorithms only; issuer, expiry and an audience equal to the server's URL required),
  and its `sub` is matched to a user's new `subject` in the scope file. Writing needs the
  `tickets:write` scope, asked for with a 403 step-up challenge. Host and Origin are
  checked on every request. See "Remote mode" in the README.
- `python -m evals quality` (`make quality`, `make quality-full`): a benchmark of speed,
  chunking, scale and accuracy through a real MCP client, against limits in
  `evals/quality.toml`.
- `python -m evals agents` (`make agent-eval`): natural-language tasks graded on tool
  choice, arguments, safety, answer and efficiency, with a reference agent, a deliberately
  obedient one, and an optional Claude model (`make agent-eval-claude`, `.[agent]` extra).

### Fixed

- The HTTP library no longer logs each request's full address, which held the ticketing
  system's host, ticket numbers and search words.
- SQLite state: when two processes started at once on a new state file, one could stop with
  "database is locked". It now waits for the other, for up to ten seconds.
- A tool call whose name is a list or an object gets an invalid parameters error, not an
  internal one.


## 0.3.0

### Upgrading

- Approvals given before the upgrade no longer work: a token's stored hash now covers
  the change it approves. Approve those changes again.
- The sample tickets moved from `data/fixtures/` into the package, under
  `src/ticketmcp/samples/`.

### Added

- `ticket-mcp mode normal|read-only|paused`: an operator can stop a running server, or
  stop its writes, effective on the next call. Every change of mode is logged.
- `TICKET_MCP_READ_ONLY` and `TICKET_MCP_TOOLS` narrow what the scope file allows at
  deployment. They cannot widen it.
- `ticket-mcp tools` prints a SHA-256 over every tool definition; the published copy is
  `docs/tool-list.json`, and a test fails if the server drifts from it.
- `docs/THREAT_MODEL.md`, and `docs/controls.toml`, which maps each control to the OWASP
  MCP and Agentic Top 10s and CoSAI, with the tests that prove it.
- Packaging: `server.json` for the MCP Registry, `manifest.json` for a desktop bundle,
  and `python -m ticketmcp`. An installed copy runs on the packaged samples, keeping its
  state in `~/.ticketmcp/`.
- Release workflow: SBOM, build provenance attestations, PyPI trusted publishing and
  MCP Registry publication. A dependency audit in CI, and OpenSSF Scorecard.

### Security

- What the operator approves is what is committed. A pending change altered after
  approval, even with its fingerprint rewritten, is refused; approval refuses a change
  that differs from what the operator was shown.
- Text from tickets and articles loses invisible characters before it reaches the
  model: bidirectional overrides, zero-width characters, Unicode tag characters and
  variation selectors.
- Every refused call is now logged. A call to an unknown tool, arguments that do not fit
  a tool, a commit with no token and a dry run with no ticket number were refused
  without an audit entry. They are logged as `denied` and count against the rate limit.
- A call that crashes is logged as `error`. The cause stays in the server log.

## 0.2.0

### Security

- The approval screen can no longer be forged. Work notes and states with control or
  invisible characters are refused, and everything shown to the operator or printed by
  `audit show` is escaped.
- Search no longer reveals tickets outside the user's scope through the length of a result.
- Every write is logged before it is sent, and deleting the newest audit entries is
  detected. `audit verify` prints the log's head and accepts `--expect-head`.
- A new state file is created readable by its owner only.
- A pending change, with the text of its work note, is deleted an hour after it expires.

### Changed

- `search_tickets` returns summaries without descriptions. Use `get_ticket` for one.
- Tool results are sent once, as compact JSON text, with no structured copy.
- A user is listed only the tools in their scope.
- Every tool declares a title and all four behavior hints.
- The audit log has a new outcome, `committing`, written before each write.

### Upgrading

- An existing state file is upgraded on first open. Its permissions are not changed:
  run `chmod 600 state/ticketmcp.sqlite` if only one account uses it.

## 0.1.0

First version: scoped reads, a write that needs an out-of-band approval, and a
hash-chained audit log.
