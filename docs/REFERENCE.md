# Reference

The limits, the exact behaviour and the edges of each part of the server. The
[README](../README.md) says what each part is for and how to set it up; this page is for
running it, and for finding out why it refused something.

- [Command line](#command-line)
- [The tools and the scope file](#the-tools-and-the-scope-file)
- [Remote mode](#remote-mode)
- [Several tenants](#several-tenants)
- [The approval page](#the-approval-page)
- [Slack](#slack)
- [Push approvals](#push-approvals)
- [ServiceNow](#servicenow)
- [Jira Service Management and Zendesk](#jira-service-management-and-zendesk)
- [Tracing](#tracing)
- [The audit log, exports and checkpoints](#the-audit-log-exports-and-checkpoints)
- [Automatic approval, reviews and the demo](#automatic-approval-reviews-and-the-demo)
- [In front of the Zentik tracker](#in-front-of-the-zentik-tracker)

## Command line

`ticket-mcp --help` lists the commands, and `--help` after any of them prints the same.
Options are written in full; `--` alone is not understood.

| Exit status | Meaning |
|---|---|
| 0 | It did what was asked |
| 1 | The audit log or a checkpoint is broken (`audit verify`, `audit checkpoint`), or the live check found something that needs attention. Nothing else |
| 2 | An error, with a message on standard error |

- An answer that could not be written whole, to a full disk for example, is an error for
  every command but `serve`. What the command did stands: a mode that was set stays set.
  `approve` stops if the change could not be shown. An output that is closed (`>&-`) is not
  noticed.
- `mode`, `auto-approve` without an argument, `reviews`, `approve` and `audit` make no state
  file where there is none, or an empty file: they say so and exit 2, since what they would
  show is not what a running server uses. Switching something makes the file, with a note on
  standard error.
- A state file that cannot be used is named in an error of one line. Another program's
  SQLite database is one, and gets no tables of this server's.
- An account name that is not UTF-8 can switch and approve nothing.
- An operator is who `LOGNAME`, `USER`, `LNAME` or `USERNAME` says, the first that is set, or
  else the account's name. Nothing checks it, and `may_approve` is not asked for in a
  terminal. So "different operators" means different names there, and whoever has a shell on
  the state can give two. On the approval page, in Slack and by push an operator is who
  signed in. In the container image, where everybody has one
  account, a name has to be given with `LOGNAME`. A name that is blank or has spaces around it
  is refused.
- `ticket-mcp version` names the commit that the program was made from, or the version that
  `go install` fetched.
- The names of files are printed with characters that do not print made visible.

**Cedar.** Earlier versions, written in Python, could decide with [Cedar](https://www.cedarpolicy.com)
policies. This server cannot: the scope file alone decides. `serve` refuses to start while
`TICKET_MCP_CEDAR_POLICIES` is set, or `TICKET_MCP_POLICY_ENGINE` to anything but `scopes`,
because starting would leave off a rule somebody relies on. A setting that is empty or only
spaces counts as not set. Three common rules, and what comes nearest:

| The rule | Instead |
|---|---|
| A critical ticket's state is left to people | Nothing forbids it here. `high_risk_priorities` under `[approvals]` has two to five operators approve it first, none of them the person who asked; the agent still makes the change, and a note on such a ticket needs them too |
| Nobody closes a ticket through an agent | Leave the state out of `may_set_states`. `high_risk_states` does not forbid it: it asks for more approvals |
| No move from one state straight to another | A rule in the ticketing system. The server reads the ticket again after each write and reports one that did not land |

Cedar could also hide a ticket from reads and from search by any of its fields. Here only a
user's groups and tools do that, and nothing replaces the rest.

## The tools and the scope file

| What | Limit |
|---|---|
| A search term | 100 characters |
| Results of one search | 20, and a cursor for more |
| A work note | 2,000 characters |
| A state | 40 characters |
| The text of a ticket or an article in an answer | Cut at 2,000 characters, and marked as cut |

`[limits]` in the scope file, and what holds without it:

| Key | Default |
|---|---|
| `calls_per_minute` | 60 for each user |
| `all_users_calls_per_minute` | 600 for all together |
| `pending_change_minutes` | 10, in which a change can be approved and committed |
| `approval_token_minutes` | 5 |
| `search_cursor_minutes` | 10 |

The server does not start with a section it does not know, or with such a key in `[limits]`, in
`[approvals]` or under a user, since a misspelled one would turn off what it was meant to say.

`TICKET_MCP_STATE_SCHEMA` names the PostgreSQL schema that holds the state, `public` unless
set. Set and empty, it is refused.

## Remote mode

| What | Limit | When it is passed |
|---|---|---|
| Request body | `TICKET_MCP_MAX_MESSAGE_BYTES`, 4 MiB unless set, and at least 65,536 | `413` |
| Request headers | 64 KiB, and a few more that the HTTP library allows | `431` |
| Sending the headers | 10 seconds | The connection is closed |
| Sending the whole request | 1 minute | `408` |
| Reading an answer | 30 seconds | The connection is closed |
| An idle connection | 2 minutes | The connection is closed |
| A signing key since it was fetched | 5 minutes | The keys are fetched again; a withdrawn key is refused |
| Stopping (`SIGTERM`, `SIGINT`) | 30 seconds for requests under way | They are cut off, and the exit status is 2 |

`TICKET_MCP_ALGORITHMS` lists the signature algorithms a token may have, separated by commas:
`RS256,ES256` unless set. Only asymmetric ones are accepted.

Stopping ends open subscriptions at once. A second signal ends the server at once.

It logs one line for each request: method, path, status, user, time taken and the
client's address. It never logs a header or a query, so never a token. The user is a name
from the scope file. A token whose subject is in no scope file is logged as `unmapped`;
its subject is in the audit log only. The path is cut to 200 characters, and a method
that is not a usual one is logged as `OTHER`.

In the text of a ticket or an article, half of a surrogate pair, which JSON can spell and no
text can hold, is shown as U+FFFD, the mark for a character that could not be read.

`--host` opens the kind of address that it names and no other: `0.0.0.0` is every IPv4
address of the machine, and `::` every IPv6 address.

## Several tenants

- Every tenant's settings are checked before anything is opened. The tenants are then set up
  at the same time, so that one slow ticketing system does not add to another's wait, and
  closed at the same time.
- A tenant whose ticketing system fails the check at startup is left out, and so is one that
  uses push approvals when its identity provider cannot be reached, answers HTTP 5xx or says
  to slow down. The provider is asked again first, up to three times, after half a second,
  one second and two; a server for one tenant asks again too, and then stops. Any other
  answer that is not a discovery document this server can use stops it.
- A tenant that is left out is logged as an error with its name in `tenant`, and the line
  that says what is served names only the tenants that are.
- `/t/acme` is `404`, not a redirect to `/t/acme/`. So are `/t/acme/mcp//`, the metadata
  path with `//` at its end, and `/t/acme/.well-known/oauth-protected-resource/t/acme/mcp`.
- `mode` and `auto-approve` name the tenant they change, and say so when that tenant is not
  in `TICKET_MCP_TENANTS`.
- When the database refuses `state add-tenant`, the error gives PostgreSQL's code.
- A tenant cannot have the issue tracker (`TICKET_MCP_BACKEND=tracker`).

## The approval page

The page shows the screen that `ticket-mcp approve` prints.

- An origin in `TICKET_MCP_APPROVAL_CONNECT_ORIGINS` must be `https`, a host and at most a
  port, in the characters of a host name (`*` for a wildcard). One with a query, a
  fragment, a user name or other punctuation stops the server at startup, because it
  would be written into the page's Content Security Policy as it is. With the page on, the
  issuer's address must have a plain host too, for the same reason.
- An approval must be UTF-8 JSON nested no deeper than 200 levels. Another encoding, a
  byte order mark or deeper nesting is answered `400`. One that takes longer than a minute
  to arrive is answered `408`.
- `tz` on `/approve/api/overview` is read in the digits 0 to 9 only.
- `/approve` followed by an encoded line break is `404`.

An approval, and the token an approval completes, is written only to a change that is still
stored with the fingerprint that was compared: in SQLite the comparison is part of the
statement that writes, and in PostgreSQL both happen in one transaction that holds the
change's row. A change rewritten in between is refused with "this change was altered after
it was shown; nothing was approved", and the refusal is in the audit log. An operator is
whoever the scope file gives the token's `sub` to, compared exactly: nothing is trimmed
or folded, so a subject that only looks like an operator's is nobody, and two users may
not share a subject. One operator approving twice counts once, however close together.

Before anyone has signed in, the server reads a request's path, its `Authorization` header
and, with tracing on, its `Traceparent`, and nothing else: the query and the body are not read, the access log keeps 200
characters of the path and no header, and nothing is written to the audit log. The page's
API sends no `Access-Control` header and sets no cookie, so a page on another site cannot
call it with an operator's sign-in.

## Slack

No test reaches Slack: in the tests a stand-in takes its place. So nothing here shows that
Slack accepts the message or delivers the token.
[SLACK_SANDBOX_CHECKLIST.md](SLACK_SANDBOX_CHECKLIST.md) is how to find out, in a test
workspace: **it has not been run.**

- Until a request's signature has been checked the server reads at most 64 KiB of it and two
  of its headers, and nothing from the store.
- A call to Slack takes at most 10 seconds in all. At most 1 MiB of Slack's answer is read,
  and at most 64 characters of the reason Slack gives are logged. The host that is called for
  an answer is the server's own constant, not the text the press named.
- A change id in a press that is not shaped like one is answered as unknown, without a
  look in the store.
- `/slack/actions/` redirects to the address without the slash.
- The server does not start with Slack's settings and `TICKET_MCP_BACKEND=tracker`, whose
  proposals are decided in the tracker.
- Told to stop, it first finishes telling Slack what it has already decided.

## Push approvals

**No test asks a real identity provider, and the server has not been used with one**:
[PUSH_SANDBOX_CHECKLIST.md](PUSH_SANDBOX_CHECKLIST.md) is the list to run with a test
provider first.

What is asked and how:

- Asking the identity provider one thing may take 10 seconds in all, and an answer may be
  1 MiB long and hold 10,000 values. An answer past either is refused like any other bad
  answer.
- An interval between questions longer than 300 seconds is waited for only that long,
  which is as long as any push lasts. A number of seconds that is not a number gives the
  usual one.
- `login_hint` and `authorization_details` are JSON written without spaces.
- What goes to `localhost` goes to a loopback address or is not sent, and never through a
  proxy named in the environment.
- A question to the provider that fails is in the log, also when the next one succeeds. A
  state store that cannot be read is read again until the push runs out, and does not count
  as a fault of the provider's.
- If the state store fails after one of two pushes was sent, the preview says that one was.
- Push approvals with `TICKET_MCP_BACKEND=tracker` stop the server at startup.

What a "no" does:

- A rejection closes the change for as long as it is not committed, and pauses pushes for the
  one who asked. Each step is tried up to five times if the state store fails, a second later
  and then twice as long each time, and the others still happen. Nothing is tried again once
  the answer is 30 seconds old, or 5 while the server is stopping. The audit log says so if
  the change could not be closed, or was committed first, or if pushes could not be paused.
  An approval on the phone, and what the audit log says of how a push ended, are tried again
  likewise, so a line can be there twice.
- If the change is approved some other way while the phone still asks, the server goes on
  asking for the phone's answer. A "no" still closes the change until it is committed. Once
  it is committed the server asks one more time, and a "no" then only pauses pushes. This
  holds for the operator who gave that approval too, so to be rid of a prompt that is no
  longer needed, let it run out. Until then, or until the change is committed, no other push
  goes to that phone. The audit log says that the "no" overrules the approval.
- A "no" that the server reads at least three seconds before the push runs out is a rejection.
  Read later, it is not: some providers, Auth0 among them, use the same answer for a request
  that ran out. Setting the machine's clock back while a push waits does not move that line.
  Setting it forward can end a push early, which the audit log calls `push-expired`.
- A commit that comes just as an operator says no is told that the change was rejected, and
  not that it is being committed.

What counts as a "yes":

- An ID token made more than 30 seconds before the operator was asked is refused, and so is
  one whose `azp` names another client. The log says why an ID token was refused. It never
  holds the token.
- An ID token that comes for a change already approved some other way is still checked, and
  one for the wrong person is in the audit log.

## ServiceNow

No test reaches a real instance, so none shows that an instance accepts these requests:
[SERVICENOW_SANDBOX_CHECKLIST.md](SERVICENOW_SANDBOX_CHECKLIST.md) lists what to try on a
sandbox before relying on it.

- The server does not start with `SERVICENOW_AUTH=per-user` unless `SERVICENOW_CLIENT_ID`,
  `SERVICENOW_CLIENT_SECRET` and `SERVICENOW_JWT_KEY_ID` are all set, and says which
  are needed.
- ServiceNow has 15 seconds to connect and to start answering, and 60 seconds for a
  whole call. No redirect is followed, from the token endpoint either.
- At most 8 MiB of an answer is read, and 64 KiB of one from the token endpoint. An
  answer that says it is longer is not read at all. At most 100,000 values are decoded
  from one answer, which is far more than a page of twenty records holds. Past either
  limit the call is refused as an unexpected response. Reading the longest answer takes
  about four times its length in memory, 32 MiB, while the call lasts. Only the rate
  limits bound how many calls run at once, so allow for that many.
- An answer whose rows or fields are not in the shape of a ticket is refused as an
  unexpected response. A ticket can be read whatever its `sys_id`, but a change is written
  only to one whose `sys_id` is letters, digits, hyphens and underscores. ServiceNow
  makes them of 32 letters and digits; one set by hand with another character in it is
  refused before anything is written.

## Jira Service Management and Zendesk

**They have not been run against a real site.** Their tests use a stand-in. The requests and
the answers they expect were checked against each vendor's published reference, which found
nothing to change and left some things the references do not say. Run
[JIRA_ZENDESK_SANDBOX_CHECKLIST.md](JIRA_ZENDESK_SANDBOX_CHECKLIST.md) on a test site before
pointing either backend at a site that matters.

The limits above on time, on an answer's length and on redirects apply to them too.

**The check at startup** asks little of the site. For Jira it is one request for each project
the scope file names, one more for each of those that is a service desk, and one for the
priorities if a risk rule names any. For Zendesk it is one request for each hundred groups
the account has, and one for a token if it signs in as an OAuth client. A site in passing
trouble is asked again: when it cannot be reached, answers HTTP 5xx or says to slow down,
the server waits and asks again, up to three times in the whole check, after half a
second, one second and two, or after as long as the site says if that is longer. It waits
30 seconds in all at most. It does not ask again when the site took the whole time allowed
to answer, or when asking again would not help: an account that is refused, a redirect, an
answer in the wrong shape. Then it stops and says why. With several tenants, each is given
this time at once, and one that fails is left out instead. Under a supervisor that restarts
it, set a delay between restarts. After startup a call that failed is not made again, so that
no change is written twice. The one exception is an answer of 401 where the server can fetch a
new token: it does so once and sends the call again, since a 401 means that nothing was done.

What they accept:

- An id that Jira or Zendesk sends is checked before it goes into a request's path. A
  Jira issue id must be letters, digits, hyphens and underscores, and a Zendesk ticket id
  a whole number of at most twelve digits. Anything else is refused as an unexpected
  response before a request is made.
- A Zendesk ticket's or group's id must be a whole number in the answer. An id sent as
  text, or with a decimal point, is an unexpected response, and so is a list or a record
  where text is expected.
- A Zendesk article keeps nothing of a script or a style sheet. One with `<script/>` or
  `<style/>`, the tag written as its own end, has what follows it left out, as a browser
  would.
- White space before a site address is dropped, and a line end after it, such as the one a
  secret file ends with. A space after it is refused, and so is a host that is not a host
  name.

## Proxies

What the server asks of a ticketing system, Slack, an identity provider or a trace collector
goes through the proxy that the environment names: `HTTPS_PROXY` or `HTTP_PROXY` by the kind of
address, `ALL_PROXY` where that one is not set, and `NO_PROXY` for the hosts to reach without
one. In small letters they count first. They are read once, when the server starts. What is
set in macOS or Windows itself is not used, and what goes to this machine never goes through a
proxy.

## Tracing

Nothing needs installing, and `TICKET_MCP_TRACING` is the only setting of this server's own.
The standard `OTEL_*` variables do the rest.

What a caller chooses freely stays out of the spans: a method, a notification or a tool this
server does not know is recorded as `unknown`, a request's id only when it is a number of up
to 20 digits or a UUID, and a `tracestate` not at all. The exception is the two ids in a
`traceparent`, 24 bytes that say which trace a request belongs to.

- When a request ends with a JSON-RPC error, `error.type` is its code.
- A subscription that the client cancels, or that ends with the session, is not marked
  failed.
- Calls to the issue tracker (`TICKET_MCP_BACKEND=tracker`) have no span of their own.
- Every request is recorded unless `OTEL_TRACES_SAMPLER` says otherwise. A caller's
  `traceparent` can say that the caller does not record the trace. That is followed only
  with one of the `parentbased_` samplers. `traceidratio` picks by the trace's id, so a
  caller that chooses the id can choose whether its request is picked.
- A `traceparent` is ignored when it has flags that version 00 of the standard does not
  define, white space or a line end around it in `_meta`, or when the header is sent twice.
  One that is well formed is always followed: `OTEL_PROPAGATORS` is not read.
- With several tenants, a request for none of them and one for a tenant's metadata have
  spans too. Neither names the path unless it is the server's own.
- A setting of the exporter that cannot be used stops the server at startup, with an error
  that names the variable and not its value: an address that is not `http` or `https` or
  that holds a user name, a query or an impossible port, headers that are not `name=value`
  or that say how the body is sent (`Content-Type`), a file of certificates of which one
  cannot be read, a compression other than `gzip` or `none`, an unknown sampler, and a
  number out of range in an `OTEL_BSP_*` or `OTEL_*_LIMIT` variable. Credentials for a
  collector go in `OTEL_EXPORTER_OTLP_HEADERS`. One message is not this server's: a library
  reads the `OTEL_*_LIMIT` variables as the program loads, and prints one that is not a
  number, with its value, whatever the command and with tracing off too.
- Spans are sent again after HTTP 429, 502, 503 and 504, and when no connection could be
  made or the collector closed it. The waits begin at about a second and double, and are
  longer if `Retry-After` asks for it, up to 10 minutes. `OTEL_BSP_EXPORT_TIMEOUT` (30
  seconds) is for how long that goes on with one batch, and `OTEL_EXPORTER_OTLP_TIMEOUT`
  (10 seconds) is for one request; both are in milliseconds, as the standard has it. A
  collector that is connected and does not answer in time is not asked again.
- The variables for a proxy count here too, but not for a collector on this machine. The log has a warning when `OTEL_EXPORTER_OTLP_HEADERS` is sent over `http` to
  another machine.
- A redirect from the collector is not followed: the spans are lost and the log says why.
  An answer that says 200 and is not a collector's, such as a page to sign in on, is logged
  too. No line in the log holds the collector's address or anything it answered.
- Spans that are dropped, because more end than can be sent, are counted in the log.
- With `OTEL_SDK_DISABLED=true` tracing stays off, and the log says so.
- When the server stops it sends the spans it still has, once and for up to 5 seconds, also
  to a collector that asked to be left alone. Over stdio that is when its standard input
  closes: a signal ends it at once, and the spans of the last few seconds are lost.
- `console` writes one line of JSON for each span.

## The audit log, exports and checkpoints

- An export or a checkpoint that is not UTF-8, is nested deeper than 200 levels, names a
  field twice, or has half a surrogate pair or a number of an entry beyond 64 bits is refused
  (exit status 2), and so is a checkpoint file of more than 64 KiB. So is an export with a
  time that is not a number with a decimal point or an exponent, or that is too large, and
  one with a line longer than 16 MiB. A signature has one spelling: the bits that its last
  character has to spare must be zero.
- `--after-seq` and the number in `--expect-head` are read in the digits 0 to 9 only, with a
  sign for the first, up to 64 bits.
- An empty log is signed with a warning, because its checkpoint matches every log.
- `audit verify` names the log that each checkpoint says it is of, so that a checkpoint of
  another log can be told from a rewritten one. It also says which entry the newest
  checkpoint is of, since that one cannot show that newer entries were removed.
- An option that the action does not use is refused, such as `audit export --out FILE`.
- The signing key must be a file, not a pipe. A public key may come through a pipe. A key
  is looked for in the first 64 KiB of its file, and its lines must not be indented.
- `audit keygen` refuses to write both keys to one file.
- In OCSF events, tools of the issue tracker map to List, Read or Update, and a person's
  decision on a proposal to Other.

Exports and checkpoints made by the earlier Python versions verify here, and the other way
round.

## Automatic approval, reviews and the demo

- `auto-approve` and `reviews` are refused with `TICKET_MCP_BACKEND=tracker`, where a person
  decides on every proposal and neither has anything to act on. The same goes for a
  tenant whose own setting says that.
- `demo` always uses the sample users, whatever scope file is set or in the checkout.
- `demo` runs on a file of its own (`state/demo.sqlite` unless told otherwise): a new or
  empty one, or one that an earlier run of this command made and marked. It leaves any other
  as it is, because its made-up approvals could not be taken out of a real log. To read one
  that a running or a killed server left a write-ahead log beside, SQLite may make that log's
  index (`-shm`) again.
- No server starts on the demo's file. `audit` reads it, with a note on standard error
  that it is the demo's, and `audit checkpoint` does not sign it.
- `demo` can be run on its file any number of times. Each run is dated after the ones that
  have ended. It refuses a file that an earlier Python version's demo made: delete it first.

## In front of the Zentik tracker

The server can also front [Zentik](https://github.com/NandoSerrano85/Zentik), an
issue tracker where people and agents share a queue, instead of a ticketing system. With
`TICKET_MCP_BACKEND=tracker` it offers ten other tools and none of the four
ticket tools ([tracker-tool-list.json](tracker-tool-list.json)):

| Tools | What happens |
|---|---|
| `find_ready_issues`, `search_issues`, `get_issue`, `check_change` | Reads. Issue text comes back cleaned and labelled as data. |
| `claim_issue`, `release_issue`, `add_comment`, `submit_for_review`, `ask_person` | The automatic tier: written at once, and only to the issue the agent holds. The list is fixed in code. |
| `propose_change` | Writes nothing. Stores one exact change (a new issue, closing one, a field, a blocker) for a person to decide. |

A person decides a proposal through `ticket-mcp approvals`, a small HTTP API the tracker's
web app calls with that person's own sign-in token. They are shown each field's old value
beside the new, built from the stored proposal; the agent's reason is shown as its words,
unchecked. On approval the server has the tracker write the change. The agent is never
given a token: the tracker writes a risky change only when the request carries the token
of a person named as an approver, and checks it itself. A proposal is void once a field it
touches changes, expires after 72 hours, is decided one at a time, and cannot be rejected
without a note. A person is shown, and can decide, only proposals in projects they can open;
any other is answered as one that does not exist. If the agent has since lost its access or
one of the projects, approving is refused and the proposal can still be rejected; the agent
itself is then told the proposal's status and nothing else. The tracker says who opens what,
so this needs a tracker that has roles and project access: with an older one the tools and
`approvals` answer that the tracker has to be updated. [The threat model](THREAT_MODEL.md)
has a section for these rules.

| Setting | What it is |
|---|---|
| `TICKET_MCP_BACKEND=tracker` | Front the tracker |
| `TICKET_MCP_TRACKER_URL` | The tracker's address: HTTPS, or HTTP on this machine |
| `TICKET_MCP_TRACKER_SECRET_FILE` | A file holding the secret the tracker knows this server by (at least 32 characters; the tracker keeps only its SHA-256). `TICKET_MCP_TRACKER_SECRET` is read if no file is named |
| `TICKET_MCP_SCOPES` | Required. Lists each agent as a user with a `subject`, the one the tracker knows it by, and its `tools` |
| `TICKET_MCP_STATE` or `TICKET_MCP_STATE_URL` | Required, and not a ticket server's: proposals wait in this store. A tracker server marks an empty store as its own and does not start on one a ticket server has written to; a ticket server does not start on a marked one |

Run `ticket-mcp serve` for each agent (`TICKET_MCP_USER` names it) or `serve --http` for
all of them, and `ticket-mcp approvals` once, on the same state store. `approvals` listens
on `127.0.0.1:8001` unless told otherwise, and should be reachable by the web app only.

`ticket-mcp mode paused` stops approvals as it stops the tools: nothing is listed or
decided. In read-only mode, or with `TICKET_MCP_READ_ONLY=1` on `approvals`, nothing is
approved and a proposal can still be rejected.

If the tracker cannot be reached while an approved change is being written, nothing is
settled. The proposal stays in the list marked `"unfinished": "approval"`, the agent reads
`being_applied`, and approving it again finishes it: the tracker writes a proposal id once, so
a write whose answer was lost is found and not repeated. If by then it is not to be written
any more, because the agent's or the assignee's access changed or the 72 hours are over, the
tracker is only asked whether it was written. If it was, it is `applied`; if not, it waits
again and can be rejected, or has expired. It cannot be rejected before that, because it may
have been written. After 72 hours it is no longer in the list and can still be asked about by
its id; the issue's history at the tracker says so too.

A proposal that waits and could not be written now, because somebody's access changed, is
listed with `cannot_be_written`, the reason. If the tracker cannot be reached, `check_change`
answers the status alone.

This part is not in the eval suite. Its tests run against an
in-memory stand-in for the tracker; Zentik's own repository runs the built server against
the real tracker.
