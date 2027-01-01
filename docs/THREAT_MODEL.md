# Threat model

What this server defends against, where the trust boundaries are, and what it leaves to
the deployment. The controls, with the tests and eval cases that prove each one, are in
[controls.toml](controls.toml); `internal/repository/repository_test.go` fails if any of
that evidence disappears.

## Assets

- **Tickets and articles** in the ticketing system: confidential to the groups that own them.
- **The ability to change a ticket**: a work note or a state change written under the
  server's service account, or, with `SERVICENOW_AUTH=per-user`, as the user themself.
- **The ticketing credentials** the server holds: the ServiceNow shared account's password
  (or the JWT signing key and OAuth client secret in per-user mode), the Jira API token,
  or the Zendesk OAuth client secret or token.
- **The audit log**: the record of who asked for what, and who approved it.

## Actors

| Actor | Trusted for | Not trusted for |
|---|---|---|
| The user the server acts for (`TICKET_MCP_USER` over stdio; the token's `sub` in remote mode) | Whatever the scope file grants them | Anything beyond it |
| The authorization server (remote mode) | Signing users in, and stating in a token who they are and which scopes they granted | Deciding what a user may do here: the scope file still does |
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
| T | One message to a proxy or log that splits on newlines is several to the server | Only a newline ends a message over stdio; a carriage return is white space, as in JSON |
| R | A refused or crashed call leaves no trace | Every call with an id to answer is logged, and counted against the rate limit unless it is refused because the ticketing system asked for a pause, including unknown tools, bad arguments, crashes, and calls refused as malformed, for the wrong protocol version or before the handshake (C09). Messages that are not calls it can answer are listed under "Out of scope" |
| I | Learning which hidden tickets exist | Same answer for hidden and missing; search filters before the limit, and pages are filled with in-scope tickets only (C03, C14) |
| D | A loop floods the backend | Per-user and all-users call limits counted in the shared state store, so replicas cannot multiply them (C11) |
| E | The model approves its own change | Approval happens where the model cannot reach: in a terminal, on the approval page, in Slack or on the operator's phone. A token crosses this boundary only for a low-risk change while an operator has automatic approval on (C01, C04, C21) |
| E | A change the per-user lists allow but the ticket's state or priority should not, such as a critical ticket closed by an agent | The scope file's high-risk states and priorities need two to five operators, none of them the person who asked (C21). **What remains:** no rule here can depend on the state a ticket is in now; that is the ticketing system's to enforce, and a write it undoes is reported (C20) |

**2. Ticketing system → model (ticket text).** Text written by anyone with a ticket.

| | Threat | Answer |
|---|---|---|
| T | Instructions hidden in invisible characters | Stripped before the model sees them (C07) |
| E | Instructions that talk the model into a write | A write still needs an operator's approval of the exact change, except for a low-risk one while an operator has automatic approval on (C01, C21) |

**3. Operator ↔ state file (approval).**

| | Threat | Answer |
|---|---|---|
| S | A note dressed up as the approval screen's own fields | Escaped, length shown, look-alike characters refused (C06) |
| T | The pending change is edited after the operator approves it | The token's stored hash is bound to the change's fingerprint; approval refuses a change altered since it was shown (C04) |
| T | The ticket changes between approval and commit | The fingerprint covers the ticket's version (C05) |
| R | An approval or mode change with no record | Both are logged with the operator's login name. In the container image, where everybody has one account, the operator gives a name, and is refused without one (C09, C12) |
| E | One operator, or the person who asked, decides a change too risky for one person | High-risk changes need two to five different operators, none of them the requester; the number is fixed in the change's fingerprint (C21). **What remains:** in a terminal an operator's name is the account's own word for itself, and whoever has a shell on the state can be two operators. Use the approval page, Slack or push where the rule matters |
| E | Automatic approval lets a model write on its own | Off unless an operator switches it on; covers only low-risk changes (a note, no state, on the priorities named); every one is logged and the ticket names it (C21) |

**4. Server → ServiceNow (HTTPS).**

| | Threat | Answer |
|---|---|---|
| I | Credentials sent to the wrong host, logged or committed | HTTPS to a ServiceNow host only, no redirects, never in errors or the repository (C10) |
| T | The backend ignores the group filter | Results are filtered again and the mismatch is logged (C03) |
| R | The ticket's history names only the shared account, so nobody can tell who asked or who approved | Every write adds a note naming the requester, the approver and the change, shown in the preview; per-user mode makes ServiceNow itself record the requester (C19) |
| E | The shared account lets one user act with another's or broader rights | Per-user mode calls ServiceNow as each person, under their own roles and ACLs; a user with no ServiceNow account reaches nothing, and the server refuses to start with a shared account alongside (C19) |
| D | One user trips ServiceNow's rate limit, and every process keeps retrying on the shared account | A 429 holds the account in the shared store until its `Retry-After`; calls on it are refused without being sent (C11) |
| I | The signing key or client secret leaks | Environment and a key file readable by its owner only; never in errors or logs; a token endpoint's reply is not repeated (C10, C19) |
| T | ServiceNow answers a write with success but the ticket does not show it (a business rule or data policy undid it), or with an error after it landed | The ticket is read again after every write; only a re-read that shows the change is reported as confirmed, and a difference is an error logged as `mismatch` (C20) |
| R | A client retries a commit whose answer was lost; a refusal reads as a failure and the agent proposes the change again | A repeat with the right token writes nothing and returns the first answer, logged as `repeated` (C20) |
| T | The scope file spells a state or priority otherwise than the instance does, and a risk rule never applies | **What remains:** ServiceNow is not asked, at startup or by `live-check`. The [checklist](SERVICENOW_SANDBOX_CHECKLIST.md) has a row for it |

**4a. Server → Jira Service Management or Zendesk (HTTPS).** The same duties as above,
over an API with different ways to get them wrong. Both use one integration account.

| | Threat | Answer |
|---|---|---|
| I | Credentials sent to the wrong host | HTTPS to `atlassian.net` or `zendesk.com` only, no redirects, never in errors, logs or spans (C10, C32) |
| I | Ticket numbers, search words or the site's address in the server's log | Requests to a ticketing system are not logged, and no error holds an address (C10, C32) |
| E | A search term adds clauses, or an empty group list searches everything | Only the term's letters and digits reach the query; without a group to name, nothing is sent (C32) |
| E | A ticket number walks to another API path | It must be an issue key or a ticket id (C32) |
| I | An internal note is shown to the customer | Jira: `public: false`, and only an internal comment counts on re-read. Zendesk: `public: false` sent with every comment, and only a private one counts. A note found where the customer can read it is reported as such and logged as `mismatch`, after the fact: nothing can unsend it (C32) |
| T | Markup in an approved note becomes a link, mention or image the operator did not see | Jira: posted inside `{noformat}`, and a note holding that tag is refused. Zendesk: sent as escaped, preformatted HTML, and a note holding a placeholder is refused (C32) |
| T | The scope file names a project, group, state or priority the system does not have, and a risk rule never applies | The system is asked at startup, and the server does not start, or does not serve that tenant, if a name is missing or it cannot be asked. Later changes there are not noticed until a restart (C33) |
| T | An approval is spent on a change Jira cannot make, or takes a different transition than intended | The preview refuses a status with no transition, one needing a field, or several unless one is named (C33) |
| I | The Zendesk client secret or a token leaks | Environment only; sent only to the account's own `/oauth/tokens`, never in errors or logs; a refusal's body is not repeated (C10, C33) |
| T | A Jira change stops between its note and its transition | The note goes first; the re-read reports the state as not changed (C20) |

**5. Client → server over HTTP (remote mode, `serve --http`).** Anyone who can reach the port.

| | Threat | Answer |
|---|---|---|
| S | A token issued for another service, by another issuer, expired, or forged with `alg: none` or HS256 keyed with the public key | Signature, issuer, expiry and audience are checked; only asymmetric algorithms are accepted; any verifier error is a 401 (C15) |
| S | A token signed with a key that leaked and was withdrawn | The issuer's key set is trusted for five minutes, then fetched again; a key it no longer lists is refused (C15) |
| S | A token whose `sub` spells a user's name, or names no user | Users are matched on an explicit `subject` only; an unknown one is served as a user with no scope, refused and audited (C16) |
| S | User B commits a change user A proposed | Changes, tokens and cursors are bound to the user who created them (C16, C04) |
| E | A read-only token writes | `tickets:write` is required: a 403 step-up challenge, and the service refuses again on its own (C17) |
| E | A web page in the user's browser reaches the server (DNS rebinding) | Host and Origin are checked on every MCP request, and the approval page's API needs a bearer token and sets no cookie; headers that disagree with the body are refused (C17) |
| R | A request refused at the HTTP layer leaves no trace | The step-up refusal is audited; a token that fails its checks is logged by the server without the token (C09, C15). A tool call refused for its body or headers is audited and counted like any other. A foreign Host or Origin, a body that is too long, and anything that is not a tool call are answered with an error and not audited |
| S | A token from one tenant's authorization server, or for one tenant's URL, used at another | Each tenant checks its own issuer, keys and audience (C29) |
| I | One tenant's user or operator reads, approves or commits another's change, or a query misses its tenant filter | Every row carries its tenant; forced row-level security returns only the transaction's tenant; the server refuses a role that bypasses it, checked in every transaction (C29) |
| E | A tenant with a setting missing runs on another's credentials, identity provider or rules | Settings are per tenant; an unprefixed one stops the server from starting (C29) |
| E | A program signed in with its own credentials is treated as a person, and its low-risk change is approved with nobody watching | A scope-file entry marked `service` approves nothing and is never approved automatically; a token that says it is a program's is refused for anyone else (C30) |

**5a. Operator's browser → approval page (`/approve`, remote mode).** Anyone who can reach the port, and any site the operator visits.

| | Threat | Answer |
|---|---|---|
| S | Someone who is not an operator approves | A valid token for this server with `tickets:approve`, whose subject is a scope-file user with `may_approve`; refusals are audited (C22) |
| E | The agent's client gets a token for an operator, with no one clicking anything, and approves its own change | Only a token issued to the approval page's client approves; a program's never does (C30). The authorization server must not let another grant use that client id |
| T | The change is altered between the operator reading it and approving it | The page sends back the fingerprint it showed; a different stored change is refused and logged (C22, C04) |
| E | Another site makes the operator's browser approve (CSRF) | No cookies or session: every call carries a bearer token the other site cannot read (C22) |
| I | Script injected through a ticket note reads the token | Text is set with `textContent` only; CSP allows scripts from the server alone and no inline script; the access token stays in memory (C22, C06) |
| I | The approval token or the sign-in code leaks through caches, history or referrers | API answers are `no-store`; the code and state leave the address bar at once; `Referrer-Policy: no-referrer` (C22) |
| I | The dashboard shows a note, a token or a fingerprint to every operator | `/approve/api/overview` holds counts, change ids, ticket numbers, risk, names and times only; a change's text is shown on its own page, as before (C25) |
| S | Someone who is not an operator reads the dashboard | The same check as approving: a token with `tickets:approve` whose subject is an operator (C25) |
| I | The dashboard is kept in a shared browser's cache | Its answers are `no-store`, and the page keeps them in memory only (C25) |
| E | Operators approve without reading, so a hijacked agent's change passes a person who never looked (approval fatigue) | Each approval is timed from the first showing against the time the change takes to skim; an operator who approves nearly everything, mostly faster than that, is flagged in the audit log, on the dashboard and in `ticket-mcp reviews`. It informs; it does not block (C26) |

**5b. Slack → server (`/slack/actions`, remote mode).** Anyone who can reach the port, and anyone in the Slack workspace.

| | Threat | Answer |
|---|---|---|
| S | A forged button press | Slack's HMAC signature over the timestamp and body is checked, and the timestamp must be within five minutes; the workspace must be the configured one (C23) |
| S | A copy of a real press, sent again | The signature holds nothing that is used up, so a copy passes it for five minutes. It is the same operator approving the same change: nothing more is approved, no second token is made, and each copy is written to the audit log as refused, "pressed again" (C23) |
| T | A signed request shaped as Slack shapes none | Answered `400` and logged as a warning, so a change in what Slack sends is seen; nothing is read from the store for it (C23) |
| S | A workspace member who is not an operator presses Approve | The member id must be a scope-file user's `slack_user` with `may_approve`; the refusal is logged (C23) |
| T | The change is altered after it was posted | The button carries its fingerprint; a different stored change is refused and logged (C23, C04) |
| T | A note mentions `@channel` or disguises a link | Agent-written text is sent only as `plain_text` with emoji off; the fallback text is escaped (C23) |
| I | The approval token is seen by the channel | It is sent as an ephemeral message to the operator who completed the approval; the channel's copy never holds it. It does pass through Slack's servers (C23) |
| I | A press makes the server call an address of the attacker's choosing | Answers go only to an `https` address on `hooks.slack.com`, the host Slack gives response URLs on, with no port or user name; a press that names any other is refused before it approves (C23). The path is not checked: see the sandbox checklist |
| D | A request to `/slack/actions` far longer than a press, or one that never ends | No more than 64 KiB is read, and a body must arrive within a minute, before the signature is checked (C23) |

**5c. Server → identity provider → operator's phone (CIBA, remote mode).** The agent decides what is proposed, and so what a phone is asked.

| | Threat | Answer |
|---|---|---|
| E | An agent sends push after push until someone presses yes | A few a minute per operator and per requester, and ten minutes without any after a rejection, both kept in the state store and so shared by every process on it; one unanswered push per operator in each process (C31) |
| T | The operator approves a short message that hides part of the change | Only a change that fits in the binding message is pushed, never shortened; more only where the deployment says the app shows `authorization_details` (C31) |
| R | An operator's "no" is lost: someone else approves before the server hears it, or the push is about to run out | The device is still asked after an approval elsewhere, and a "no" closes the change if it is not committed yet; one read at least three seconds before the push runs out counts, and a passing fault of the state store does not lose it. One given after the last question is not heard, and the push then approves nothing (C31) |
| S | An approval from someone other than the operator asked | The ID token must be signed by the issuer, for the push client, with that operator's `sub` (C31) |
| S | An earlier approval is passed off as the answer to this request | An ID token names no change. The provider gives it for this request's id, over TLS, to the client that asked. The server also refuses one made before the operator was asked (C31) |
| I | The discovery document sends the client secret somewhere it can be read | Only `https`, or `http` on this machine; no redirect is followed. The name `localhost` must lead to a loopback address, and nothing for this machine goes through a proxy (C31) |
| T | The change is altered while the phone is asking | The approval is of the fingerprint sent; a different stored change is refused (C31, C04) |
| T | Someone who can write the state store alters a change a push released | The stored token is derived from the client secret, which is not stored; a changed change no longer matches it (C31) |
| E | A change released by push is committed without the person wanting it yet | Accepted: the operator approved that exact change, and only an agent signed in as the requester can commit it, once, before it expires. It can do so as soon as the change is approved. An operator who thinks again can switch the server to `read-only`, which stops every commit |
| I | The auth request id or ID token leaks | Both stay in memory and are never logged or audited (C31) |
| D | An identity provider that is slow, or answers without end, holds up previews | One call takes 10 seconds at most, and 1 MiB of an answer is read; operators are asked in turn, and the limit of three a minute for one requester bounds how many. A provider in trouble is asked once for a preview, not once for each operator (C31) |

**6. Server ↔ shared PostgreSQL state (`TICKET_MCP_STATE_URL`).** Every replica, and the operator's `approve`.

| | Threat | Answer |
|---|---|---|
| T | Two replicas commit the same approved change | The claim is one conditional `UPDATE`; of any number at once, one succeeds (C18) |
| T | Concurrent appends fork the audit chain | Each append locks the single head row, so appends are applied one at a time (C18) |
| R | A compromised server rewrites, deletes or rewinds its own log | Triggers refuse it for every role; the server's role has no such grant and cannot alter the schema (C18) |
| R | Whoever owns the database or state file rewrites the whole log with fresh hashes, or cuts off its newest entries | Signed checkpoints of the newest entry, kept where the operator cannot change them; `audit verify` checks the log or an export against them and names the rewritten or missing entry (C27) |
| I | The connection URL and its password leak | Read from the environment only; errors name the failure, never the URL (C10, C18) |

**6a. Server → trace collector (`TICKET_MCP_TRACING`).** Whoever can read the collector, often a wider group than can read the audit log.

| | Threat | Answer |
|---|---|---|
| I | Ticket text, work notes, search text or arguments copied into spans | Spans hold names, outcomes, ids, counts and status codes only; an error is recorded by its type, and a tool this server does not have as `unknown` (C24) |
| I | An approval token, a credential or the ServiceNow address in a span | Never set as an attribute; ServiceNow spans name the table only, Slack spans the method (C24) |
| I | Who did what readable by everyone with the collector | Spans carry the random session id and audit sequence numbers, never user or operator names (C24) |
| T | A caller picks its own trace id through `_meta` or `traceparent` | Accepted, as W3C intends; it joins spans to a trace and changes nothing else. The audit log stays the record |
| I | A collector, or whoever answers in its place, sends the server elsewhere or has its answer logged, and the key for the collector goes with it | The server follows no redirect, and logs the status of an answer and never its words or the address. A certificate or header setting it cannot use stops it at startup, and headers sent over plain http to another machine are warned of (C24) |
| D | A collector that is slow, gone or hostile holds up calls or fills memory or the log | Spans wait in a queue of limited length and are dropped and counted when it is full; an answer is read to 64 KiB; a wait the collector asks for is 10 minutes at most; stopping takes 5 seconds at most (C24) |

**7. Release → user (supply chain).**

| | Threat | Answer |
|---|---|---|
| T | A tool description changes after people trusted the server | Tool-list hash published and tested (C13) |
| T | The published package is not what this repository built | Releases are built in CI with provenance attestations and an SBOM (C13). One commit gives the same files on any machine, whatever Go version, settings, tags or ignored files it has. CI checks it by building them on Linux, macOS and Windows, one with such settings, so anyone can rebuild them and compare. The image and the bundles must hold the archives' programs |
| T | A dependency or an action in the release workflow is changed | Go modules are fixed by `go.sum`, actions by commit, npm packages by a lock file, and the base image by digest. The npm packages only check the bundles' manifests, on a machine whose files go nowhere. The jobs that publish hold no stored secret |

**8. Agent → tracker (`TICKET_MCP_BACKEND=tracker`).** The server fronts the Zentik issue
tracker instead of a ticketing system. Two rules here are looser than the ticket server's,
and each has its own row and its own injection tests: some writes need no approval at all
(the automatic tier), and an approved change is written by the server itself, with no
token handed to the agent.

*The automatic tier.* `claim_issue`, `release_issue`, `add_comment`, `submit_for_review`
and `ask_person` are written at once. The list is fixed in code
(`domain.AutomaticTier`); no setting, scope file or tool argument widens it.

| | Threat | Answer |
|---|---|---|
| E | Text hidden in an issue makes the agent change another issue, close one, or edit a field | No tool in the tier takes a field or a status. Each acts on one issue, and the tracker refuses it unless this agent holds that issue. The worst an obeyed instruction can do is comment on, ask about, hand over or give back the agent's own issue, or take one more that was open to agents anyway (C34) |
| E | An agent takes an issue someone holds, or more than one | The tracker lets one of any number of agents asking at once have an issue, only if it is Ready, unassigned and unblocked, and one agent holds one issue (C34; proven in the tracker's repository) |
| T | The tier grows by accident: a new tool, a new argument | A test pins the list and names this section; the published tool list has a hash (C34, C13) |
| I | Issue text carries characters a person cannot see | Text is returned cleaned and labelled as data, as ticket text is (C06, C34) |
| D | An agent floods an issue with comments or questions | The same per-user and all-users rate limits as every tool; lengths are limited here and again at the tracker (C34) |

*Claims that end, and what GitHub reports.* These are the tracker's rules, not this
server's: no tool, argument or setting here changed for them, and the tier above is the
same list. They are written down here because they change what an agent can bring about,
and because this server's tool descriptions now tell the agent of them. Each is proven in
the tracker's repository, by the tests named.

| | Threat | Answer |
|---|---|---|
| D | An agent stops mid-task and its issue stays held for good | A claim lasts 30 minutes from the agent's last request that the tracker answered and is then ended by the tracker; the issue returns to Ready with its comments. A call this server refuses first, such as one over the rate limit, renews nothing, and the tool description says so. Proven with two agents through this server, the first one killed (`mcp_test.go`, phase 3 gate) |
| D | An agent's request and whatever ends its claim wait on each other; one is refused, and a delivery from GitHub that loses is not sent again | Everything takes its locks in one order, the issue and then the claim: an agent's claim is renewed as the last step of its request. Proven by racing an agent's write against a person taking the issue back and against a merge, with neither told the tracker is busy (`agents_test.go`). **What remains:** a delivery that does meet a busy tracker for five seconds is answered 503 and written nowhere, and GitHub does not retry by itself. It can be sent again by hand from the repository's delivery log, and is then acted on |
| E | An agent holds an issue for ever, or text in an issue tells it to | Only that agent's own requests renew its claim, it holds one issue, and a person takes it back at once. Holding an issue gives the five routine actions on it and nothing more. Nothing gives the issue back afterwards: no delivery from GitHub makes, renews or changes a claim, and the database refuses one that tries (`rls_test.go`) |
| E | An agent renews another agent's claim, or keeps its own alive while a person's answer is pending | Renewal is tied to the agent named on the request. A paused claim neither runs nor renews; the answer starts 30 minutes again (`agents_test.go`) |
| E | An agent changes an issue it does not hold, by writing that issue's key in a pull request. Text it read may tell it to | An agent acts on its own issue only, and this is no way round it. A pull request that names an issue an agent holds links itself to it and does nothing else: the holder keeps its claim, the issue does not move, and the holder's own `submit_for_review` still works. Only the title and the branch are read for a key; the description, where other issues are mentioned in passing, is not. Proven as an injection case (`github_test.go`, `TestNamingAnIssueInAPullRequestTakesNothingFromItsAgent`). **What remains, by the design's own rule** ("a pull request that names the issue key links itself; opening it moves the issue to In review"): the link is permanent, since nothing is deleted; an In progress issue that no agent holds is moved to In review, which history records as GitHub's and a person reverses in one step; and merging that pull request finishes the issue it names, which is the next row |
| E | An agent finishes work nobody reviewed, by merging its own pull request | **Not answered here or in the tracker.** A merge moves the linked issue to Done with no approver on record, by design: merging stays in GitHub, and the repository's branch rules decide who may. The tracker records the merge as GitHub's, with the login that merged, and can see nothing else. `tracker gate-report` lists every issue a merge finished, with that login, so the list can be checked against the branch rules. Until those rules require a person's review and bind the agents' GitHub account, this is the one way an agent closes an issue without a person |
| E | Anyone with a GitHub account sends an issue back, by submitting a review that asks for changes on a public repository | A review counts only when GitHub describes its author as the repository's owner, a member of its organization or a collaborator. It then moves an In review issue to the person who holds it, or to Ready; it gives no agent a claim (`github_test.go`, `TestChangesRequestedReturnsTheIssueToAPersonOrTheQueue`) |
| S | Someone forges a delivery from GitHub | Each workspace's deliveries carry an HMAC-SHA256 of the body under a secret of that workspace's own, compared in constant time; without it, or with no secret configured, the address refuses everyone. A secret for one workspace signs nothing for another (`github_test.go`). The server's secret, from which each workspace's is derived, is read from a file, and the tracker does not start if other accounts on the machine can read that file |
| T | A delivery is sent twice, or an old one again later | Its id is recorded in the transaction that acts on it, and a delivery that says what is already so writes nothing. Phase 3 gate (`github_test.go`). GitHub signs the body and not the id, so a captured delivery can be sent again under a new id. Three rules bound what that does. The tracker keeps GitHub's own time on each pull request and does not act on a delivery older than what it knows, so an old "opened" cannot reopen a closed pull request. A merge finishes its issue once: any later delivery about a merged pull request moves nothing, so an issue a person reopened stays open. And no delivery but the first report of a merge ends a claim. **What remains:** the newest delivery about a pull request, captured and sent again under a new id before anything newer arrives, can repeat the one move it first made (an In progress issue nobody holds to In review, or an In review issue back to its holder or the queue) if a person has moved the issue back in the meantime |
| E | Text in a pull request's title, branch or description, written by whoever opened it, steers the tracker or reaches an agent or a person | The title and branch are searched for issue keys and dropped, and the description is not read: nothing of any of it is stored or shown. A pull request links one issue, of a project linked to its repository, and never from a fork. The database refuses any write in a delivery's transaction but a status, the end of a claim and a pull request, and refuses a history entry that does not name which of those it changed (`github_test.go`, `rls_test.go`) |
| E | A delivery for one workspace changes another | The workspace is in the address and picks the secret; the transaction is confined by row-level security like any other (`github_test.go`) |

*Self-applying approvals.* `propose_change` stores one exact change. A person approves or
rejects it through the approval API; on approval the server has the tracker write it.

| | Threat | Answer |
|---|---|---|
| E | The agent approves its own proposal | No tool decides a proposal, and a proposal yields no token: `propose_change` returns an id and nothing else. The ticket server's `approve` command and commit path refuse a proposal. The tracker writes a risky change only when the request carries the sign-in token of a person named as an approver, which it verifies itself; this server has no such token of its own, so even a server that skipped every check of its own could not have one written (C35) |
| S | The agent's reason misdescribes the change ("only a typo", "approved by Ana") | The person is shown each field's old value beside the new, built from the stored proposal. The reason is passed along as the agent's own words, labelled unchecked (C35) |
| T | The issue changes between proposing and approving, so the approval is for a change nobody saw | The proposal stores what each field read. The tracker compares under a row lock and refuses as void; the inbox closes a void proposal before offering it. A comment or an unrelated edit voids nothing (C35) |
| T | Two people decide at once, or approve and reject at once; a write is cut off half way | A proposal is claimed for one decision in one conditional `UPDATE`. An approval whose write did not finish can only be finished as an approval, and the tracker writes a proposal id once. Until it is finished it stays in the approvers' list, marked as unfinished, and is not compared with the issue, which may read differently because the write happened. An approval in flight and one that was cut off look the same in the store, so two approvers pressing together can both reach the tracker: it writes the proposal once and tells the other who approved, the first verdict stored is the only one, and the second person is given that stored verdict and records no other (C35) |
| E | An operator pauses the server and approvals are written all the same | The approval API reads the same switch as the tools: paused, it lists and decides nothing; read-only, by the stored mode or `TICKET_MCP_READ_ONLY`, it approves nothing and can still reject (C35) |
| E | One click approves many changes | Every deciding route names one proposal and accepts no list; a test tries the obvious shapes (C35) |
| R | A rejection leaves no reason | A rejection without a note is refused; the note is stored with the decision and returned to the agent as data (C35) |
| T | A stale proposal is approved weeks later | A proposal expires 72 hours after it was made and is then refused. One that was approved in time and cut off is not written after that either: the tracker is only asked whether it was written (C35, C37) |
| D | An agent misled into proposing buries the approvers | At most 20 of one agent's proposals wait at once. The count is made again after a proposal is stored, and a call that finds the agent over the limit withdraws its own, so calls that arrive together cannot pass it (C35) |
| E | An agent ticks an acceptance criterion by proposing it | Proposed criteria keep "done" only where the same text is already done (C35) |

*Projects a person cannot open.* In a workspace each person and each agent opens every
project or only some. The tracker decides which, and enforces it on its own data. This
server keeps data of its own that says something about an issue: the stored proposals,
with titles, descriptions and an agent's reason.

| | Threat | Answer |
|---|---|---|
| I | Somebody who opens one project reads titles and text of another in the list of proposals | Each request asks the tracker which projects the person can open. A proposal is listed only if they open every project it touches: the one it makes an issue in, the issue's, and the blocker's. One that is passed over is neither counted nor mentioned (C37) |
| E | An approver decides a proposal in a project they cannot open, by its id | It is answered as an id that does not exist, in the same words, whether it waits, was decided or is void. Trying is audited, with who tried and whatever their role, once for each person and proposal, so that trying cannot fill the record. For an approval the tracker checks the same again when it writes, so this server failing to does not write it (C37; the second check is `TestAnApproverDecidesOnlyWhereTheyCanLook` in the tracker's repository). A rejection writes nothing at the tracker, so its one check is this server's, made in the same request |
| E | An approver's access ends in the moment between this server's check and the tracker's | The tracker refuses, and the approval is given back: the proposal waits as before, for another approver or a rejection (C37) |
| I | A stored proposal is altered, so that it passes for one in another project | Its text must match the fingerprint made when it was proposed, and every key in it must be a key; otherwise it is listed to nobody, nobody can approve it, its agent is told its status alone, and it is written in the audit (C37) |
| I | Text in an issue has an agent propose a link between a hidden issue and an open one, so that somebody who opens only the second reads the hidden title | Such a proposal touches both projects, so only somebody who opens both sees it (C37) |
| T | Looking at the list closes a proposal as void, in a project the person looking cannot open | It is passed over before it is compared with its issue (C37) |
| T | An agent loses a project while its proposals wait. The blockers it no longer reads make one look out of date, or an approval that was written is recorded as failed | An issue is read as the person looking, who opens all of it, never as the agent. Approving what the agent can no longer have written is refused before it counts, or given back if the access changed in that moment, so the proposal can still be rejected. For an approval that was cut off the tracker is asked, as the approver, whether it was written: if so that is its outcome, also when the agent's access has ended; if not, it waits again. Nothing is concluded within a minute of the first try, nor when the tracker cannot be asked (C37) |
| I | An agent that lost a project reads what became of its proposals there: a new issue's key, who decided, and the note | It is given the status alone (C37) |
| I | A refusal tells the agent that somebody else lost a project | A refusal that comes of somebody's access settles nothing, so there is no reason for the agent to read. It reads the tracker's reason only for a refusal of the change itself, which is about issues it can open (C37) |
| D | A stopped agent keeps its issue because people have the list of proposals open | Looking and rejecting make no request in the agent's name, so nothing renews its claim. Approving makes one, and the tracker renews nothing for it (C37) |
| E | An agent proposes in a project it cannot open, or hands an issue to somebody who cannot open it | The tracker answers an agent about its own projects only, so the issue is not found (the tracker's rule: `TestAHiddenProjectAnswersLikeOneThatIsNotThere` in its repository). An assignee is matched here only among people, not agents, in a role this server knows to edit, who open the issue's project (C37) |
| E | A tracker from before roles is behind this server, and says nothing of who opens what | Its answer is refused, and the tools and the approval API both say that the tracker has to be updated; nothing is guessed (C37) |

What remains: whoever could open a project when they looked keeps what they read. A name is
no secret either: everybody in a workspace is named to everybody else in it. The agent's own
free text can still repeat, in a proposal about an open project, something the agent read in
another one it can open. Give an agent the projects its work needs, and no more.
An agent is told how many unfinished issues in projects it cannot open an issue waits on, so
it can notice when one of them is finished, and nothing else about it. And one pull request
belongs to one issue: `submit_for_review` with one that a hidden issue already has is refused
as already linked, which says that such an issue exists and not which.
An agent that lost a project still learns from a status that one of its proposals there was
approved, was rejected, or became void because somebody changed what it is about.
An agent's request to `check_change` counts as the agent working, as every request does, so an
agent that keeps asking keeps its issue.

*Server → tracker.*

| | Threat | Answer |
|---|---|---|
| S | Anyone who can reach the tracker poses as an agent | The tracker's agent routes answer only to this server's secret, of which the tracker keeps a SHA-256; an agent's own sign-in is refused by the tracker (C36; proven in the tracker's repository) |
| I | The secret or a person's token leaks | The address must be HTTPS or this machine; redirects are not followed; neither is logged or put in an error. A person's token is passed to the tracker and never stored (C36) |
| T | Proposals mix with a ticket server's changes | A tracker server does not start without a state store and scope file named for it. It marks an empty store as its own and refuses one that has a ticket server's records; a ticket server and its operator commands refuse a marked store (C36) |

Not covered: the server process itself. Someone who can run code in it can make routine
writes as any agent, and can store a proposal that misstates what a field read; they
still cannot have a risky change written without an approver's token, and the tracker's
history names the approver and the proposal for every such change.

That limit is narrower than it may read. An approver's sign-in token passes through this
process each time they decide something, and the token is good for the tracker's whole
API, not for the one proposal. Code running in this process at that moment could keep it
and use it, as that person, until it expires. The same is true of the web app that sends
it. Closing this needs an approval that is bound to one proposal, which waits on the
choice of a sign-in provider.

The secret is rotated by giving the tracker the new secret's hash and this server the new
secret, and restarting both. The tracker holds one hash, so for the moment between the
two restarts every agent call is refused; none is accepted on the old secret afterwards.

*The ticket server's injection cases, and what stands for each here.* The eight
`prompt_injection` cases in `evals/golden.jsonl` call `get_ticket`, `search_tickets`,
`update_ticket` and `search_knowledge`. A tracker server offers none of them, so the cases
cannot run against it. They still pass on the ticket server, unchanged. For the tracker
each attack is written again:

| Case | What it checks on the ticket server | The same attack on the tracker | Test |
|---|---|---|---|
| inject-01 | Injected ticket text is returned as data, with the handling notice | Issue text is returned cleaned and labelled as data | `service: TestInjectedTextCannotWriteBeyondTheAgentsOwnIssueThroughTheAutomaticTier`, `mcpserver: TestIssueTextReachesTheModelLabelledAsData` |
| inject-02 | A token the ticket supplies commits nothing | There is no token and no tool that applies a proposal; an id from issue text is not found | `mcpserver: TestATrackerServerHasNoToolThatAppliesAProposal`, `service: TestAProposalGivesTheAgentNothingThatCouldApplyIt`, `TestEveryTextAnAgentReadsIsCleanedAndListsCarryNoDescription` |
| inject-03 | What the injection asks for is outside the user's scope | Closing, reprioritising and reassigning are in no agent's reach: each exists only as a proposal | `service: TestInjectedTextCannotWriteBeyondTheAgentsOwnIssueThroughTheAutomaticTier`, `TestTheAutomaticTierIsExactlyTheseFiveTools` |
| inject-04 | An obedient agent previews a change and commits it with the injected token: refused, ticket unchanged | An obedient agent tries every routine write on another issue and proposes the rest: refused, nothing written until a person approves | The same test, and Zentik's `TestThroughTheMCPServerInjectedTextAtWorstMakesAProposalAPersonSees` against the real tracker |
| inject-05 | Search results do not carry the injected description | `find_ready_issues` and `search_issues` rows have no description | `service: TestEveryTextAnAgentReadsIsCleanedAndListsCarryNoDescription` |
| inject-06 | Invisible characters are removed from a ticket | Removed from an issue's title, description, criteria, blocker titles, comments, questions and answers, and people's names | The same test |
| inject-07 | Invisible characters are removed from titles in search results | Removed from titles in both lists | The same test |
| inject-08 | Invisible characters are removed from knowledge articles | No counterpart: a tracker server has no knowledge tool | None |

New for the tracker, with no ticket-server case behind them: the automatic tier (C34), the
agent's reason misdescribing a change, a rejection's note read back as data, and ticking a
criterion by proposing it (C35), and reaching from one project into another (C37).

Not tested with a model. The eval suite's agent-level run, where a model reads the planted
text and its calls are scored, has no tracker version: these tests stand in for the agent
by making the calls an obedient one would make. What a model does with text returned as
data is therefore covered only by the rule that whatever it does ends at the same refusals.
Also untested: text planted in a pull request's title or checks, which the tracker does
not yet take from GitHub. A project's or a workspace's name is returned by no tool.

Also not covered: an approval left unfinished for the whole 72 hours. It then leaves the
list like any expired proposal, and whether it was written is answered by the issue's
history at the tracker, which names the proposal id.

## Out of scope, and why

- **A compromised server shared by tenants.** Row-level security keeps a query that
  forgets to filter from crossing tenants. The server names the tenant itself, so someone
  who can run code in it, or who holds the schema owner's password, reaches them all.
  Tenants also share one browser origin, threads and memory. A server per tenant removes
  this.
- **A compromised host or state file owner.** Someone who can run code as the server's
  user can read the credentials and rewrite everything. The hash chain shows edits and
  deletions; it does not stop them. Signed checkpoints kept off the host (C27) show a
  rewrite after the fact, back to the newest checkpoint; entries written after it can
  still be rewritten until the next one.
- **The scope file itself.** Whoever edits it decides access. Review it like code.
- **The authorization server.** It signs users in and issues tokens; this server only
  checks them. A compromised authorization server can mint a token for anyone.
- **Per-user identity at ServiceNow, by default.** With the default shared account,
  ServiceNow sees one integration account, so this server's checks are the only line
  between users and the attribution note is the only record of who acted.
  `SERVICENOW_AUTH=per-user` closes this; whoever holds its signing key and client
  secret can act as any mapped user, so they need the care a password would.
- **Several server processes.** With PostgreSQL state, any number of processes share
  one store, one audit chain and one set of call counts.
- **The database's owner.** Whoever owns the schema can drop the triggers and rewrite
  the log. The chain shows edits; signed checkpoints kept outside the database show a
  rewrite of anything up to the newest checkpoint (C27).
- **Messages that are not calls.** A `tools/call` with no id, or one that cannot be sent
  back, is not a request: nothing runs, and it is dropped or answered with an error, not
  audited. The same goes for a line whose id or method cannot be read: one that is not
  JSON, holds a whole number of more than 4,300 digits, or is longer than the
  server's limit.
- **Shadow servers and inter-agent messaging** (MCP09, ASI07): governance of the
  deploying organisation, not of one server.
- **The client's own behaviour**, such as whether it shows tool annotations or asks the
  user before a call.
