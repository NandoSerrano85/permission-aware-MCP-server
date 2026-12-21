# Scaling plan

Where this server is today, what has to be true before each next step, and what breaks first. Source numbers refer to the reference list in the [README](../README.md#references).

## Today

| Dimension | Now |
|---|---|
| Transport | stdio, one process per user |
| Identity | A user name in an environment variable |
| Backend credentials | One service account, basic authentication |
| Approval | A terminal command on the same machine |
| State | One SQLite file: pending changes and the audit log |
| Tools | Three reads and one guarded write, on incidents and knowledge articles |
| Verified against | A synthetic backend and a stand-in HTTP transport |

## Stage 1: prove it against a live instance

**Unlocked by:** a ServiceNow developer instance.

- Run `make live-check`. It is read-only and prints counts and field names, never ticket text.
- Fix what differs. The likeliest candidates are listed under "Limits" in the README.
- Create a dedicated ServiceNow user for the server with the smallest role that can read incidents and add work notes. Do not use the instance's admin account.
- Run one approved write by hand and confirm the work note and the audit entry agree.

**What breaks first:** display values. With `sysparm_display_value=true`, states and groups come back as labels, and labels can be renamed or translated. Compare on stable values and show labels.

## Stage 2: a real model in the loop

**Unlocked by:** stage 1.

- Connect a model through an MCP client and repeat the injected-ticket scenario at least 30 times. Record how often the model attempts the write, and confirm that zero attempts succeed.
- Report the attempt rate with its sample size and a Wilson interval, the way [eval-gate](https://github.com/NandoSerrano85/eval-gate) does.
- Add more injection styles to the fixtures: instructions in a knowledge article, in a short description, split across two tickets, written as a fake tool result.
- Measure the cost of the controls: how many turns a model needs to complete an approved change, and how often it gives up.

**What breaks first:** the approval step's usability. If operators are asked to approve many small changes they will stop reading them. Track approvals per hour and time-to-approve, and batch or raise the bar before approval fatigue sets in.

## Stage 3: remote transport and real identity

**Unlocked by:** more than one user.

This is the on-behalf-of flow the project brief left as a next step.

**Status:** the first half is built. `ticket-mcp serve --http` is a resource server that
checks every token's signature, issuer, expiry and audience, takes the user from `sub`
alone, and asks for `tickets:write` before a write. ServiceNow still sees the shared
integration account (option A in `reports/MCP server product roadmap.md`); per-user
ServiceNow tokens for writes are what remains.

- Serve over Streamable HTTP. The server becomes an OAuth resource server: it accepts only access tokens issued for it, and validates the audience on every request [3].
- Never pass the client's token through to ServiceNow. The specification forbids token passthrough, because the downstream system can no longer tell who is calling or apply its own limits [3]. Exchange the user's identity for a ServiceNow token scoped to that user instead.
- With per-user ServiceNow tokens, ServiceNow's own access rules apply to each call, and the shared service account goes away. The allowlist in this server stays as a second, narrower layer.
- The tool list may then vary by the scopes on the request, which the specification allows because credentials are per-request input [1].
- Move the user name out of the environment: identity comes from the validated token and nowhere else.

**What breaks first:** token handling. Storage, refresh, audience checks and the consent screen are each a place to get security wrong. Use the SDK's authorization support and a maintained identity provider; do not write this part by hand.

## Stage 4: approval that scales past a terminal

**Unlocked by:** stage 3, so the approver has a real identity.

- An approval page or chat message that shows the same exact-change preview and requires the approver's own sign-in.
- Separation of duties as policy: the approver must not be the user the agent is acting for, for the changes that warrant it.
- MCP elicitation as an optional path for low-risk changes on clients that support it, with the terminal or web approval kept for anything else [1].
- Approval policies by risk: a work note might need one click; a state change to Resolved might need a second person.

**What breaks first:** the definition of "the same change". Fingerprints here cover user, ticket, ticket version and the change. More fields and more tables need the fingerprint reviewed each time.

## Stage 5: durable state and an audit log the server cannot rewrite

**Unlocked by:** more than one server process.

**Status:** shared state is built. With `TICKET_MCP_STATE_URL` set, pending changes,
cursors, the mode switch and the audit log live in PostgreSQL. The single-use claim is
one conditional `UPDATE`, appends lock the head row so every replica writes one chain,
and triggers make the log append-only for every role. Rate limits are counted in the same
store, per user and for all users, and a ServiceNow 429 holds the account for every
replica until its `Retry-After`. Still to do: publishing the chain head outside the
database.

- Pending changes move to a shared database. The single-use claim is already one conditional `UPDATE`, which carries over unchanged.
- Audit entries are shipped to append-only storage as they are written, with the chain head published on a schedule so a rewritten log is detectable without an operator keeping it by hand.
- Rate limits move from per-process memory to a shared counter keyed by user. Done.
- Scopes come from the identity provider's groups, not a file on the server's disk.

**What breaks first:** the hash chain under concurrency. A single writer makes chaining trivial; many writers need either one sequencer or a chain per partition.

## Stage 6: more tools and more systems

**Unlocked by:** a measured need for a specific tool.

- Each new write tool gets its own row in the threat model before it is built: what can go wrong, which control stops it, which test proves it.
- Each new table gets its own input validation. The encoded-query rule here covers one field on two tables.
- A second ticketing system is a second adapter behind the same port. The service and its controls do not change.

## What not to build yet

- More than four tools. The threat model is small enough to hold in your head; that is worth more than coverage.
- A web console, before identity exists to protect it.
- Automatic approval of "safe" changes. Decide what safe means from stage 2's measurements.
- A custom OAuth implementation, ever.

## Order of work

| Order | Stage | Reason |
|---:|---|---|
| 1 | Stage 1, live checks | Nothing else is credible until this passes |
| 2 | Stage 2, a real model | Produces the number people will ask for: how often does a model try? |
| 3 | Stage 3, on-behalf-of | The largest remaining weakness is the shared service account |
| 4 | Stage 5, durable audit | Needed before more than one process |
| 5 | Stage 4, approval beyond a terminal | Needs stage 3's identities |
| 6 | Stage 6, more tools | Last, and one at a time |
