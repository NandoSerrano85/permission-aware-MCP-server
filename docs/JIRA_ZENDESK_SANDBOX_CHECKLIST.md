# Checking the Go server's Jira and Zendesk backends against a test site

**Status: not yet run.** The Go server's Jira Service Management and Zendesk backends were
built from each vendor's REST reference and are tested against stand-ins. Their tests show
that they send what the Python server sends. They do not show that a site accepts those
requests, or that it answers as the stand-ins do. This list is how to find out. **Run it
before the Go server is pointed at a site that matters: until it has been run and
recorded, treat both backends as untried.**

On 2026-12-28 the requests and the answers they expect were read against each vendor's
published reference. Nothing in either reference contradicts them. The rows marked
*(reference is silent)* below are what the references do not say, so only a site can.

Run it against a test site: a free Jira Service Management site with a throwaway project,
or a Zendesk trial or sandbox. Never against the site your customers write to.

## Before you start

- Settings come from the environment only. Keep the site address, the account and its
  token or secret out of every file that git tracks, and out of pull requests and issues.
  When you record a result, write what happened, not the address or any ticket text.
- Use an account with the access the server will have in production and no more.
- Edit a copy of `config/scopes.toml`. For Jira an assignment group is a project key and a
  state is a status name. For Zendesk a group is a group's name and a state is one of
  `open`, `pending`, `hold` and `solved`. Give one user a project or group with a few
  tickets in it, and leave another out of every user's scope.
- Build the server: `make go-build`.

`docs/SERVICENOW_SANDBOX_CHECKLIST.md` has an `ask` function that calls one tool over
stdio and prints the answer. It works here unchanged.

The Python server's `TICKET_MCP_BACKEND=jira make live-check` (or `zendesk`) reads from
the site without writing. It is worth running first: the two send the same requests.

## 1. Starting

| Try | Expect |
|---|---|
| Start with the scope file that fits | The server starts. Nothing is printed about the site |
| Name a project or group the site lacks | It does not start, and says which user's group it is |
| Jira: name a status the projects lack in `may_set_states` | It does not start, and lists the statuses there are |
| Jira: name a project that is not a service desk | It does not start: `is not a service desk project` |
| Name a priority the site lacks in a risk rule | It does not start, and lists the priorities there are |
| A wrong token | `could not check the scope file against ...: ticketing system refused the account's credentials or role` |
| Zendesk, with a client id and secret | It starts. A wrong secret: `gave no token for the OAuth client (HTTP 401)` |
| Jira, with `JIRA_CLOUD_ID` and a token with scopes | It starts, and the reads below work, the knowledge base and comments too *(reference is silent on whether a token with scopes reaches the service desk API)* |
| Jira: name a project by a key it had before it was renamed | It does not start: `is now the project ...` *(reference is silent)* |
| Jira: a risk rule that names a priority | It starts. This asks `/rest/api/2/priority`, which Atlassian marks deprecated with no date |
| Zendesk, with a client whose allowed scopes lack `read` or `tickets:write` | It does not start: `gave no token for the OAuth client (HTTP 400)` |
| Stop the network for a second while it starts | It starts, a few seconds late |

In none of these may the address, the account or a token appear in what is printed.

## 2. Reading

| Try | Expect |
|---|---|
| `search_tickets` for a word in a ticket's summary or subject | That ticket, in the user's project or group |
| The same word, where only an out-of-scope project or group has it | Nothing |
| `search_tickets` with `"`, `OR`, `project = X` or `group:1` in the text | Only the words are searched for; nothing else is found |
| `search_tickets` with `"limit": 2` for a word five tickets share, then again with each `next_cursor` | Every matching ticket exactly once, newest update first |
| `get_ticket` with the key in lower case (Jira) or with `#` (Zendesk) | The ticket |
| `get_ticket` for a ticket in another project or group, then for one that does not exist | Both say `ticket not found, or outside your scope` |
| `search_knowledge` | Jira: titles and excerpts. Zendesk: published articles as text, with no tags and no script *(reference is silent on whether the `read` scope covers the help centre, and on whether drafts are returned)* |
| Zendesk: `search_tickets` for a word more than a thousand tickets have, paged to the end | It stops at the thousandth and says there may be more; no error |
| A ticket with no priority, no description or no group | It is read, with those empty |

## 3. Writing

Do each of these on a ticket made for the purpose.

| Try | Expect |
|---|---|
| A note only: preview, approve, commit | `"confirmed": true`. The note is an internal comment (Jira) or a private one (Zendesk), and a customer signed in to the portal does not see it |
| A note with `[a link|http://x]`, `!image.png!`, `<b>bold</b>` or `**bold**` | It reads on the ticket exactly as it was approved, as text *(reference is silent on how Jira reads a request comment's markup, and names `<code>` but not `<pre>` for Zendesk)* |
| A note of several lines, with a blank line and leading spaces | The lines and the spaces are kept |
| A note with `{noformat}` (Jira) or `{{ticket.id}}` (Zendesk) | Refused at the preview |
| A note and a state | Both are on the ticket, and the answer says so |
| Jira: a status no transition leads to from here | Refused at the preview, before anyone is asked to approve |
| Jira: a status two transitions lead to | Refused until `JIRA_TRANSITIONS` names one |
| Jira: a transition that needs a field | Refused at the preview, naming the field |
| Change the ticket in the site between the preview and the commit | Refused: the ticket changed. Zendesk also refuses one changed during the write |
| Commit the same change twice | The second is refused; one note is on the ticket |
| Zendesk: set `hold` where the account has not turned it on, `solved` on a ticket with no assignee, and anything on a closed ticket | Each is refused by Zendesk, and the answer says the ticketing system refused it. Nothing is written |
| Jira: a note on an issue that is not a service desk request | Refused; nothing is written |
| More than 30 changes to one Zendesk ticket in ten minutes | `try again in N seconds` |

## 4. Limits and failures

| Try | Expect |
|---|---|
| Many calls in a minute, until the site answers 429 | `try again in N seconds`, and no call is sent until then |
| Zendesk with a client: leave it running past an hour | Calls go on working: a new token is fetched before the old one ends |
| Zendesk with a client: revoke the token in the admin centre | The next call fetches a new one and works |
| Take the network away | `ticketing system unreachable (...)`, with no address in it |

## What to record

For each row: the date, the build's commit, pass or fail, and what the server answered if
it failed. No addresses, account names, tokens or ticket text.
