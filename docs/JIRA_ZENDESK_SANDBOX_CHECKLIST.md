# Checking the Go server's Jira and Zendesk backends against a test site

**Status: not yet run.** The Go server's Jira Service Management and Zendesk backends were
built from each vendor's REST reference and are tested against stand-ins. Their tests show
that they send what the Python server sends. They do not show that a site accepts those
requests, or that it answers as the stand-ins do. This list is how to find out, before the
Go server is pointed at a site that matters.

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
| Jira, with `JIRA_CLOUD_ID` and a token with scopes | It starts, and the reads below work |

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
| `search_knowledge` | Jira: titles and excerpts. Zendesk: published articles as text, with no tags and no script |

## 3. Writing

Do each of these on a ticket made for the purpose.

| Try | Expect |
|---|---|
| A note only: preview, approve, commit | `"confirmed": true`. The note is an internal comment (Jira) or a private one (Zendesk), and a customer signed in to the portal does not see it |
| A note with `[a link|http://x]`, `!image.png!`, `<b>bold</b>` or `**bold**` | It reads on the ticket exactly as it was approved, as text |
| A note with `{noformat}` (Jira) or `{{ticket.id}}` (Zendesk) | Refused at the preview |
| A note and a state | Both are on the ticket, and the answer says so |
| Jira: a status no transition leads to from here | Refused at the preview, before anyone is asked to approve |
| Jira: a status two transitions lead to | Refused until `JIRA_TRANSITIONS` names one |
| Jira: a transition that needs a field | Refused at the preview, naming the field |
| Change the ticket in the site between the preview and the commit | Refused: the ticket changed. Zendesk also refuses one changed during the write |
| Commit the same change twice | The second is refused; one note is on the ticket |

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
