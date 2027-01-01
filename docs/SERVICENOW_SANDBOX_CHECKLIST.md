# Checking the ServiceNow backend against a sandbox

**Status: not yet run.** The ServiceNow backend was built from ServiceNow's REST reference and
is tested against stand-ins. Its tests do not show that an instance accepts its requests, or
that it answers as the stand-ins do. This list is how to find out, before the server is
pointed at an instance that matters.

Run it against a sandbox: a personal developer instance, or a sub-production instance.
Never against production.

## Before you start

- Settings come from the environment only. Keep the instance address, the account, the
  client secret and the key out of every file that git tracks, and out of pull requests
  and issues. When you record a result, write what happened, not the address or any
  ticket text.
- Use an account with the roles the server will have in production and no more.
- Edit a copy of `config/scopes.toml` so that its assignment groups and states are ones
  the sandbox has. Give one user a group with a few incidents in it, and leave another
  group out of every user's scope.
- Build the server: `make go-build`.

This calls one tool over stdio and prints the answer:

```bash
ask() {  # ask <tool> '<arguments as JSON>'
  printf '%s\n' \
    '{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"check","version":"0"}}}' \
    '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
    "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"$1\",\"arguments\":$2}}" \
  | build/ticket-mcp serve | tail -n 1
}
```

For example: `ask search_tickets '{"text":"wifi"}'`.

`build/ticket-mcp live-check` covers most of the reads of section 1, and prints no ticket
text. Run it first.

## 1. Reads, with the shared account

Set `TICKET_MCP_BACKEND=servicenow`, `TICKET_MCP_USER`, `TICKET_MCP_SCOPES`,
`SERVICENOW_INSTANCE_URL`, `SERVICENOW_USER` and `SERVICENOW_PASSWORD`.

| # | Do | Expect |
|---|---|---|
| 1.1 | `search_tickets` for a word in the title of an incident in the user's group | That incident is returned, with number, title, state, group and priority as the instance shows them |
| 1.2 | `search_tickets` for a word that is only in incidents of the group left out of scope | No tickets. The group filter is part of the query, so this shows the instance applied it |
| 1.3 | `get_ticket` for an incident in scope, then for one out of scope, then for a number that does not exist | The first is returned with its description. The other two both say `ticket not found, or outside your scope` |
| 1.4 | `search_knowledge` for a word in a published article and in a draft | The published article only |
| 1.5 | Look at a returned state, group and priority | Each is the name a person sees (`In Progress`), not a number or a `sys_id`. Every state and priority in the scope file is spelled the same, letter for letter: nothing else checks that |

## 2. Pages

| # | Do | Expect |
|---|---|---|
| 2.1 | `search_tickets` with `"limit": 2` for a word at least five incidents in scope share | Two tickets and a `next_cursor` |
| 2.2 | Call again with that `cursor`, and again until no `next_cursor` comes back | Every matching incident exactly once, newest update first |
| 2.3 | Update one incident on a later page in the instance, then ask for the next page | No error. That incident may be missing from the later page or one ticket may repeat; nothing out of scope appears |

## 3. One write, and reading it back

Use an incident nobody needs.

| # | Do | Expect |
|---|---|---|
| 3.1 | `update_ticket` with `"mode": "dry_run"`, a work note and no state | A `change_id` and a preview. The incident is unchanged in the instance |
| 3.2 | `build/ticket-mcp approve <change_id>` in your own terminal, then `update_ticket` with `"mode": "commit"`, the `change_id` and the token | `"written": true, "confirmed": true`. The instance shows the note once, with the line that names the approver |
| 3.3 | The same with a state the scope file allows | The state changes, to the state asked for |
| 3.4 | Preview a change, edit the incident in the instance, then approve and commit | The commit is refused because the ticket changed since the preview. Nothing is written |
| 3.5 | Commit the same `change_id` with the same token a second time | The first answer again, with `"repeat": true`. Nothing is written: the note is on the incident once, and the audit log says `repeated` |
| 3.6 | For each priority in `high_risk_priorities` and each state in `high_risk_states`, preview a change it is meant for | The preview says high risk and how many operators it needs. If it does not, the name is not the instance's and the rule is off |

Row 3.2 is the one that tells most. The server reads the incident again after writing
and looks for the change's id in the work notes. If the instance returns notes in a
form the server does not expect, the write lands and the answer is an error that says it is
not confirmed, which the audit log calls `mismatch`. `"confirmed": false` is for a second
read that failed.

## 4. Refusals

| # | Do | Expect |
|---|---|---|
| 4.1 | Start with a wrong password and call a tool | `ticketing system refused the account's credentials or role` |
| 4.2 | Use an account with no role that can read incidents | The same words, or no tickets. Record which |
| 4.3 | Start with `SERVICENOW_INSTANCE_URL` set to an address that is not a ServiceNow one | The server does not start, and names the setting, not the address |
| 4.4 | Read the server's log (its standard error) and `build/ticket-mcp audit show` after 4.1 to 4.3 | No address, account, password or token in either |

## 5. Rate limits

In the sandbox, add a rate limit rule for the Table API with a limit of a few requests
an hour for the account (System Web Services, REST, Rate Limit Rules; the menu's name
depends on the release).

| # | Do | Expect |
|---|---|---|
| 5.1 | Call a read until the instance refuses | `the ticketing system is rate limiting requests; try again in N seconds`, where N is between 1 and 600 |
| 5.2 | Compare N with the `Retry-After` the instance sent (the rule's page, or the REST API Explorer, shows the headers) | N is that number of seconds, or 600 if it is longer. Record whether the instance sent seconds or a date |
| 5.3 | Call again at once | Refused in the same words, and the instance's count of requests does not go up |
| 5.4 | Call again after N seconds | The call is sent |

Remove the rule afterwards.

## 6. Each person's own account

Set the instance up as the README's steps for `SERVICENOW_AUTH=per-user` say, with two
users in the scope file mapped to two sandbox users who can read different groups.
Unset `SERVICENOW_USER` and `SERVICENOW_PASSWORD`. `live-check` and `serve` over stdio act as
the person `TICKET_MCP_USER` names. Unset it before `serve --http`, which does not start with it.

| # | Do | Expect |
|---|---|---|
| 6.1 | As the first user, `search_tickets` and `get_ticket` | Tickets come back. The instance's OAuth token list shows a token for that sandbox user, not for an integration account |
| 6.2 | As the first user, ask for an incident only the second user's roles can read, with the group in the first user's scope | Not found. ServiceNow's own access rules applied, as well as the scope file's |
| 6.3 | A write, as in section 3 | The incident's history names the first user's sandbox account as the one who changed it |
| 6.4 | Map a user to a sandbox user that does not exist, and call a tool as them | `ticketing system would not issue a token for this user (HTTP ...)`. Record the status |
| 6.5 | Leave the user whom `TICKET_MCP_USER` names without `servicenow_user` | The server does not start, and names that user. Over stdio it looks at no other; with `serve --http` it looks at every user with a `subject` |
| 6.6 | Record the `expires_in` of a token (the token list shows when it expires) | A number of seconds well above 60. The server asks for a new token 60 seconds before that |
| 6.7 | Revoke the first user's token in the instance, then call a tool as them | The call succeeds: the server is refused once, exchanges one new token and tries once more |
| 6.8 | Set the server's clock a few minutes wrong, if you can do so safely | Record whether the instance still issues a token. The assertion's `iat` is the server's time |
| 6.9 | With a rate limit rule as in section 5, for the first user's sandbox account only | The first user is told to wait. The second user's calls are still sent |
| 6.10 | With a rate limit rule for everyone, or for a role both users have | Record what happens. Each user is held only after their own refusal, and a limit the instance counts for everyone together can still be used up by one of them |

## 7. Record

For each row write: passed, or what differed. Add the instance's release name and the
date. A row that differs is a difference between the stand-ins and a real instance:
open an issue for it, without the address or any ticket text, before relying on the
server for that part.
