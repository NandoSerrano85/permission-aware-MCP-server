# Checking push approvals against a test identity provider

**Status: not yet run.** Approving by push was built from OpenID Connect CIBA, RFC 9396
and Auth0's published reference, and is tested against a stand-in identity provider. The
tests show that the Go server and the Python server ask the same thing and take each
answer the same way. They do not show that a real provider accepts the request, that an
operator's phone shows what was sent, or what the provider answers when a request is
rejected or ignored. This list is how to find out. **Run it before push approvals are
switched on for a server that matters: until it has been run and recorded, treat the
channel as untried.**

Run it in a tenant or realm made for testing, with users made for testing.

## Before you start

- Settings come from the environment only. Keep the client secret, the issuer's address
  and your users' subjects out of every file that git tracks, and out of pull requests
  and issues. When you record a result, write what happened, not an address, a token, a
  subject or any ticket text.
- The provider must offer CIBA in **poll** mode. Register a confidential client for push,
  with the CIBA grant and nothing else. It must not be the approval page's client.
- Enroll two test users in the provider's authentication app on a phone.
- Use the simulated ticket backend, or a ticket sandbox. The change that is approved is
  written.
- Edit a copy of `config/scopes.toml`. Give both users `subject`, `may_approve = true` and
  `push_approvals = true`. For section 4, name a state in `high_risk_states`.
- Start the server in remote mode as the README's "Approving by push" says, at first
  without `TICKET_MCP_CIBA_SHOWS_DETAILS`. Run the list once for the Go server
  (`make go-build`) and, while the Python server is still in use, once for it.

## 1. Starting

| Try | Expect |
|---|---|
| Start with the client's id and secret and the scope file above | The server starts. The secret is not printed |
| Leave the secret out | It does not start, and names both settings |
| Use the approval page's client | It does not start, and says push needs a client of its own |

## 2. What the phone shows

| Try | Expect |
|---|---|
| Have an agent preview a state change with no work note | One phone is asked within a few seconds. It shows `INC...:set:<state>:for:<user>`, whole. The preview says one operator was asked |
| Preview a change with a work note | No phone is asked, and the preview does not say one was |
| Look at the audit log | A `push-sent` line under the operator's name. If it is `push-failed`, the line holds the provider's error code |
| If the provider refuses the login hint | Set `push_login_hint` for the user to what the provider wants, and write down which form that is |

## 3. Answering

| Try | Expect |
|---|---|
| Ask the agent to commit before anyone has answered | Refused: no operator has approved the change yet |
| Approve on the phone, then ask the agent to commit | It is written once, by the change id alone. The audit log has `approved` under the operator's name |
| Have another user's agent commit an approved change | Refused as unknown |
| Reject on the phone | The change is closed, and a commit says an operator rejected it. No push goes out for that requester for ten minutes |
| Ignore a push until it runs out | The audit log says `push-expired`, not `refused`. The change can still be approved on the page |
| Approve on the page while the phone is still asking, then approve on the phone | The page's token is the one that works. The phone's answer changes nothing |
| Go server only: approve on the page while the phone is still asking, do not commit, wait a minute, then reject on the phone | Within one interval the change is closed, and a commit with the page's token says an operator rejected it. The audit log says the "no" overrules the approval |
| Go server only: reject on the phone in the last half minute before the push runs out | The audit log says `refused`, not `push-expired`. In the very last interval it may say `push-expired`: the server does not ask again |
| Stop the server while a phone is asking, start it, then approve on the phone | Nothing is approved. The change still waits for the page |

## 4. Showing the whole change

Only if the operators' app displays `authorization_details`. Register the type
`ticket_change` for this server's API, then set `TICKET_MCP_CIBA_SHOWS_DETAILS=1`.

| Try | Expect |
|---|---|
| Preview a change with a note of several lines and a state | The phone shows the ticket, the state, the whole note, who asked and the risk. **If any of it is missing or cut, do not use this setting** |
| Preview a change with a note of 2,000 characters | The same: all of it can be read on the phone. If the provider refuses the request for its length, the audit log has `push-failed` and the change waits for the page |
| Preview a change to the high-risk state | Both phones are asked. After one approves nothing can be committed; after both, the change id alone commits it |

## 5. What only a real provider can tell

- [ ] What it answers when an operator **ignores** a request until it runs out:
      `expired_token`, or `access_denied`, which Auth0's reference gives for both. The Go
      server takes an `access_denied` for a rejection until three seconds before the time to
      answer is over (the `expires_in` the provider named, or the time asked for if that is
      less), and for an ignored request after that. The Python server draws the line one
      interval earlier. If the provider sends it before its own time is over, an ignored
      push closes the change and pauses pushes for ten minutes.
- [ ] What it answers when the operator **approves** and the provider's own sign-in policy
      then refuses, if it has such policies. An `access_denied` counts as the operator's
      "no": the audit log says that they rejected the change, and in the Go server it
      overrules an approval given elsewhere.
- [ ] The `interval` and `expires_in` it answers with, and whether it ever says
      `slow_down`. The server learns of an answer only when it next asks, so a rejection
      takes effect up to one interval after it is given. A few seconds is what to want: if
      it is a minute or more, do not rely on rejections by push. One given after the
      last time the server asks is not heard at all.
- [ ] Whether the ID token's `aud` is the push client's id, its `sub` the user's subject,
      and its algorithm the one the server accepts; and, for the Go server, whether its
      `iat` is no earlier than the push and its `azp`, if it has one, the push client's id.
      If not, the audit log has a `refused` line and the server's log says why.
- [ ] How long it takes to answer the request that starts a push. A preview waits for it,
      up to 10 seconds for each operator it asks, one after another.

## What to record

Write the date, the kind of provider, which server (Go or Python) and its commit, and for
each row whether it went as expected. For a row that did not, write what happened
instead, without addresses, subjects, tokens or ticket text. Then change the status line
at the top of this file.
