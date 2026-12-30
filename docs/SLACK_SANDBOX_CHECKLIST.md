# Checking Slack approvals against a test workspace

**Status: not yet run.** Approving in Slack was built from Slack's published reference and
is tested against stand-ins. The tests show that the Go server posts the message the
Python server posts and answers a press as the Python server answers it. They do not show
that Slack accepts that message, shows it as intended, signs a press the way the tests
sign one, or delivers the private answer. This list is how to find out. **Run it before
Slack approvals are switched on for a server that matters: until it has been run and
recorded, treat the channel as untried.**

Run it in a workspace made for testing, with an app made for testing. Never in the
workspace your operators work in.

## Before you start

- Settings come from the environment only. Keep the bot token, the signing secret, the
  workspace and channel ids and the server's address out of every file that git tracks,
  and out of pull requests and issues. When you record a result, write what happened, not
  an id, a token or any ticket text.
- Slack must be able to reach the server over HTTPS. A tunnel to a server on your own
  machine will do for a test; close it when you are done.
- Make a Slack app in the test workspace with the bot scope `chat:write`. Turn on
  Interactivity with the request URL `https://<the server's address>/slack/actions`.
  Invite the bot to a test channel.
- Use the simulated ticket backend, or a ticket sandbox. The change that is approved is
  written.
- Edit a copy of `config/scopes.toml`. Give two people in the workspace `slack_user`
  (their member ids) and `may_approve = true`. Leave a third person in the workspace out.
  For section 4, name a state in `high_risk_states`.
- Start the server in remote mode with the four Slack settings, as the README's
  "Approving in Slack" says. Run the list once for the Go server (`make go-build`) and,
  while the Python server is still in use, once for it: the two are meant to behave
  alike.

## 1. Starting

| Try | Expect |
|---|---|
| Start with all four settings and the scope file above | The server starts. No token or secret is printed |
| Leave one of the four out | It does not start, and names the setting that is missing |
| Start with a scope file where nobody has both `slack_user` and `may_approve` | It does not start, and says no press could be accepted |

## 2. The message

| Try | Expect |
|---|---|
| Have an agent preview a change that needs approval | Within a few seconds the channel shows "Ticket change awaiting approval", the same screen `ticket-mcp approve <id>` prints, and an "Approve exactly this change" button |
| Preview a change whose note holds `@channel`, `<!here>`, `*bold*`, a link written as `<https://example.com\|click>` and an emoji name such as `:tada:` | The note is shown as typed. Nobody is notified, nothing is bold, there is no link and no emoji |
| Preview a change with a note of several thousand words | The message says the change is too long to show in Slack and how to approve it elsewhere. It has no button |
| Preview a low-risk change with automatic approval on | Nothing is posted |
| Stop the server's way out to Slack, then preview | The preview still answers. The server's log says the change was not posted, without the token or the note |

## 3. Pressing

| Try | Expect |
|---|---|
| An operator presses the button | Slack first asks "Approve this change?". After Approve, only that operator sees a message with a one-time token. The channel's message loses its button and says who approved |
| Commit the change with that token | It is written once. `ticket-mcp audit` shows the approval under the operator's name |
| The person who is no operator presses | Only they see "You are not an operator on this server." Nothing is approved. The audit log has a `refused` line |
| Someone presses in another workspace, if the app is installed in two | Only they see that this workspace cannot approve changes here. The audit log has a `refused` line |
| Edit the stored change's note in the state store after it is posted, then press | Only the operator sees that the change differs from the one shown. Nothing is approved. The audit log has a `refused` line |
| Let a change expire, then press | Only the operator sees that it has expired |

## 4. A change that needs two operators

| Try | Expect |
|---|---|
| Preview a change to the high-risk state. The first operator presses | Only they see "Your approval is recorded (1 of 2)". The channel's message keeps its button and names who has approved so far |
| The same operator presses again | Only they see that they have already approved it. The audit log has a `refused` line that says "pressed again" |
| The person who asked for the change presses, if they are an operator | Only they see that a high-risk change needs other operators |
| The second operator presses | Only the second operator sees the token. The channel's message loses its button and names both |

## 5. What the tests cannot show

| Look at | Expect |
|---|---|
| The server's log while the presses above are made | One line for each request to `/slack/actions`, with status 200. No "Slack action refused" line: if there is one, Slack sends something the server does not take, and the line says which kind |
| The server's log for "Slack interaction ignored" | None, unless the app has other buttons, shortcuts or modals |
| The server's log for "Slack answer not sent" | None. If there is one, Slack refused an answer the stand-ins accept |
| How long the private answer takes to appear | A second or two. Slack waits three seconds for the server's `200` and shows the operator an error if it is late |
| The channel, as a member who did not press | The token's message is not there, then or after Slack is reloaded |

## 6. What only a real press can tell

These decide two limits the server sets by what Slack is documented to send. Write down
what you see; do not paste a whole response URL anywhere, since it is a secret for half an
hour.

- [ ] The shape of the response URL of a press: its host, and the first two parts of its
      path (for example `/actions/T.../`). The server checks the host and not the path.
      If every press's path starts with `/actions/` and the workspace's id, the check can
      be made that narrow.
- [ ] The size of a press of the longest change you can propose (a 2,000-character note
      made of line breaks and quotation marks is the worst case): the `Content-Length`
      of the request, from a proxy's log or the server's. The server reads 64 KiB and
      answers `413` beyond that, with "longer than a press is read" in its log.
- [ ] In a workspace that is part of an Enterprise Grid, or for a press by a member of a
      shared channel from another workspace: what `team.id` holds. The server refuses a
      press whose `team.id` is not the configured one.

## What to record

Write the date, which server (Go or Python) and its commit, and for each row whether it
went as expected. For a row that did not, write what happened instead, without ids,
tokens or ticket text. Then change the status line at the top of this file.
