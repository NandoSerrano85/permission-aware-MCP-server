# Changelog

Versions follow [semantic versioning](https://semver.org). Before 1.0, a minor version may
change what tools return.

## Unreleased

### Security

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
