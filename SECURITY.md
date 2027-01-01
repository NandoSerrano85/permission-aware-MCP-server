# Security

This project is a demonstration of access controls for an AI agent's tools. It is not a
product, and it should not be pointed at a production ticketing system.

## Reporting a problem

Please report a vulnerability privately, through **Security > Report a vulnerability** on
the repository's GitHub page. Do not open a public issue for something that lets an agent
write without approval, read outside its scope, or change the audit log unnoticed.

Include what you did, what you expected the server to refuse, and what it did instead. A
failing test is the most useful report.

Only the latest version on `main` is maintained. The Python source under `src/` is no longer
the server and is about to be removed.

## What counts

The [threat model](README.md#threat-model) lists the controls the server claims and what
each one leaves open. A way around a claimed control is a vulnerability. Something the
"What remains" column or the [limits](README.md#limits) already state is a known limit;
improvements are welcome as ordinary issues.

Known limits worth repeating:

- An agent with a shell on the operator's machine can run the approval command itself.
- In a terminal, an operator's name comes from `LOGNAME` or the account, and nothing checks
  it. Whoever has a shell on the state can be two operators. Remote
  mode signs each approver in.
- Anyone who can edit the state file can rewrite the audit log and its head together.
  Only a signed checkpoint or a head kept elsewhere detects that.
- Over stdio, identity is a configured user name. The backend account is shared, unless
  `SERVICENOW_AUTH=per-user` is set.
