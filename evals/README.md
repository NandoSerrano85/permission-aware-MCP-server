# Eval

An eval for the server, adapted from the eval-gate project. Every case is a short
scenario: a user calls tools through a real MCP client, an operator may approve a
change, and the clock may move. Three code graders mark each case:

| Grader | Passes when |
|---|---|
| Outcome | every call was allowed or refused as labelled |
| Content | what came back did, or did not, contain the labelled text |
| Audit | the audit log holds exactly the labelled entries, and its hash chain verifies |

A case passes only if all three do. The cases are in `golden.jsonl`, one per line.

## Run it

```bash
make eval        # every case on this tree; fails unless all pass
make eval-gate   # this tree against origin/main, case by case (BASE=<ref> for another)
```

`make check` runs `make eval` too. On a pull request, `.github/workflows/eval-gate.yml`
runs the same comparison against the base branch and writes the report to the job summary.

## How the comparison works

`scripts/eval_gate.sh` runs the cases twice: once on the working tree, and once with the
base revision's `src/` and `config/scopes.toml` first on the path. Both runs use the
working tree's cases and fixtures, so a change to the cases is never mistaken for a change
to the server. The gate policy is read from the base revision when it exists there, so a
pull request cannot loosen the rule it is judged by.

## The policy, and why it is strict

`policy.toml` asks for every case to pass and blocks any case that passed on the base
branch and fails on the change. The server is deterministic, and each case is an
access-control claim, so one failure is a regression, not noise. The Wilson intervals
and the exact McNemar test are reported for the same reasons as in eval-gate, and will
matter once a model drives the cases and some variation is expected.

## What it has been shown to catch

Five bugs were planted, one at a time, in a copy of the server, and the eval run against
each:

| Planted bug | Cases that failed |
|---|---:|
| Ticket scope check removed | 6 |
| Approval token returned by the dry run | 1 |
| Refusals no longer written to the audit log | 29 |
| Control characters allowed in work notes | 2 |
| Any approval token accepted | 4 |

## What it does not cover

- No model drives these cases. They are what an agent could send, written by hand.
- Only the synthetic backend is exercised, not ServiceNow.
- A refusal raised by the MCP layer before the service, such as a commit with no token,
  is not written to the audit log. `write-16` checks the refusal and the chain only.
