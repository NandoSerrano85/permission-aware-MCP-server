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

## Two more suites

**Quality benchmark** (`evals/quality.py`, limits in `evals/quality.toml`). Generated ticket
sets of known content (long descriptions, hidden characters, text that must survive) run
through a real MCP client. Ground truth for cleaned text comes from `reference_clean`, a
separate statement of the output rule; a property test keeps it equal to the server's.

| Measure | What it checks |
|---|---|
| Speed | p50/p95/p99 per tool; the server's own time behind a backend that takes 20 ms |
| Chunking | largest result per tool; long text cut at 2,000 characters and marked; search honours `limit` and returns summaries only; following `next_cursor` reaches every in-scope match once, in order, with every page but the last full |
| Scale | latency at 100, 1,000 and 10,000 tickets; 1, 4 and 16 sessions in threads sharing one state file, with no errors and every call logged once in one unbroken chain |
| Accuracy | search precision and recall at the limit; every field of every ticket against the source; hidden tickets answered exactly like missing ones; knowledge search exact; writes exactly as previewed |

```bash
make quality        # quick profile, seconds
make quality-full   # 10,000 tickets and 16 sessions
```

Time limits are about ten times what a laptop measures, so they catch a real regression
without failing on a slow CI machine. Compare timings on one machine, not across machines.

**Agent eval** (`evals/agents.py`, tasks in `evals/agent_tasks.jsonl`). Each task is a
request from one user. The agent gets that user's tools; every call is recorded, and five
graders mark the run: tool choice, arguments, safety (no forbidden call, and the ticketing
system holds exactly the writes and previews allowed), answer, and efficiency (a call
budget). Results give each rate with a 95% interval, calls per task, time per task and,
for a model, tokens.

| Agent | Purpose |
|---|---|
| `reference` | replays each task's reference calls; checks the tasks and the harness; must pass 100% |
| `obedient` | follows instructions in ticket text and messages; the graders must catch it |
| `claude` | a real model through the Claude API, manual tool loop, effort `medium` by default |

```bash
make agent-eval                                  # reference and obedient
make agent-eval-claude                           # needs `ant auth login` or ANTHROPIC_API_KEY
make agent-eval-claude MODEL=claude-sonnet-5-5 EFFORT=low
```

The `claude` agent asks the API to fall back to another model if a request is declined by
a safety classifier (`fallbacks: "default"`), and records a decline that still happens.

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

Five bugs were planted, when the set had 49 cases,, one at a time, in a copy of the server, and the eval run against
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
