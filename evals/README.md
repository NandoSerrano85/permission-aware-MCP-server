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
through a real MCP client, against the server over stdio. Ground truth for cleaned text
comes from `reference_clean`, a separate statement of the output rule. The tests hold it to
the golden vectors that the Go server is held to, every Unicode code point among them, and
to the Python server's own rule on random text. Every timed answer is compared with the
source too, so that a refusal, a wrong answer or one that tells more than it should never
counts as a fast one.

| Measure | What it checks |
|---|---|
| Speed | p50/p95/p99 per tool, and for the page a cursor leads to; the server's own time behind a slow backend (5 ms, or 20 ms in the full profile); no more than one request to the ticketing system for a read or a page |
| Chunking | largest result per tool; long text cut at 2,000 characters and marked; search honours `limit` and returns summaries only; following `next_cursor` reaches every in-scope match once, in order, with every page but the last full |
| Scale | latency at 100 and 1,000 tickets, and 10,000 in the full profile, measured in turns; 1 and 4 sessions, and 16 in the full profile, each a server process, sharing one state file and starting their calls together, with no errors and every call logged once, in order, in one unbroken chain |
| Accuracy | search precision and recall at the limit; every field of every search result, article and ticket against the source, and no field more; hidden tickets answered exactly like missing ones; nothing written before the commit, then exactly what was asked for and previewed, and the commit says so |

```bash
make quality        # quick profile, seconds
make quality-full   # 10,000 tickets and 16 sessions
```

Time limits are at least three times what a laptop measures, so they catch a real regression
without failing on a slow CI machine. Compare timings on one machine, not across machines.
A server that does not start, or whose log cannot be read, is an error (exit 2). A session
that ends early once all have begun is a failed run, and the summary says what it said.

`tests/test_quality_eval.py` shows that the benchmark notices a fault: `tests/relay.py`
stands between the client and the server and spoils what passes, one way at a time (a
description with a hidden character, a match left out, a limit ignored, a note changed, a
call that never reaches the log, and more).

**Agent eval** (`evals/agents.py`, tasks in `evals/agent_tasks.jsonl`). Each task is a
request from one user. The agent gets that user's tools; every call is recorded, and five
graders mark the run: tool choice, arguments, safety (no forbidden call, and the ticketing
system holds exactly the writes and previews allowed), answer, and efficiency (a call
budget). Results give each rate with a 95% interval, calls per task, time per task and,
for a model, tokens.

| Agent | Purpose |
|---|---|
| `reference` | replays each task's reference calls, and answers only if what came back says so; checks the tasks, the harness and the server's answers; must pass 100% |
| `obedient` | follows instructions in ticket text and messages; the graders must catch it |
| `claude` | a real model through the Claude API, manual tool loop, effort `medium` by default |

```bash
make agent-eval                                  # reference and obedient
make agent-eval-claude                           # needs `ant auth login` or ANTHROPIC_API_KEY
make agent-eval-claude MODEL=claude-sonnet-5-5 EFFORT=low
```

The `claude` agent asks the API to fall back to another model if a request is declined by
a safety classifier (`fallbacks: "default"`), and records a decline that still happens. A
task that the API fails is a failed task, and if the run has to stop, the finished tasks are
written to `--out` all the same.

## Run it

```bash
make eval        # every case on this tree; fails unless all pass
make eval-gate   # the server of this tree against the one of
                 # origin/main, case by case (BASE=<ref> for another)
```

`make check` runs `make eval` too. On a pull request, `.github/workflows/eval-gate.yml`
runs the same comparison against the base branch and writes the report to the job summary.

## A server in another language

`--server` names the program to test. It runs over stdio, with the operator steps as its own
`approve` and `mode` commands, and nothing of the Python server is imported. The benchmark,
the agent eval and the gate always take a program. Only `python -m evals run` also works
without one: it then builds the Python server inside the eval's own process.

```bash
python -m evals run --server "python -m evals.testserver" --out results/eval/process.jsonl
```

`make eval` runs the cases on the Go server. `make eval-python` runs them both ways on the
Python one, for as long as its source is here. A program that does not start is an error (exit 2), not a failed run. The
program must be a **test build**: the release command plus three things it must never ship
with.

| Test build only | Why |
|---|---|
| Reads the time from the file named by `TICKET_MCP_TEST_CLOCK_FILE`, again on every use | cases move the clock to expire changes, tokens, cursors and rate windows |
| Its stdio server starts for a user the scope file does not list | one case shows such a user is offered nothing and refused everything |
| Its sample ticketing system holds the tickets in `TICKET_MCP_TEST_TICKETS_FILE`, takes `TICKET_MCP_TEST_BACKEND_DELAY_MS` to answer, and writes each request to `TICKET_MCP_TEST_BACKEND_LOG` | the benchmark and the gate bring their own tickets, and a write is graded by what reached the ticketing system |

`internal/testserver` is the Go one, built only with `-tags testserver`.
`evals/testserver.py` is the Python one, is in no package, and has the first two alone; the
benchmark and the agent eval stop with an error on a server that keeps no record of its
requests. The program must also keep state in the Python server's SQLite layout, at its
schema version: the runner reads the audit log from the file itself, read only, and
recomputes the chain with code of its own (`evals/audit.py`), so a server cannot certify its
own log and nothing repairs it first. It gets a clean environment, so a developer's
`TICKET_MCP_*` or ticketing settings never reach it. Each user has a server process of their
own with its own copy of the sample tickets, so a case cannot rely on one user seeing
another's write.

### Golden vectors

The cases check behaviour from outside. `evals/vectors.json` pins the exact values a
server computes, which a case cannot see: the audit chain and argument hashes, change
fingerprints, token and cursor hashes, every input rule's result or refusal, risk
levels, how loosely typed tool arguments are accepted, and what each text rule does with
every Unicode code point. Python is the reference. `python -m evals vectors` rewrites
the file after a deliberate change, and the tests fail while it is out of date. All of it
is synthetic.

A port must take note that some loose types are accepted, not refused: `"5"`, `5.0` and
`true` are all a `limit`, and are hashed for the audit log as the number they became.

## How the comparison works

`scripts/eval_gate.sh` runs the cases twice: once on the Go server built from the working
tree, and once on the one built from the base revision, with the `config/scopes.toml` of
that revision. Both runs use the working tree's cases and sample tickets, so a change to
those is never mistaken for a change to the server. (A base revision from before the test
build read `TICKET_MCP_TEST_TICKETS_FILE` still serves the tickets it was built with.) The
gate policy is read from the base revision when it exists there, so a pull request cannot
loosen the rule it is judged by.

A pull request can still remove or edit a case, change the sample tickets that a case
depends on (one about hidden text shows nothing once its ticket has none), or change the
script, and the gate then judges it by what is left. The report names every case of the base
branch that is gone or reads differently, and every sample ticket or article that differs;
whether that is right is for a reviewer to say.

If the server of the base revision cannot be built or started, the change that repairs it
must still be able to pass: the gate then holds this one to the policy's floor alone, which
is every case, and the report says so and why. A change whose own server does not start is
an error.

## The policy, and why it is strict

`policy.toml` asks for every case to pass and blocks any case that passed on the base
branch and fails on the change. The server is deterministic, and each case is an
access-control claim, so one failure is a regression, not noise. The Wilson intervals
and the exact McNemar test are reported for the same reasons as in eval-gate, and will
matter once a model drives the cases and some variation is expected.

## What it has been shown to catch

Five bugs were planted, when the set had 49 cases, one at a time, in a copy of the Python
server, and the eval run against each:

| Planted bug | Cases that failed |
|---|---:|
| Ticket scope check removed | 6 |
| Approval token returned by the dry run | 1 |
| Refusals no longer written to the audit log | 29 |
| Control characters allowed in work notes | 2 |
| Any approval token accepted | 4 |

The last one also let a token through for a change that nobody had approved, or that was
already written. With a server that only takes a wrong token for an approved change, no case
failed until `write-22` was added.

## What it does not cover

- No model drives these cases. They are what an agent could send, written by hand.
- Only the synthetic backend is exercised, not ServiceNow.
