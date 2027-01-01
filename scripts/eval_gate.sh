#!/usr/bin/env bash
# Run the eval on the Go server of the working tree and of a base revision, then apply the
# gate.
#
#   scripts/eval_gate.sh <base-ref>
#
# Adapted from the eval-gate project. The candidate is the server in the working tree.
# The baseline is the server built from <base-ref>, with the scope file there, run over the
# SAME cases and sample tickets (the working tree's), so a change to those and a change to
# the server are never confused. (A base from before the test build took its tickets from
# TICKET_MCP_TEST_TICKETS_FILE still serves its own.) The gate policy is read from <base-ref>
# when it exists there, so a pull request cannot loosen the threshold it is judged by. It can
# still change a case, a sample ticket or this script: the report names such cases and
# tickets, and a reviewer must look.
#
# A base whose server cannot be built or started must not block the change that repairs it:
# the candidate is then held to the policy's floor alone, and the report says so.
#
# Exit code: 0 passed, 1 blocked, 2 error. The report is written to $EVAL_OUT/report.md.
set -euo pipefail

base_ref="${1:?usage: scripts/eval_gate.sh <base-ref>}"
python="${PYTHON:-python}"
go="${GO:-go}"
out="${EVAL_OUT:-results/eval}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
# A run that stops early must not leave the last one's verdict behind.
rm -f "$out"/{candidate,baseline}.{jsonl,md} "$out/report.md" "$out"/base_{policy.toml,cases.jsonl,tickets.json}

# Git fails here on a revision it does not know: without this, a mistyped one would pass for
# one without a server, and the gate would compare with nothing.
base="$(git rev-parse --verify --quiet "$base_ref^{commit}")" || {
  echo "error: no such revision: $base_ref" >&2
  exit 2
}

work="$(mktemp -d)"
trap 'git worktree remove --force "$work/tree" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT

# build <tree> <program>: the test build of the server in that tree.
build() { (cd "$1" && "$go" build -tags testserver -o "$2" ./internal/testserver); }

if ! { build . "$work/candidate" && "$python" -m evals run --server "$work/candidate" \
  --out "$out/candidate.jsonl" --summary "$out/candidate.md" >/dev/null; }; then
  echo "error: this change's server could not be run" >&2
  exit 2
fi

gate_args=(--candidate "$out/candidate.jsonl" --report "$out/report.md")

if git cat-file -e "$base:internal/testserver/main.go" 2>/dev/null; then
  git worktree add --quiet --detach "$work/tree" "$base"
  if { build "$work/tree" "$work/baseline" && "$python" -m evals run --server "$work/baseline" \
    --system-root "$work/tree" --out "$out/baseline.jsonl" --summary "$out/baseline.md" \
    >/dev/null; } 2>"$work/why"; then
    gate_args+=(--baseline "$out/baseline.jsonl")
  else
    gate_args+=("--no-baseline=$(cat "$work/why")")
  fi
fi

if git cat-file -e "$base:evals/policy.toml" 2>/dev/null; then
  git show "$base:evals/policy.toml" >"$out/base_policy.toml"
  gate_args+=(--policy "$out/base_policy.toml")
fi

if git cat-file -e "$base:evals/golden.jsonl" 2>/dev/null; then
  git show "$base:evals/golden.jsonl" >"$out/base_cases.jsonl"
  gate_args+=(--base-cases "$out/base_cases.jsonl")
fi

if git cat-file -e "$base:internal/samples/tickets.json" 2>/dev/null; then
  git show "$base:internal/samples/tickets.json" >"$out/base_tickets.json"
  gate_args+=(--base-tickets "$out/base_tickets.json")
fi

"$python" -m evals gate "${gate_args[@]}"
