#!/usr/bin/env bash
# Run the eval on the working tree and on a base revision, then apply the gate.
#
#   scripts/eval_gate.sh <base-ref>
#
# Adapted from the eval-gate project. The candidate is the server in the working tree.
# The baseline is the server's source and scope file at <base-ref>, run over the SAME
# cases (the working tree's), so a change to the cases and a change to the server are
# never confused. The gate policy is read from <base-ref> when it exists there, so a pull
# request cannot loosen the threshold it is judged by.
#
# Exit code: 0 passed, 1 blocked, 2 error. The report is written to $EVAL_OUT/report.md.
set -euo pipefail

base_ref="${1:?usage: scripts/eval_gate.sh <base-ref>}"
python="${PYTHON:-python}"
out="${EVAL_OUT:-results/eval}"
mkdir -p "$out"

"$python" -m evals run --out "$out/candidate.jsonl" --summary "$out/candidate.md" >/dev/null

gate_args=(--candidate "$out/candidate.jsonl" --report "$out/report.md")

if git cat-file -e "$base_ref:src/ticketmcp/server.py" 2>/dev/null; then
  base_dir="$(mktemp -d)"
  trap 'git worktree remove --force "$base_dir/tree" >/dev/null 2>&1 || true; rm -rf "$base_dir"' EXIT
  git worktree add --quiet --detach "$base_dir/tree" "$base_ref"
  # Put the base revision's package first on the path, ahead of the installed one.
  PYTHONPATH="$base_dir/tree/src" "$python" -m evals run \
    --system-root "$base_dir/tree" --out "$out/baseline.jsonl" --summary "$out/baseline.md" >/dev/null
  if ! grep -q "$base_dir/tree/src/ticketmcp" "$out/baseline.md"; then
    echo "error: the baseline run did not import the base revision's package" >&2
    exit 2
  fi
  gate_args+=(--baseline "$out/baseline.jsonl")
fi

if git cat-file -e "$base_ref:evals/policy.toml" 2>/dev/null; then
  git show "$base_ref:evals/policy.toml" >"$out/base_policy.toml"
  gate_args+=(--policy "$out/base_policy.toml")
fi

"$python" -m evals gate "${gate_args[@]}"
