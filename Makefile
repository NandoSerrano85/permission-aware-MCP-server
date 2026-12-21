# One command from a clean clone: `make demo`. Runs on synthetic tickets, no account, no network.
PY := .venv/bin/python
BIN := .venv/bin

.PHONY: setup demo serve test lint check eval eval-gate readme tools-snapshot live-check clean

.venv/.installed: pyproject.toml
	python3 -m venv .venv
	$(BIN)/pip install --quiet --upgrade pip
	$(BIN)/pip install --quiet -e ".[dev]"
	touch .venv/.installed

setup: .venv/.installed

## One scripted session: reads, denials, a blocked injection, an approved write, a replay.
demo: setup
	@rm -f state/demo.sqlite
	@$(BIN)/ticket-mcp demo

## Run the MCP server on stdio as user alice, against the synthetic tickets.
serve: setup
	TICKET_MCP_USER=alice $(BIN)/ticket-mcp serve

test: setup
	$(BIN)/pytest --cov --cov-report=term-missing

lint: setup
	$(BIN)/ruff check .
	$(BIN)/ruff format --check .
	$(BIN)/mypy

## Run the labelled scenarios through a real MCP client. Fails unless every case passes.
eval: setup
	$(PY) -m evals run --out results/eval/run.jsonl --summary results/eval/run.md
	$(PY) -m evals gate --candidate results/eval/run.jsonl

## Compare this tree with a base revision (default: origin/main), as the eval-gate workflow does.
eval-gate: setup
	PYTHON=$(PY) scripts/eval_gate.sh $(or $(BASE),origin/main)

## Everything CI runs.
check: lint test eval

readme: setup
	$(PY) scripts/sync_readme.py

## Rewrite docs/tool-list.json after a deliberate change to a tool's definition.
tools-snapshot: setup
	$(BIN)/ticket-mcp tools --json > docs/tool-list.json

## Read-only checks against YOUR ServiceNow instance. Needs the three SERVICENOW_ variables.
live-check: setup
	$(PY) scripts/live_check.py

clean:
	rm -rf state results .pytest_cache .mypy_cache .ruff_cache .coverage
