# One command from a clean clone: `make demo`. Runs on synthetic tickets, no account, no network.
PY := .venv/bin/python
BIN := .venv/bin

.PHONY: setup demo serve test lint check readme live-check clean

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

## Everything CI runs.
check: lint test

readme: setup
	$(PY) scripts/sync_readme.py

## Read-only checks against YOUR ServiceNow instance. Needs the three SERVICENOW_ variables.
live-check: setup
	$(PY) scripts/live_check.py

clean:
	rm -rf state .pytest_cache .mypy_cache .ruff_cache .coverage
