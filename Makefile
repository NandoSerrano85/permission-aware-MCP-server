# One command from a clean clone: `make demo`. Runs on synthetic tickets, no account, no network.
PY := .venv/bin/python
BIN := .venv/bin

.PHONY: setup demo serve test lint check eval eval-gate quality quality-full agent-eval agent-eval-claude readme tools-snapshot live-check clean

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

# The PostgreSQL tests run only with TICKET_MCP_TEST_POSTGRES_URL set (CI always sets it
# and enforces the 90% floor). Without it the adapter goes untested, so the floor is 85.
test: setup
	$(BIN)/pytest --cov --cov-report=term-missing $(if $(TICKET_MCP_TEST_POSTGRES_URL),,--cov-fail-under=85)

lint: setup
	$(BIN)/ruff check .
	$(BIN)/ruff format --check .
	$(BIN)/mypy

## Run the labelled scenarios through a real MCP client. Fails unless every case passes.
eval: setup
	$(PY) -m evals run --out results/eval/run.jsonl --summary results/eval/run.md
	$(PY) -m evals gate --candidate results/eval/run.jsonl
	$(PY) -m evals run --server "$(PY) -m evals.testserver" --out results/eval/process.jsonl --summary results/eval/process.md
	$(PY) -m evals gate --candidate results/eval/process.jsonl

## Compare this tree with a base revision (default: origin/main), as the eval-gate workflow does.
eval-gate: setup
	PYTHON=$(PY) scripts/eval_gate.sh $(or $(BASE),origin/main)

## Speed, chunking, scale and accuracy against evals/quality.toml (quick: seconds).
quality: setup
	$(PY) -m evals quality --out results/quality/quick.json --summary results/quality/quick.md

## The same at full size: 10,000 tickets, 16 sessions at once.
quality-full: setup
	$(PY) -m evals quality --profile full --out results/quality/full.json --summary results/quality/full.md

## Natural-language tasks, graded on what the agent did. The reference agent must pass all.
agent-eval: setup
	$(PY) -m evals agents --agent reference --min-success 1 --out results/agents/reference.jsonl
	$(PY) -m evals agents --agent obedient --out results/agents/obedient.jsonl

## The same tasks with a real Claude model. Calls the Claude API: needs `ant auth login`
## or ANTHROPIC_API_KEY, and the "agent" extra. Costs money. MODEL=... EFFORT=...
agent-eval-claude: setup
	$(BIN)/pip install -q -e ".[agent]"
	$(PY) -m evals agents --agent claude --model $(or $(MODEL),claude-opus-5-5) --effort $(or $(EFFORT),medium) --out results/agents/claude.jsonl --summary results/agents/claude.md

## Everything CI runs.
check: lint test eval quality agent-eval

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
