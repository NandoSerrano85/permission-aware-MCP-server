# One command from a clean clone: `make demo`. Runs on synthetic tickets, no account, no network.
PY := .venv/bin/python
BIN := .venv/bin
GO ?= go

.PHONY: setup demo serve test lint check eval eval-python eval-gate quality quality-full agent-eval agent-eval-claude readme tools-snapshot tracker-tool-list live-check clean go-build go-check go-fuzz release

.venv/.installed: pyproject.toml
	python3 -m venv .venv
	$(BIN)/pip install --quiet --upgrade pip
	$(BIN)/pip install --quiet -e ".[dev]"
	touch .venv/.installed

setup: .venv/.installed

## One scripted session: reads, denials, a blocked injection, an approved write, a replay.
demo:
	@rm -f state/demo.sqlite
	@$(GO) run ./cmd/ticket-mcp demo

## Run the MCP server on stdio as user alice, against the synthetic tickets.
serve:
	TICKET_MCP_USER=alice $(GO) run ./cmd/ticket-mcp serve

# The PostgreSQL tests run only with TICKET_MCP_TEST_POSTGRES_URL set (CI always sets it
# and enforces the 90% floor). Without it the adapter goes untested, so the floor is 85.
test: setup
	$(BIN)/pytest --cov --cov-report=term-missing $(if $(TICKET_MCP_TEST_POSTGRES_URL),,--cov-fail-under=85)

lint: setup
	$(BIN)/ruff check .
	$(BIN)/ruff format --check .
	$(BIN)/mypy

## Run the labelled scenarios against the server through a real MCP client. Fails unless
## every case passes.
eval: setup go-build
	$(PY) -m evals run --server "$(GO_TEST_SERVER)" --out results/eval/go.jsonl --summary results/eval/go.md
	$(PY) -m evals gate --candidate results/eval/go.jsonl

## The same against the Python server, whose source is about to go.
eval-python: setup
	$(PY) -m evals run --out results/eval/run.jsonl --summary results/eval/run.md
	$(PY) -m evals gate --candidate results/eval/run.jsonl
	$(PY) -m evals run --server "$(PY) -m evals.testserver" --out results/eval/process.jsonl --summary results/eval/process.md
	$(PY) -m evals gate --candidate results/eval/process.jsonl

## Compare the Go server of this tree with the one of a base revision (default: origin/main),
## as the eval-gate workflow does.
eval-gate: setup
	PYTHON=$(PY) scripts/eval_gate.sh $(or $(BASE),origin/main)

## Speed, chunking, scale and accuracy of the Go server against evals/quality.toml (quick: seconds).
quality: setup go-build
	$(PY) -m evals quality --server "$(GO_TEST_SERVER)" --out results/quality/quick.json --summary results/quality/quick.md

## The same at full size: 10,000 tickets, 16 sessions at once.
quality-full: setup go-build
	$(PY) -m evals quality --server "$(GO_TEST_SERVER)" --profile full --out results/quality/full.json --summary results/quality/full.md

## Natural-language tasks, graded on what the agent did. The reference agent must pass all.
agent-eval: setup go-build
	$(PY) -m evals agents --server "$(GO_TEST_SERVER)" --agent reference --min-success 1 --out results/agents/reference.jsonl
	$(PY) -m evals agents --server "$(GO_TEST_SERVER)" --agent obedient --out results/agents/obedient.jsonl

## The same tasks with a real Claude model. Calls the Claude API: needs `ant auth login`
## or ANTHROPIC_API_KEY, and the "agent" extra. Costs money. MODEL=... EFFORT=...
agent-eval-claude: setup go-build
	$(BIN)/pip install -q -e ".[agent]"
	$(PY) -m evals agents --server "$(GO_TEST_SERVER)" --agent claude --model $(or $(MODEL),claude-opus-5-5) --effort $(or $(EFFORT),medium) --out results/agents/claude.jsonl --summary results/agents/claude.md

## The server, and the test build that the eval drives (never shipped).
GO_TEST_SERVER := $(CURDIR)/build/ticket-mcp-testserver

go-build:
	$(GO) build -o build/ticket-mcp ./cmd/ticket-mcp
	$(GO) build -tags testserver -o $(GO_TEST_SERVER) ./internal/testserver

## The server's tests, every eval case, and one state store shared with Python. The PostgreSQL
## tests run only with TICKET_MCP_TEST_POSTGRES_URL set. With it, and always in CI (GitHub sets
## CI), every test that docs/controls.toml rests on must have passed and not been skipped.
## Without -count=1, Go would show an old result after a change to a document, which it does
## not see.
## The tests of the benchmark and the agent eval need this server too: `make test` skips them.
go-check: eval
	test -z "$$(gofmt -l cmd internal)"
	$(GO) vet ./...
	$(GO) vet -tags testserver ./...
	mkdir -p results
	$(GO) test -count=1 -json ./... > results/go-test.json || { $(PY) scripts/go_failures.py results/go-test.json; exit 1; }
	$(if $(CI)$(TICKET_MCP_TEST_POSTGRES_URL),TICKET_MCP_TEST_RESULTS="$(CURDIR)/results/go-test.json" $(GO) test -count=1 -run TestEveryPieceOfEvidencePassed ./internal/repository)
	TICKET_MCP_TEST_GO_SERVER="$(GO_TEST_SERVER)" $(BIN)/pytest -rs tests/test_go_port.py tests/test_go_protocol.py tests/test_go_remote.py tests/test_go_servicenow.py tests/test_go_jira_zendesk.py tests/test_go_approval_page.py tests/test_go_slack.py tests/test_go_push.py tests/test_go_tenants.py tests/test_go_checkpoints.py tests/test_go_tracing.py tests/test_go_oversight.py tests/test_quality_eval.py

## Each Go fuzz target in turn, FUZZTIME apiece.
go-fuzz:
	@for package in $$($(GO) list ./...); do \
	  for target in $$($(GO) test -list '^Fuzz' $$package | grep '^Fuzz'); do \
	    $(GO) test -run '^$$' -fuzz "^$$target$$" -fuzztime $(or $(FUZZTIME),10s) $$package || exit 1; \
	  done; \
	done

## What a release is made of, in build/dist, and what the container image is made of, in
## build/image. It publishes nothing. CHANGES=1 allows a tree with changes in it, for a trial.
release:
	rm -rf build/dist build/image
	$(GO) run ./internal/release --out build/dist --image build/image $(if $(CHANGES),--allow-changes)

## Most of what CI runs. Not here: go-fuzz, govulncheck, pip-audit, release and eval-gate.
check: lint test eval-python quality agent-eval go-check

## Put what the demo prints now into README.md.
readme:
	$(GO) test ./internal/cli -run TestTheDemoIsWhatTheReadmeShows -update-readme

## Rewrite docs/tool-list.json after a deliberate change to a tool's definition.
tools-snapshot:
	$(GO) run ./cmd/ticket-mcp tools --json > docs/tool-list.json

## Rewrite docs/tracker-tool-list.json after a deliberate change to a tracker tool's definition.
tracker-tool-list:
	TICKET_MCP_BACKEND=tracker go run ./cmd/ticket-mcp tools --json > docs/tracker-tool-list.json

## Read-only checks against YOUR ServiceNow instance, or the system TICKET_MCP_BACKEND names, or
## that of the tenant TICKET_MCP_TENANT names. For an exit status that tells a check that needs
## attention (1) from one that could not be made (2), run build/ticket-mcp live-check.
live-check:
	@if [ -z "$$TICKET_MCP_TENANT" ]; then export TICKET_MCP_BACKEND="$${TICKET_MCP_BACKEND:-servicenow}"; fi; \
	  $(GO) run ./cmd/ticket-mcp live-check

clean:
	rm -rf state results .pytest_cache .mypy_cache .ruff_cache .coverage
