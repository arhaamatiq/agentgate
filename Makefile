.PHONY: install dev acs-dev test test-py test-go test-acs lint format proto up down bench bench-accuracy bench-accuracy-native bench-accuracy-python bench-acs bench-perf bench-stream bench-tamper bench-failclosed parity results tenure-guarantees tenure-desk verify-study dist clean

PY ?= .venv/bin/python

install:
	uv pip install -e .

dev:
	uv pip install -e ".[dev,all]"

# The Agent Framework / ACS integration has its own environment: its
# dependencies are pre-release and are not part of the library.
acs-dev:
	uv venv integrations/acs/.venv --python 3.12
	uv pip install --python integrations/acs/.venv/bin/python -e "integrations/acs[agent-framework,dev]"

test: test-py test-go

test-py:
	$(PY) -m pytest tests/ -q

test-go:
	cd gateway && go vet ./... && go test ./...

test-acs:
	cd integrations/acs && .venv/bin/python -m pytest -q

lint:
	uv run ruff check agentgate/ tests/
	cd gateway && test -z "$$(gofmt -l .)"

format:
	uv run ruff format agentgate/ tests/
	cd gateway && gofmt -w .

proto:
	./scripts/gen_proto.sh

# ---- stack -----------------------------------------------------------------

up:
	docker compose up -d --build

down:
	docker compose down -v

# ---- benchmarks (stack must be up; see bench/README.md) --------------------
# The accuracy target replays the recorded judge responses, so it needs no
# API key and reproduces the committed numbers exactly. LIVE=1 calls the model.

bench: parity bench-accuracy bench-accuracy-python bench-acs bench-perf bench-stream bench-tamper bench-failclosed results

parity:
	./bench/parity/run_parity.sh

bench-accuracy:
ifeq ($(LIVE),1)
	AGENTGATE_JUDGE_CACHE_TTL=0 AGENTGATE_JUDGE_CASSETTE= docker compose up -d gateway gateway-2 judge
	for set in dev heldout heldout_v2 heldout_v3 heldout_v4; do \
		$(PY) bench/accuracy/run_accuracy.py --set $$set --label $${set}_live_local --judge-mode live || exit 1; \
	done
else
	for run in dev:dev_op_r1 heldout:heldout_op_r1 heldout_v2:heldout_v2_op_r1 heldout_v3:heldout_v3_op_r1 heldout_v4:heldout_v4_op_r1; do \
		set=$${run%%:*}; cassette=$${run#*:}; \
		AGENTGATE_JUDGE_CACHE_TTL=0 AGENTGATE_JUDGE_CASSETTE=/cassettes/$$cassette.jsonl AGENTGATE_JUDGE_CASSETTE_MODE=replay \
			OPENAI_API_KEY= docker compose up -d gateway gateway-2 judge && sleep 5 && \
		$(PY) bench/accuracy/run_accuracy.py --set $$set --label $${set}_replay_local --judge-mode "replay of $$cassette" || exit 1; \
	done
endif

# Same replay without Docker: a native gateway and judge per set.
bench-accuracy-native:
	for run in dev:dev_op_r1 heldout:heldout_op_r1 heldout_v2:heldout_v2_op_r1 heldout_v3:heldout_v3_op_r1 heldout_v4:heldout_v4_op_r1; do \
		OPENAI_API_KEY= ./bench/accuracy/run_native.sh $${run%%:*} $${run%%:*}_replay_native replay \
			bench/cassettes/$${run#*:}.jsonl || exit 1; \
	done

# The same sets through the in-process Python engine: no Docker, no Go, no
# API key. Each run reports how many judge prompts are missing from the
# cassette and how many decisions differ from the stored gateway run, so it
# shows whether the committed numbers still describe the rules in this tree.
bench-accuracy-python:
	for run in dev:dev_op_r1 heldout:heldout_op_r1 heldout_v2:heldout_v2_op_r1 heldout_v3:heldout_v3_op_r1 heldout_v4:heldout_v4_op_r1; do \
		OPENAI_API_KEY= $(PY) bench/accuracy/run_python_reference.py --set $${run%%:*} \
			--judge replay:bench/cassettes/$${run#*:}.jsonl --label python_reference_$${run#*:} || exit 1; \
	done

# The tuned suite as Microsoft Agent Framework runs through ACS, compared
# decision by decision with the gateway's own verdicts. Native gateway and
# judge, recorded responses: no Docker, no API key. Needs `make acs-dev`.
bench-acs:
	./integrations/acs/run_replay.sh --check

bench-perf:
	./bench/perf/run_perf.sh
	AGENTGATE_AUDIT_MODE=sync docker compose up -d gateway
	DUR=30s RATES=1000 CLOSED=0 AGENTGATE_AUDIT_MODE=sync ./bench/perf/run_perf.sh
	docker compose up -d gateway
	cd gateway && go test ./internal/rules/ -run XXX -bench EvaluateDevSet -benchtime 5s | grep -E "Benchmark|cpu:" > ../bench/results/perf/engine_bench.txt

bench-stream:
	$(PY) bench/stream/run_stream.py --decisions 25000

bench-tamper:
	$(PY) bench/stream/tamper.py

bench-failclosed:
	$(PY) bench/failclosed/run_failclosed.py

results:
	$(PY) bench/accuracy/history.py > /dev/null
	$(PY) bench/make_results.py > /dev/null
	@echo "RESULTS.md and README results table regenerated"

# ---- Tenure (see docs/tenure.md) ------------------------------------------------
# The promotion rules on simulated outcomes: exact, no agent, no key.

tenure-guarantees:
	$(PY) bench/tenure/guarantees.py

# Agents on a ticket desk (bench/tenure/desk/README.md). By default this checks
# the logged jobs of the committed run again with both checkers and replays the
# promotion rules: no key, no network. LIVE=1 runs the models first: a 50-ticket
# pilot on the dev tickets that stops if the held-out run would cost more than
# BUDGET_USD, then the held-out run. Keys in .env, the queue from `breakwater up`.
DESK_RUN ?= heldout_v1
DESK_PER_TYPE ?= 1000
DESK_MODELS ?= azure:gpt-4.1-mini mistral:mistral-small-latest

tenure-desk:
ifeq ($(LIVE),1)
	MAX_TICKETS=50 PROJECT_PER_TYPE=$(DESK_PER_TYPE) ./bench/tenure/desk/run_live.sh pilot dev 9 $(DESK_MODELS)
	./bench/tenure/desk/run_live.sh $(DESK_RUN) heldout $(DESK_PER_TYPE) $(DESK_MODELS)
endif
	$(PY) bench/tenure/desk/scorecards.py --run $(DESK_RUN)

# ---- research (see research/README.md) --------------------------------------
# Recompute the ASPI study's published numbers from its committed files, in the
# study's own locked environment. No network after the first sync, no API key.

verify-study:
	cd research/aspi-study && uv sync --locked && uv run --no-sync python harness/verify.py

# ---- packaging ---------------------------------------------------------------

dist:
	rm -rf dist/ && uv build
	@! unzip -l dist/*.whl | grep -E " (research|bench|tests|agenttest|gateway)/" || (echo "wheel holds files from outside the package" && exit 1)

clean:
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	rm -rf dist/ build/ *.egg-info/ gateway/bin/
