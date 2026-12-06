.PHONY: run run-local test audit-sample evaluate

# One command: build the pinned container, run tests + full evaluation, write ./out/report.html
run:
	docker build -t voiceguard:1.0 . && mkdir -p out && chmod a+rwx out && docker run --rm -v "$(CURDIR)/out:/app/out" voiceguard:1.0

# Same pipeline without Docker (needs uv)
run-local:
	uv run --frozen pytest && uv run --frozen python -m voiceguard run --out out

test:
	uv run --frozen pytest

# Audit your own call traces (JSONL, schema in README)
audit-sample:
	uv run --frozen python -m voiceguard audit data/sample_calls.jsonl --out out/sample

# External, red-team, multi-seed and ablation evaluation -> eval/results.json, eval/RESULTS.md
evaluate:
	uv run --frozen --group eval python -m voiceguard evaluate
