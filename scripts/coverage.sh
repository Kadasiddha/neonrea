#!/usr/bin/env bash
# Measure test coverage of src/neonrea with a pinned coverage.py run through uvx.
# Data file: <repo>/.coverage (git-ignored).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
COV="coverage==7.18.0"
export PYTHONPATH=src
export COVERAGE_FILE="$ROOT/.coverage"
uvx --from "$COV" coverage run --concurrency=thread --source=src/neonrea -m unittest discover -s tests
uvx --from "$COV" coverage report -m
