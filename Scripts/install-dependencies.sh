#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
command -v uv >/dev/null || { echo 'Install uv from https://docs.astral.sh/uv/getting-started/installation/' >&2; exit 1; }
if [[ ! -x .local/analysis-venv/bin/python ]]; then
    uv venv --python 3.12 .local/analysis-venv
fi
uv pip install --python .local/analysis-venv/bin/python -r Scripts/requirements.txt
