#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ ! -x .local/analysis-venv/bin/python || ! -f .local/decoded-v147/stock-v147.bin ]]; then
    echo 'Run bash Scripts/setup.sh --download-stock or supply your pinned stock v147 image to setup.sh.' >&2
    exit 1
fi
export UVPRO_LAB_ROOT="$PWD"
export UVPRO_FIELDHT_PORT=${UVPRO_FIELDHT_PORT:-auto}
export UVPRO_PANEL_NATIVE_ENTRY=${UVPRO_PANEL_NATIVE_ENTRY-1}
export UVPRO_PANEL_BLE_DRIVER=${UVPRO_PANEL_BLE_DRIVER-1}
export UVPRO_PANEL_RF_PIO=${UVPRO_PANEL_RF_PIO-1}
exec .local/analysis-venv/bin/python Scripts/stock_panel_worker.py --browser
