#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $(uname -s) == Darwin ]]; then
    swift test
fi
export PYTHONPATH=Scripts:Tests/AnalysisToolsTests
.local/analysis-venv/bin/python -m unittest \
    test_stock_panel_channels test_stock_panel_local_view test_stock_panel_lookahead \
    test_stock_panel_raw_keys test_stock_panel_rf test_stock_panel_bk4819 test_stock_panel_worker \
    test_stock_panel_session.StockPanelAPIContractTests test_mcp_stdio \
    test_native_block_copy.NativeInstructionSnapshotTests
