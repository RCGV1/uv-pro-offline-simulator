#!/usr/bin/env bash
set -euo pipefail
if (( $# != 1 )); then
    echo "Usage: $0 /path/to/stock-v147.bin | --download-stock" >&2
    exit 2
fi
image=$1
if [[ $image != /* && $image != --download-stock ]]; then image="$PWD/$image"; fi
cd "$(dirname "$0")/.."
bash Scripts/install-dependencies.sh
mkdir -p .local
platform=$(uname -s)
if [[ $platform == Linux && ( ! -f .local/uvpro_native.so ||
      Scripts/mcu_quiet_gate.c -nt .local/uvpro_native.so ) ]]; then
    bash Scripts/build-linux-core.sh
fi
if [[ ! -d .local/decoded-v147 ]]; then
    staging=$(mktemp -d ".local/setup.XXXXXX")
    trap 'rm -rf "$staging"' EXIT
    if [[ $image == --download-stock ]]; then
        image="$staging/stock-v147.bin"
        .local/analysis-venv/bin/python Scripts/fetch_stock.py "$image"
    fi
    if [[ $platform == Linux ]]; then
        .local/analysis-venv/bin/python Scripts/prepare_stock_linux.py "$image" "$staging/decoded"
    elif [[ -x ./uvpro-prepare ]]; then
        ./uvpro-prepare "$image" "$staging/decoded"
    else
        swift run uvpro-prepare "$image" "$staging/decoded"
    fi
    mv "$staging/decoded" .local/decoded-v147
fi
bash Scripts/bootstrap_analysis_corpus.sh --with-reference-sdk
if [[ $platform == Linux ]]; then
    echo 'Run bash Scripts/run-browser.sh and open the URL it prints.'
    exit 0
fi
gate_source=Scripts/mcu_quiet_gate.c
gate_cache=.local/mcu_quiet_gate.dylib
if [[ ! -f $gate_cache || $gate_source -nt $gate_cache ]]; then
    if [[ -f mcu_quiet_gate.dylib && ! $gate_source -nt mcu_quiet_gate.dylib ]]; then
        gate_temporary=$(mktemp .local/mcu-gate.XXXXXX)
        cp mcu_quiet_gate.dylib "$gate_temporary"
        mv -f "$gate_temporary" "$gate_cache"
    elif command -v xcrun >/dev/null; then
        gate_temporary=$(mktemp .local/mcu-gate.XXXXXX)
        xcrun clang -O3 -Wall -Wextra -Werror -dynamiclib "$gate_source" -o "$gate_temporary"
        mv -f "$gate_temporary" "$gate_cache"
    fi
fi
if [[ ! -d "UV-Pro Offline Simulator.app" ]]; then
    bash Scripts/build-app.sh debug
fi
echo 'Open “UV-Pro Offline Simulator.app” in this folder.'
