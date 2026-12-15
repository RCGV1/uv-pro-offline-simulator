#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
corpus=.local/decoded-v147
reference=.local/native-rom-followup

verify() {
    local file=$1 expected=$2 actual
    if command -v sha256sum >/dev/null; then
        actual=$(sha256sum "$file")
    else
        actual=$(shasum -a 256 "$file")
    fi
    actual=${actual%% *}
    if [[ "$actual" != "$expected" ]]; then
        printf 'SHA-256 mismatch: %s\n' "$file" >&2
        exit 1
    fi
}

verify "$corpus/stock-v147.bin" 7fa32533d2c974a8c5d57371a25aac4a9c204c5060359b76950f2bd1e602c97c
verify "$corpus/vm.normalized.bin" ede877d1e995e298b59c825f404faf2cc51cee81dfc505af20707fddf96389f3
verify "$corpus/dis_firmware.arm.bin" 088004bfd0494d405354ed8a4ce31ed6349f52d48dd71906a0e7b40d55cbba00
verify "$corpus/initial-ram.bin" 8f5a4a1d2ef449492dc1273b82ccfe00490f47f21180eb62b641fd61b6a45c94

if [[ "${1:-}" == "--with-reference-sdk" ]]; then
    if [[ $# -ne 1 ]]; then
        printf 'Usage: %s [--with-reference-sdk]\n' "$0" >&2
        exit 2
    fi
    analysis_python=${UVPRO_ANALYSIS_PYTHON:-.local/analysis-venv/bin/python}
    if [[ ! -x "$analysis_python" ]] || ! "$analysis_python" -c 'import sys; sys.exit(sys.version_info < (3, 10))'; then
        printf '%s\n' 'Reference evidence requires Python 3.10+ in .local/analysis-venv (or UVPRO_ANALYSIS_PYTHON).' >&2
        exit 1
    fi
    mkdir -p "$reference"
    base=https://raw.githubusercontent.com/rensanshi/ADK_CSR867x.WIN4.3.1.5/328b39fb3fa322fff40dba1bff09bb9a386eca4d/firmware/assisted/unified/gordon
    fetch() {
        local name=$1 destination="$reference/$2" expected=$3 temporary
        if [[ ! -e "$destination" ]]; then
            temporary=$(mktemp "$destination.tmp.XXXXXX")
            if ! curl --fail --location --proto '=https' --tlsv1.2 --max-time 120 \
                    --output "$temporary" "${4:-$base/$name}"; then
                rm -f "$temporary"
                exit 1
            fi
            verify "$temporary" "$expected"
            mv "$temporary" "$destination"
        fi
        verify "$destination" "$expected"
    }
    fetch stack_unsigned.xpv sdk199-gordon-stack.xpv a4be78a6e4c67fa24ced6a8c968fc1397db0881f86c3675a5e205eec191422d8
    fetch stack_unsigned.xdv sdk199-gordon-stack.xdv 7e16c69a5c008e93772ceb8caf1234d0d26aa766a945b1e26fbf72b11aa4ed65
    # The emulator fixtures also require the original compiler and SDK source
    # evidence. Reuse their hash/URL catalogs so a fresh clone does not silently
    # skip the native tests after downloading only the XPV/XDV pair.
    evidence=$(mktemp "$reference/evidence.XXXXXX")
    PYTHONPATH=Scripts "$analysis_python" - > "$evidence" <<'PY'
from native_copy_contract import ARCHIVE_SHA256, SOURCE_URL
from recover_vm_boot_contracts import SOURCES
from recover_vm_host_contract import HOST_SOURCES
from vm_reference_board import BOARD_SOURCES

for directory, sources in (("vm-full-rom-research/evidence", SOURCES),
                           ("vm-245-research", HOST_SOURCES),
                           ("vm-board-io-evidence", BOARD_SOURCES)):
    for name, (digest, url) in sources.items():
        raw_url = url.replace("https://github.com/", "https://raw.githubusercontent.com/").replace("/blob/", "/", 1)
        print(f"../{directory}/{name}\t{digest}\t{raw_url}")
print(f"../vm-full-frame-research/csr-gcc-3.3.3-xap-patch.tar.gz\t{ARCHIVE_SHA256}\t"
      + SOURCE_URL.replace("https://github.com/", "https://raw.githubusercontent.com/").replace("/blob/", "/", 1))
PY
    while IFS=$'\t' read -r destination expected url; do
        mkdir -p "$(dirname "$reference/$destination")"
        fetch evidence "$destination" "$expected" "$url"
    done < "$evidence"
    rm -f "$evidence"
    PYTHONPATH=Scripts "$analysis_python" - <<'PY'
import json
from pathlib import Path
from native_clock_input import NativeClockRandomInput
from vm_assisted_hle import PersistentInput
from vm_heap_input import AssistedHeapInput
from vm_uart_stream import VirtualUARTInput

# Older isolated scene tools use these historical filenames. The contents
# are explicitly synthetic inputs, never measurements of a physical radio.
provenance = {"kind": "synthetic-fixture", "label": "Offline reference bootstrap; not device state"}
documents = (
    ("native-clock-random-input-2026-11-22.json", NativeClockRandomInput,
     dict(kind="UVPRO_NATIVE_CLOCK_RANDOM_INPUT", schema=1, provenance=provenance,
          initialCounter=0, lcgSeed=0x89abcdef, instructionsPerQuantum=64,
          ticksPerQuantum=1, entropyWords=[0xa501, 0x8001] * 256)),
    ("virtual-uart-input-2026-11-22.json", VirtualUARTInput,
     dict(kind="UVPRO_VIRTUAL_UART_INPUT", schema=1, provenance=provenance,
          configurationWords=[0x161e, 0, 0], sinkHandle=0xba5f,
          sourceHandle=0x2ea0, capacityWords=1024, ctsWord=0)),
    ("assisted-heap-input-2026-11-22.json", AssistedHeapInput,
     dict(kind="UVPRO_ASSISTED_HEAP_INPUT", schema=1, provenance=provenance,
          startWord=4096, wordCount=12288, fillWord=0)),
    ("virtual-blank-store-2026-11-22.json", PersistentInput,
     dict(kind="UVPRO_OFFLINE_PERSISTENT_INPUT", schema=1, provenance=provenance,
          complete=True, records={})),
)
for name, validate, document in documents:
    path = Path(".local") / name
    raw = path.read_bytes() if path.exists() else (json.dumps(document) + "\n").encode()
    validate(raw)
    if not path.exists():
        path.write_bytes(raw)
PY
elif [[ $# -ne 0 ]]; then
    printf 'Usage: %s [--with-reference-sdk]\n' "$0" >&2
    exit 2
fi

printf 'Pinned offline corpus is ready in %s\n' "$corpus"
