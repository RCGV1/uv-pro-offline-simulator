#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p .local
temporary=$(mktemp .local/uvpro_native.XXXXXX)
trap 'rm -f "$temporary"' EXIT
"${CC:-cc}" -O3 -Wall -Wextra -Werror -shared -fPIC \
    -I Sources/UVProRecoveredCore/include \
    Sources/UVProRecoveredCore/scatter_decode.c Scripts/mcu_quiet_gate.c \
    -o "$temporary"
mv -f "$temporary" .local/uvpro_native.so
