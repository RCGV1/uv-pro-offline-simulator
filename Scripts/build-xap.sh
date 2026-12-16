#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p .local
case "$(uname -s)" in
    Darwin) extension=dylib ;;
    Linux) extension=so ;;
    *) echo "The optional XAP library supports macOS and Linux." >&2; exit 1 ;;
esac
compiler=${RUSTC:-rustc}
if [[ -z ${RUSTC:-} ]] && ! command -v rustc >/dev/null && [[ -x .local/rust-xap-toolchain/cargo/bin/rustc ]]; then
    export CARGO_HOME="$PWD/.local/rust-xap-toolchain/cargo"
    export RUSTUP_HOME="$PWD/.local/rust-xap-toolchain/rustup"
    compiler="$CARGO_HOME/bin/rustc"
fi
staging=$(mktemp -d .local/xap.XXXXXX)
trap 'rm -rf "$staging"' EXIT
"$compiler" --edition=2021 --crate-type cdylib -O -D warnings Scripts/xap_core.rs \
    -o "$staging/xap_core.$extension"
mv -f "$staging/xap_core.$extension" ".local/xap_core.$extension"
