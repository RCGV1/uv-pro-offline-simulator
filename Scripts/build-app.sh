#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
configuration=${1:-release}
destination=${2:-$PWD}
version=${3:-0.1.0}
case "$configuration" in debug|release) ;; *) exit 2 ;; esac
swift build --configuration "$configuration"
bin=$(swift build --configuration "$configuration" --show-bin-path)
app="$destination/UV-Pro Offline Simulator.app"
mkdir -p "$app/Contents/MacOS"
cp "$bin/uvpro-workbench" "$app/Contents/MacOS/uvpro-workbench"
cp "$bin/uvpro-prepare" "$destination/uvpro-prepare"
xcrun clang -O3 -Wall -Wextra -Werror -dynamiclib Scripts/mcu_quiet_gate.c -o "$destination/mcu_quiet_gate.dylib"
cp Scripts/workbench-info.plist "$app/Contents/Info.plist"
/usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString $version" "$app/Contents/Info.plist"
codesign --force --sign - "$app"
codesign --verify --strict "$app"
