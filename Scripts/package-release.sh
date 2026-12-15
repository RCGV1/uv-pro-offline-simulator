#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
tag=${1:?Usage: package-release.sh vMAJOR.MINOR.PATCH}
[[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Invalid version tag: $tag" >&2; exit 2; }
arch=$(uname -m)
destination="$PWD/dist"
mkdir -p "$destination"
staging=$(mktemp -d "$destination/staging.XXXXXX")
name="UV-Pro-Offline-Simulator-$tag-macOS-$arch"
bundle="$staging/$name"
mkdir "$bundle"
git archive --format=tar HEAD LICENSE README.md Package.swift Scripts Sources Tests docs | tar -xf - -C "$bundle"
bash Scripts/build-app.sh release "$bundle" "${tag#v}"
archive="$destination/$name.zip"
ditto -c -k --norsrc --keepParent "$bundle" "$archive"
zipinfo -1 "$archive" | awk '
    /(^|\/)(\.build|\.local|\.git|__pycache__)(\/|$)|\.(bin|xpv|xdv|pcap)$/ { print; bad=1 }
    END { exit bad }
'
(
    cd "$destination"
    shasum -a 256 "$name.zip" > "$name.zip.sha256"
    shasum -a 256 -c "$name.zip.sha256"
)
printf '%s\n' "$archive"
