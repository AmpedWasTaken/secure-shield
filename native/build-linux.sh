#!/usr/bin/env bash
set -euo pipefail
# Supply a reviewed, pinned libinjection 4.x source checkout and Node headers.
upstream="$(cd "${1:?libinjection source directory required}" && pwd)"
headers="$(cd "${2:?Node headers directory required}" && pwd)"
here="$(cd "$(dirname "$0")" && pwd)"
out="${3:?output directory required}"
mkdir -p "$out"
sources=("$here/injection.c" "$upstream/src/libinjection_sqli.c" "$upstream/src/libinjection_xss.c" "$upstream/src/libinjection_html5.c")
cc -O2 -fPIC -shared -I"$upstream/src" "${sources[@]}" -o "$out/libshield-injection.so"
cc -O2 -fPIC -shared -I"$upstream/src" -I"$headers" "${sources[@]}" "$here/node.c" -o "$out/shield-injection.node"
cp "$upstream/COPYING" "$out/libinjection-LICENSE" 2>/dev/null || cp "$upstream/COPYING.txt" "$out/libinjection-LICENSE"
