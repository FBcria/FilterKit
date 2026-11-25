#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
if ! command -v dpkg-deb >/dev/null 2>&1; then
  echo "SKIP: dpkg-deb is not installed." >&2
  exit 77
fi
TMP="$(mktemp -d "${TMPDIR:-/tmp}/filterkit-deb-test.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT
APP="$TMP/FilterKit.app"
OUT="$TMP/out"
mkdir -p "$APP" "$OUT"
python3 - "$APP/Info.plist" <<'PY'
import plistlib, sys
with open(sys.argv[1], 'wb') as f:
    plistlib.dump({
        'CFBundleIdentifier': 'cn.yfen.filterkit',
        'CFBundleShortVersionString': '1.0.0',
        'CFBundleVersion': '1',
        'CFBundleExecutable': 'FilterKit',
    }, f)
PY
printf '#!/bin/sh\nexit 0\n' > "$APP/FilterKit"
chmod 755 "$APP/FilterKit"
bash "$ROOT/Build/Scripts/package-deb.sh" RootHide "$APP" "$OUT"
DEB="$OUT/cn.yfen.filterkit_1.0.0-1_iphoneos-arm64.deb"
test -f "$DEB"
test "$(dpkg-deb --field "$DEB" Package)" = "cn.yfen.filterkit"
test "$(dpkg-deb --field "$DEB" Version)" = "1.0.0-1"
test "$(dpkg-deb --field "$DEB" Architecture)" = "iphoneos-arm64"
dpkg-deb --contents "$DEB" | grep -F 'Applications/FilterKit.app/Info.plist' >/dev/null
if bash "$ROOT/Build/Scripts/package-deb.sh" Rootless "$APP" "$OUT" >/dev/null 2>&1; then
  echo "ERROR: unverified Rootless packaging unexpectedly succeeded." >&2
  exit 1
fi
echo "PASS: RootHide DEB metadata and payload validated; Rootless correctly rejected."
