#!/usr/bin/env bash
set -euo pipefail

platform="${1:?platform is required}"
arch="${2:-}"
if [ -z "$arch" ]; then
  case "$(uname -m)" in
    aarch64 | arm64 | ARM64) arch="arm64" ;;
    *) arch="amd64" ;;
  esac
fi

ver="$(awk '/^  sqlite3:$/{f=1} f && /version:/{gsub(/"/, "", $2); print $2; exit}' pubspec.lock)"
[ -n "$ver" ] || { echo "could not resolve sqlite3 version from pubspec.lock" >&2; exit 1; }

hashes=""
for raw_base in "${PUB_CACHE:-}" "$HOME/.pub-cache" "${LOCALAPPDATA:-}/Pub/Cache"; do
  [ -n "$raw_base" ] || continue
  base="${raw_base//\\//}"
  candidate="$base/hosted/pub.dev/sqlite3-$ver/lib/src/hook/asset_hashes.dart"
  if [ -f "$candidate" ]; then
    hashes="$candidate"
    break
  fi
done
[ -n "$hashes" ] || { echo "sqlite3-$ver asset_hashes.dart not found in pub cache" >&2; exit 1; }

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

fetch_sqlite() {
  local asset="$1" dest_name="$2" sha dir out url got
  sha="$(sed -n "s/.*'$asset': '\([0-9a-f]*\)'.*/\1/p" "$hashes")"
  [ -n "$sha" ] || { echo "missing hash for $asset in $hashes" >&2; exit 1; }
  dir=".dart_tool/hooks_runner/shared/sqlite3/build/download-${sha:0:8}"
  out="$dir/$dest_name"
  if [ -f "$out" ] && [ "$(sha256_of "$out")" = "$sha" ]; then
    echo "Verified cached $asset -> $out"
    return 0
  fi
  mkdir -p "$dir"
  url="https://github.com/simolus3/sqlite3.dart/releases/download/sqlite3-$ver/$asset"
  for attempt in 1 2 3 4 5 6; do
    if curl -fsSL --connect-timeout 15 --max-time 60 -o "$out.tmp" "$url"; then
      got="$(sha256_of "$out.tmp")"
      if [ "$got" = "$sha" ]; then
        mv "$out.tmp" "$out"
        echo "Cached $asset -> $out"
        return 0
      fi
      echo "Attempt $attempt: hash mismatch for $asset ($got != $sha)" >&2
    else
      echo "Attempt $attempt: download failed for $asset" >&2
    fi
    rm -f "$out.tmp"
    sleep $((attempt * 3))
  done
  echo "Failed to download verified $asset after 6 attempts" >&2
  exit 1
}

case "$platform:$arch" in
  android:*)
    fetch_sqlite libsqlite3.x64.linux.so libsqlite3.so
    fetch_sqlite libsqlite3.arm64.android.so libsqlite3.so
    fetch_sqlite libsqlite3.arm.android.so libsqlite3.so
    fetch_sqlite libsqlite3.x64.android.so libsqlite3.so
    fetch_sqlite libsqlite3.ia32.android.so libsqlite3.so
    ;;
  linux:arm64)
    fetch_sqlite libsqlite3.arm64.linux.so libsqlite3.so
    ;;
  linux:*)
    fetch_sqlite libsqlite3.x64.linux.so libsqlite3.so
    ;;
  macos:arm64)
    fetch_sqlite libsqlite3.arm64.macos.dylib libsqlite3.dylib
    ;;
  macos:*)
    fetch_sqlite libsqlite3.x64.macos.dylib libsqlite3.dylib
    ;;
  windows:arm64)
    fetch_sqlite sqlite3.arm64.windows.dll sqlite3.dll
    fetch_sqlite sqlite3.x64.windows.dll sqlite3.dll
    ;;
  windows:*)
    fetch_sqlite sqlite3.x64.windows.dll sqlite3.dll
    ;;
  *)
    echo "Unsupported platform:arch $platform:$arch" >&2
    exit 1
    ;;
esac
