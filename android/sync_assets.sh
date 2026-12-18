#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
ASSETS_DIR="$SCRIPT_DIR/app/src/main/assets"

mkdir -p "$ASSETS_DIR/lists" "$ASSETS_DIR/blobs"

cp "$REPO_ROOT/lists/list-general.txt" "$ASSETS_DIR/lists/"
cp "$REPO_ROOT/lists/list-google.txt" "$ASSETS_DIR/lists/"
cp "$REPO_ROOT/lists/list-exclude.txt" "$ASSETS_DIR/lists/"
cp "$REPO_ROOT/utils/targets.txt" "$ASSETS_DIR/targets.txt"

# Copy UDP/TLS fake blobs used by udp_shuffle and tests
for binfile in "$REPO_ROOT"/bin/*.bin; do
    cp "$binfile" "$ASSETS_DIR/blobs/"
done

echo "[OK] Synced lists, targets.txt, and $(ls -1 "$ASSETS_DIR/blobs" | wc -l) blobs into $ASSETS_DIR"
