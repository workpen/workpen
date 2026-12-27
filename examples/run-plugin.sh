#!/usr/bin/env bash
# Middle shape: scratch is the writable root, books are --read. Unix only.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCRATCH="${1:-$(mktemp -d)}"
BOOKS="${2:-$(mktemp -d)}"
mkdir -p "$SCRATCH" "$BOOKS"
PLUGIN="$SCRATCH/plugin.sh"
printf 'ok\n' > "$PLUGIN"
cd "$ROOT"
cargo run -q -p workpen-cli -- run \
  --root "$SCRATCH" \
  --read "$BOOKS" \
  --write-deny "$PLUGIN" \
  --timeout 30s \
  --env-clear \
  -- /bin/echo ok
