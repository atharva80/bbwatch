#!/usr/bin/env bash
# Graceful Instabox shutdown: stop the worker and release its leases immediately.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
QUEUE="${MASRECON_QUEUE:-}"
TOKEN="${MASRECON_QUEUE_TOKEN:-}"
WORKER="${MASRECON_WORKER_ID:-instabox}"
BOOT_ID="${MASRECON_BOOT_ID:-$(cat "$ROOT/state/instabox-session" 2>/dev/null || true)}"

pkill -TERM -f 'massrecon worker' 2>/dev/null || true
sleep 3
pkill -KILL -f 'massrecon worker' 2>/dev/null || true
if [ -n "$QUEUE" ] && [ -n "$TOKEN" ]; then
  curl -fsS -X POST "$QUEUE/worker/offline" \
    -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    -d "{\"worker\":\"$WORKER\",\"boot_id\":\"$BOOT_ID\"}" >/dev/null 2>&1 || true
fi
rm -rf "$ROOT/tmp"/* "$ROOT/state/loop.lock" 2>/dev/null || true
echo "instabox session stopped; leases released"
