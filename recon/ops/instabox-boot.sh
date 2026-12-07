#!/usr/bin/env bash
# Instabox session start. Safe to run on every refresh:
#   - kills leftovers from the previous session
#   - clears per-session state (lock/tmp), never the shared DB
#   - registers a new boot_id -> server requeues leases from the old boot
#   - runs the worker with a 7h45m deadline inside the 8h window
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

# Not for the laptop: step 1 below kills every `massrecon worker`, which
# would take down the laptop's systemd worker.
if systemctl --user is-active -q massrecon-worker.service 2>/dev/null \
   || systemctl --user is-active -q massrecon-coord.service 2>/dev/null; then
  echo "massrecon-worker/coord services run here: this is the laptop, not an" \
       "Instabox. Nothing to do (the laptop worker already runs)." >&2
  exit 1
fi

QUEUE="${MASRECON_QUEUE:?set MASRECON_QUEUE (e.g. set -a; . ~/.config/massrecon/queue.env; set +a)}"
TOKEN="${MASRECON_QUEUE_TOKEN:?set MASRECON_QUEUE_TOKEN}"
WORKER="${MASRECON_WORKER_ID:-instabox}"
# every queue kind except export (laptop) and lead (runs in the coordinator)
SCOPE="${MASRECON_WORKER_KINDS:-enum,dns,probe,crawl,passive,check,validate}"
RATE="${MASRECON_RATE:-150}"
# One id per service start (not per kernel boot): a restarted session must
# requeue the previous session's leases immediately.
BOOT_ID="${MASRECON_BOOT_ID:-$(cat /proc/sys/kernel/random/uuid 2>/dev/null || date +%s%N)}"
mkdir -p "$ROOT/state" "$ROOT/tmp"          # not in a fresh clone (gitignored)
echo "$BOOT_ID" > "$ROOT/state/instabox-session"
DEADLINE="${MASRECON_DEADLINE:-27900}"   # 7h45m of an 8h window; 15m reserve

# 1. stop the previous session's processes (new box may reuse the same hostname)
pkill -TERM -f 'massrecon worker' 2>/dev/null || true
pkill -TERM -f 'massrecon loop'   2>/dev/null || true
sleep 2
pkill -KILL -f 'massrecon worker' 2>/dev/null || true
pkill -KILL -f 'massrecon loop'   2>/dev/null || true

# 2. per-session state only. The queue is the authority; the DB is not copied here.
rm -rf "$ROOT/tmp"/* "$ROOT/state/loop.lock"
mkdir -p "$ROOT/tmp"

# 3. register the new boot; the server requeues everything leased by this
#    worker under an older boot_id, so a refresh never waits for the TTL.
curl -fsS -X POST "$QUEUE/worker/register" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d "{\"worker\":\"$WORKER\",\"boot_id\":\"$BOOT_ID\",\"kinds\":\"$SCOPE\"}" \
  >/dev/null || { echo "register failed; is the queue up?" >&2; exit 1; }

# 4. graceful release on any exit (deadline, SIGTERM, crash handling by systemd)
cleanup() {
  # a newer session may already run (refresh = new boot script while this one
  # is being killed): never touch its leases or tmp/
  if [ "$(cat "$ROOT/state/instabox-session" 2>/dev/null)" != "$BOOT_ID" ]; then
    return 0
  fi
  curl -fsS -X POST "$QUEUE/worker/offline" \
    -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    -d "{\"worker\":\"$WORKER\",\"boot_id\":\"$BOOT_ID\"}" >/dev/null 2>&1 || true
  rm -rf "$ROOT/tmp"/* 2>/dev/null || true
}
trap cleanup EXIT INT TERM

# 5. work (no exec: the EXIT trap must release the leases)
rc=0
./massrecon worker \
  --queue "$QUEUE" --token "$TOKEN" \
  --worker-id "$WORKER" --boot-id "$BOOT_ID" \
  --kinds "$SCOPE" --concurrency "${MASRECON_CONCURRENCY:-3}" --rate "$RATE" \
  --max-units 100000 --deadline "$DEADLINE" || rc=$?
exit "$rc"
