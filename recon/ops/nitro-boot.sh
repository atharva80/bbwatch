#!/usr/bin/env bash
# nitro: residential-IP heavy worker, 24/7. systemd owns the lifecycle.
#
# Kinds are enum,crawl only: GHA runs probe,check,dns,passive and the Lambda
# runs dns,lead,validate, so nitro never duplicates their work. The queue's
# leases still make a unit single-owner even if two workers ever overlap.
#
# All scratch state lives in recon/tmp and recon/state (both gitignored);
# never /tmp. The worker wrapper also points TMPDIR at recon/tmp.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

ENV_FILE="${MASRECON_ENV_FILE:-$ROOT/.env}"
if [ -f "$ENV_FILE" ]; then
  set -a
  # shellcheck disable=SC1090
  . "$ENV_FILE"
  set +a
fi

: "${MASRECON_QUEUE:?set MASRECON_QUEUE in $ENV_FILE}"
: "${MASRECON_QUEUE_TOKEN:?set MASRECON_QUEUE_TOKEN in $ENV_FILE}"
if [ "$MASRECON_QUEUE_TOKEN" = "REPLACE_ME" ]; then
  echo "nitro: fill MASRECON_QUEUE_TOKEN in $ENV_FILE, then start again" >&2
  exit 78
fi
export MASRECON_QUEUE_TOKEN

WORKER="${MASRECON_WORKER_ID:-nitro}"
KINDS="${MASRECON_WORKER_KINDS:-enum,crawl}"
CONCURRENCY="${MASRECON_CONCURRENCY:-6}"
RATE="${MASRECON_RATE:-100}"
BOOT_ID="${MASRECON_BOOT_ID:-$(cat /proc/sys/kernel/random/uuid 2>/dev/null || date +%s%N)}"

mkdir -p "$ROOT/state" "$ROOT/tmp"
printf '%s\n' "$BOOT_ID" >"$ROOT/state/nitro-boot-id"

# Tools are installed by ops/nitro-setup.sh; fail before registering if the
# image is incomplete so systemd's StartLimit stops the loop.
for tool in subfinder katana; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "nitro: $tool missing from PATH; run ops/nitro-setup.sh" >&2
    exit 78
  }
done

# Read-only scope cache from the repo's state branch; queue scope remains the
# authority, this is the second default-deny check.
if command -v gh >/dev/null 2>&1; then
  bash ops/gha-scope.sh restore || true
fi

./massrecon worker-ctl register --queue "$MASRECON_QUEUE" \
  --worker-id "$WORKER" --boot-id "$BOOT_ID" --kinds "$KINDS" >/dev/null

# The worker releases its leases on SIGTERM/exit itself; exec keeps systemd's
# SIGTERM on the process that owns them (no shell wrapper swallowing it).
exec ./massrecon worker \
  --queue "$MASRECON_QUEUE" \
  --worker-id "$WORKER" --boot-id "$BOOT_ID" \
  --kinds "$KINDS" --concurrency "$CONCURRENCY" --rate "$RATE" \
  --max-units 0 --deadline 0 --scope-dir state/bbwatch \
  --summary state/worker-summary.json
