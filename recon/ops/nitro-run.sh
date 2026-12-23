#!/usr/bin/env bash
# Queue worker for the Nitro (massrecon-nitro) and atom (massrecon-worker). One window (6 h), then
# systemd starts the next one, so scope and code are never older than that.
#
# Every target must pass two scope checks: the queue's scope table, and
# bbwatch's own scope files fetched here (--scope-dir). No scope files, no run.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${MASRECON_QUEUE:?}" "${MASRECON_QUEUE_TOKEN:?}"
REPO="${BBWATCH_URL:-https://github.com/atharva80/bbwatch}"
mkdir -p tmp state/scope

for t in subfinder dnsx httpx katana gau; do
  command -v "$t" >/dev/null || { echo "missing tool: $t" >&2; exit 78; }
done

# fresh scope: staged, then swapped in; a network blip keeps the last good copy
pull() {
  local git=state/scope.git new=state/scope.new f
  [ -d "$git" ] || git init -q --bare "$git"
  timeout 120 git -C "$git" fetch -q --depth=1 "$REPO" state || return 1
  rm -rf "$new"; mkdir -p "$new"
  for f in $(git -C "$git" ls-tree --name-only FETCH_HEAD | grep -E '^(catalog\.json|scope-[0-9]+\.json)$'); do
    git -C "$git" show "FETCH_HEAD:$f" > "$new/$f" || return 1
  done
  [ -s "$new/catalog.json" ] && compgen -G "$new/scope-*.json" >/dev/null || return 1
  rm -rf state/scope && mv "$new" state/scope
}
pull || echo "scope pull failed: using the last good copy" >&2
# a copy older than 3 days is not a safety check any more
[ -n "$(find state/scope/catalog.json -mtime -3 2>/dev/null)" ] || {
  echo "no recent scope copy; not scanning without it" >&2; exit 1; }

find tmp -maxdepth 2 -type f -mmin +720 -delete 2>/dev/null || true
exec ./massrecon worker --worker-id "${WORKER_ID:-nitro}" \
  --boot-id "$(cat /proc/sys/kernel/random/uuid)" \
  --kinds "${NITRO_KINDS:-enum,crawl,probe,dns,passive,check,validate}" \
  --concurrency "${NITRO_CONCURRENCY:-10}" --rate "${NITRO_RATE:-300}" \
  --max-units 0 --deadline "${NITRO_WINDOW:-21600}" --scope-dir state/scope
