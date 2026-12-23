#!/usr/bin/env bash
# Keep the box on the latest bbwatch code (bbwatch-update.timer, every 10 min).
#
# 1. fetch origin/main; only fast-forwards are taken
# 2. the new commit is tested in a throwaway worktree first (the same tests
#    as CI); a failing commit is not deployed and the box stays where it is
# 3. after the fast-forward, each service is restarted only if the code it
#    runs changed since it last started (recorded in .state/.code-<unit>),
#    so a watcher can never again run weeks-old code in memory. A stopped
#    service stays stopped (try-restart): with the watcher handed back to
#    GitHub (.state/.watcher-off) the box must never start a second one.
#
# Writes .state/.update.json (a dotfile: never published to the state branch);
# /sources.json shows it on the dashboard's Sources tab.
set -uo pipefail
dir=$(cd "$(dirname "$0")/../.." && pwd)
cd "$dir" || exit 1
state=${STATE_DIR:-$dir/.state}
work=$HOME/.cache/bbwatch-update
mkdir -p "$state" "$work"
log() { echo "update: $*"; }
status() {  # result, detail
  python3 - "$state/.update.json" "$1" "$2" "$(git rev-parse HEAD)" <<'PY'
import json, sys, time
p, result, detail, head = sys.argv[1:5]
json.dump({"at": int(time.time()), "result": result, "detail": detail[-600:], "head": head},
          open(p + ".tmp", "w"))
import os; os.replace(p + ".tmp", p)
PY
}

# which files each service runs
declare -A FILES=(
  [bbwatch]="watch.py"
  [bbwatch-web]="deploy/box/serve.py deploy/box/sources.py query.py mcp_server.py agent.py brief.py scopecheck.py dashboard.py"
)
code_of() { git log -1 --format=%H -- ${FILES[$1]} 2>/dev/null; }
restart_stale() {
  local unit code had
  for unit in "${!FILES[@]}"; do
    code=$(code_of "$unit")
    had=$(cat "$state/.code-$unit" 2>/dev/null || true)
    if [ "$code" != "$had" ]; then
      log "restarting $unit: its code is ${code:0:8}, it last started on ${had:0:8}"
      sudo systemctl try-restart "$unit" && echo "$code" > "$state/.code-$unit"
    fi
  done
}

if ! git fetch -q origin main 2>"$work/fetch.err"; then
  log "fetch failed: $(tail -1 "$work/fetch.err")"; status "fetch failed" "$(cat "$work/fetch.err")"; exit 1
fi
old=$(git rev-parse HEAD) new=$(git rev-parse origin/main)
if [ "$old" = "$new" ]; then
  restart_stale
  status "up to date" ""
  exit 0
fi
if ! git merge-base --is-ancestor "$old" "$new"; then
  log "local checkout has diverged from origin/main; not updating"; status "diverged" "$old vs $new"; exit 1
fi
if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
  log "local edits in the checkout; not updating"; status "local edits" "$(git status --porcelain | head -5)"; exit 1
fi

wt="$work/wt"
git worktree remove --force "$wt" 2>/dev/null; rm -rf "$wt"; git worktree prune
git worktree add -q --detach "$wt" "$new" || { status "worktree failed" ""; exit 1; }
if ! ( cd "$wt" && python3 tests/test_watch.py && python3 tests/test_query.py && python3 tests/test_sources.py && python3 tests/test_agent.py \
       && python3 -m py_compile watch.py dashboard.py query.py mcp_server.py agent.py brief.py scopecheck.py deploy/box/serve.py deploy/box/sources.py ) \
       >"$work/test.log" 2>&1; then
  log "tests failed on ${new:0:8}; staying on ${old:0:8}"; tail -5 "$work/test.log"
  status "tests failed on ${new:0:8}" "$(tail -20 "$work/test.log")"
  git worktree remove --force "$wt"; exit 1
fi
git worktree remove --force "$wt"

changed=$(git diff --name-only "$old" "$new")
git merge -q --ff-only "$new" || { status "merge failed" ""; exit 1; }
log "updated ${old:0:8} -> ${new:0:8} ($(echo "$changed" | wc -l) files)"
if echo "$changed" | grep -qE '^deploy/box/.*\.(service|timer)$'; then
  log "unit files changed: run deploy/box/install.sh to apply them"
fi
restart_stale
status "updated ${old:0:8} -> ${new:0:8}" "$changed"
