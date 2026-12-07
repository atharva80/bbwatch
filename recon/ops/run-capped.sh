#!/usr/bin/env bash
# Run any massrecon command inside a capped systemd scope.
# Manual pipeline/export runs are otherwise outside the service cgroup.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$ROOT/tmp"
mkdir -p "$TMP"
export TMPDIR="$TMP"
if command -v systemd-run >/dev/null 2>&1 && systemctl --user show-environment >/dev/null 2>&1; then
  exec systemd-run --user --scope --quiet --collect \
    -p MemoryHigh=2G -p MemoryMax=4G -p MemorySwapMax=0 \
    -p CPUQuota=150% -p TasksMax=256 --setenv=TMPDIR="$TMP" -- "$@"
else
  exec "$@"
fi
