#!/usr/bin/env bash
# Ensure a recon.yml run exists besides $1 (default: none excluded).
# Mirrors bbwatch's ensure-watcher.sh: a run only counts as live if it is
# in_progress, or queued and recently created. Wedged queued runs are reaped,
# but never the caller's own run: a fresh run is briefly reported as "queued"
# by `gh run list`, and cancelling it makes each successor cancel itself.
set -euo pipefail
exclude="${1:-0}"
STALE_SECS="${STALE_SECS:-1800}"
WINDOW_SECS="${WINDOW_SECS:-604800}"
WORKFLOW="${WORKFLOW:-recon.yml}"

for i in 1 2 3 4 5; do
  runs=$(gh run list --workflow "$WORKFLOW" --limit 30 \
      --json databaseId,status,createdAt 2>/dev/null || echo "[]")

  live=$(jq --argjson ex "$exclude" --argjson stale "$STALE_SECS" --argjson win "$WINDOW_SECS" '[
      .[]
      | select(.databaseId != $ex)
      | select(
          ((now - (.createdAt | fromdateiso8601)) | floor) < $win
          and (.status == "in_progress"
               or (.status != "completed"
                   and (((now - (.createdAt | fromdateiso8601)) | floor) < $stale)))
        )
    ] | length' <<<"$runs" 2>/dev/null || echo 0)

  if [ "$live" != "0" ]; then
    echo "recon runs already running/queued: $live"
    exit 0
  fi

  for id in $(jq -r --argjson ex "$exclude" --argjson win "$WINDOW_SECS" '[
        .[] | select(.databaseId != $ex)
        | select(.status != "completed" and .status != "in_progress")
        | select(((now - (.createdAt | fromdateiso8601)) | floor) < $win)
      ] | .[].databaseId' <<<"$runs" 2>/dev/null); do
    echo "run $id wedged - cancelling (best effort)" >&2
    gh run cancel "$id" >&2 || true
  done

  if gh workflow run "$WORKFLOW" --ref "${GITHUB_REF_NAME:-main}"; then
    echo "dispatched a recon run"
    exit 0
  fi
  sleep $((i * 10))
done
echo "could not ensure a recon run" >&2
exit 1
