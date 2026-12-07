#!/usr/bin/env bash
# Read-only copy of bbwatch scope from the repo's own `state` branch into
# state/bbwatch/ (catalog + scope-*.json, which carry in/out-of-scope rows).
# The worker uses it as a second, local scope check (--scope-dir).
# Never writes to the state branch: bbwatch owns its format.
set -euo pipefail
action="${1:-restore}"
BRANCH="${STATE_BRANCH:-state}"
mkdir -p state/bbwatch

case "$action" in
  restore)
    if git fetch -q --depth=1 origin "$BRANCH" 2>/dev/null; then
      # --full-tree: the workflow runs this from recon/, and ls-tree is cwd-relative
      for f in $(git ls-tree --full-tree --name-only FETCH_HEAD | grep -E '^(catalog\.json|scope-[0-9]+\.json)$'); do
        git show "FETCH_HEAD:$f" > "state/bbwatch/$f"
      done
      echo "scope cache: $(ls state/bbwatch | wc -l) files"
    else
      echo "no state branch reachable: worker relies on queue scope only"
    fi
    ;;
  *)
    echo "usage: $0 restore" >&2
    exit 2
    ;;
esac
