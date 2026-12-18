#!/usr/bin/env bash
# One-time setup for the nitro heavy worker. Safe to re-run.
# - installs subfinder + katana into ~/go/bin (skips existing)
# - creates recon/.env (chmod 600) with the queue URL and a token placeholder
# - restores the bbwatch scope cache into recon/state/bbwatch
# - installs and enables the user unit massrecon-worker.service
# All build/scratch state stays under recon/tmp; no /tmp.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
GOBIN="${GOBIN:-$HOME/go/bin}"
export GOBIN PATH="$GOBIN:$PATH"
export TMPDIR="$ROOT/tmp" GOTMPDIR="$ROOT/tmp"
mkdir -p "$GOBIN" "$ROOT/tmp" "$ROOT/state"

if ! command -v go >/dev/null 2>&1; then
  echo "go missing: install golang-go first" >&2
  exit 1
fi

install_go() {
  local pkg="$1" bin="$2"
  if [ -x "$GOBIN/$bin" ] || command -v "$bin" >/dev/null 2>&1; then
    echo "have $bin"
    return
  fi
  go install "$pkg@latest"
}
install_go github.com/projectdiscovery/subfinder/v2/cmd/subfinder subfinder
install_go github.com/projectdiscovery/katana/cmd/katana katana

if [ ! -f "$ROOT/.env" ]; then
  umask 077
  cat >"$ROOT/.env" <<EOF
MASRECON_QUEUE=https://massrecon-queue.quarry-worker.workers.dev
MASRECON_QUEUE_TOKEN=${MASRECON_QUEUE_TOKEN:-REPLACE_ME}
EOF
  chmod 600 "$ROOT/.env"
  echo "wrote $ROOT/.env (chmod 600)"
else
  echo "kept existing $ROOT/.env"
fi

if command -v gh >/dev/null 2>&1; then
  bash ops/gha-scope.sh restore || true
fi

UNIT_DIR="$HOME/.config/systemd/user"
install -d "$UNIT_DIR"
install -m 644 "$ROOT/ops/nitro-worker.service" "$UNIT_DIR/massrecon-worker.service"
systemctl --user daemon-reload
systemctl --user enable massrecon-worker.service

echo
echo "next: put the real queue token in $ROOT/.env (MASRECON_QUEUE_TOKEN=...),"
echo "then: systemctl --user restart massrecon-worker.service"
echo "check: systemctl --user status massrecon-worker.service; tail -f $ROOT/tmp/nitro.log"
