#!/usr/bin/env bash
# Install recon tools on the Instabox (or any fresh Ubuntu box).
set -euo pipefail
GOBIN="${GOBIN:-$HOME/go/bin}"
mkdir -p "$GOBIN"
export PATH="$GOBIN:$PATH"

if ! command -v go >/dev/null 2>&1; then
  echo "go missing: install golang-go first" >&2
  exit 1
fi

install_go() {
  local pkg="$1" bin="$2" ver="${3:-latest}"
  if [ -x "$GOBIN/$bin" ]; then echo "have $bin"; return; fi
  if [ "$ver" = latest ]; then
    go install "$pkg@latest"
  else
    go install "$pkg@$ver"
  fi
}
install_go github.com/projectdiscovery/subfinder/v2/cmd/subfinder subfinder
install_go github.com/projectdiscovery/dnsx/cmd/dnsx dnsx
install_go github.com/projectdiscovery/httpx/cmd/httpx httpx
install_go github.com/projectdiscovery/katana/cmd/katana katana
install_go github.com/lc/gau/v2/cmd/gau gau

mkdir -p "$HOME/massrecon"
cat > "$HOME/massrecon/instabox.env" <<EOF
export PATH=$GOBIN:\$PATH
export MASRECON_DB=$HOME/massrecon/massrecon.db
export TMPDIR=$HOME/massrecon/tmp
EOF
echo "tools ready in $GOBIN"
for t in subfinder dnsx httpx katana gau; do printf '%-10s ' "$t"; "$GOBIN/$t" -version 2>&1 | head -1; done
