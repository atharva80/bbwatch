#!/usr/bin/env bash
# Install the recon binaries the GitHub Actions worker needs for its kinds
# (dns -> dnsx, probe -> httpx, passive -> gau; check is stdlib).
# subfinder/katana are not installed: enum/crawl never run from datacenter IPs.
set -euo pipefail
GOBIN="${GOBIN:-$HOME/go/bin}"
mkdir -p "$GOBIN"
export GOBIN PATH="$GOBIN:$PATH"

go install github.com/projectdiscovery/dnsx/cmd/dnsx@v1.2.2 2>/dev/null || go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@v1.6.9 2>/dev/null || go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/lc/gau/v2/cmd/gau@v2.2.4 2>/dev/null || go install github.com/lc/gau/v2/cmd/gau@latest

echo "$GOBIN" >> "${GITHUB_PATH:-/dev/null}" 2>/dev/null || true
for t in dnsx httpx gau; do
  printf '%-8s ' "$t"; "$GOBIN/$t" -version 2>&1 | grep -iE 'version|v[0-9]' | head -1 || echo missing
done
