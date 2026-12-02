#!/usr/bin/env bash
set -euo pipefail

# Download official cloudflared and CloudflareSpeedTest binaries into ./build and ./optimizer/bin.
# Usage: [PROXY_URL=http://127.0.0.1:7890] ./scripts/fetch-binaries.sh

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *)
    echo "Unsupported architecture: $ARCH_RAW" >&2
    exit 1
    ;;
esac

CURL_OPTS=(-fSL --connect-timeout 10 --max-time 90)
if [ -n "${PROXY_URL:-}" ]; then
  CURL_OPTS+=(-x "$PROXY_URL")
fi

mkdir -p "$ROOT_DIR/build" "$ROOT_DIR/optimizer/bin"

echo "==> Fetching latest official cloudflared (linux-${ARCH})..."
curl "${CURL_OPTS[@]}" \
  -o "$ROOT_DIR/build/cloudflared" \
  "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-${ARCH}"
chmod 755 "$ROOT_DIR/build/cloudflared"

if [ -f /etc/ssl/certs/ca-certificates.crt ]; then
  cp /etc/ssl/certs/ca-certificates.crt "$ROOT_DIR/build/ca-certificates.crt"
fi
"$ROOT_DIR/build/cloudflared" --version || true

echo "==> Fetching latest CloudflareSpeedTest (linux_${ARCH})..."
CFST_RELEASE_JSON="$(curl "${CURL_OPTS[@]}" https://api.github.com/repos/XIU2/CloudflareSpeedTest/releases/latest)"
if command -v python3 >/dev/null 2>&1; then
  CFST_URL="$(printf '%s' "$CFST_RELEASE_JSON" | python3 -c "import sys,json; d=json.load(sys.stdin); print([a['browser_download_url'] for a in d['assets'] if 'linux_${ARCH}' in a['name'] and a['name'].endswith('.tar.gz')][0])")"
else
  CFST_URL="$(printf '%s' "$CFST_RELEASE_JSON" | grep -oE "https://[^\"]*cfst_linux_${ARCH}\.tar\.gz" | head -n 1)"
fi
test -n "$CFST_URL"
echo "    URL: $CFST_URL"
rm -rf "$ROOT_DIR/optimizer/bin/cfst_linux_${ARCH}" "$ROOT_DIR/optimizer/bin/cfst.tar.gz"
curl "${CURL_OPTS[@]}" -o "$ROOT_DIR/optimizer/bin/cfst.tar.gz" "$CFST_URL"
tar -xzf "$ROOT_DIR/optimizer/bin/cfst.tar.gz" -C "$ROOT_DIR/optimizer/bin"
rm -f "$ROOT_DIR/optimizer/bin/cfst.tar.gz"
find "$ROOT_DIR/optimizer/bin" -maxdepth 2 -type f -name 'cfst' -exec chmod 755 {} \;

echo "==> Done. Binaries are ready for Docker build."
