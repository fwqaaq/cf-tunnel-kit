#!/usr/bin/env bash
set -euo pipefail

# Interactive first-time bootstrap on a fresh NAS / Linux host.
# Prerequisite: binaries fetched via ./scripts/fetch-binaries.sh and .env created from .deploy.env.example.

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

if [ -f "$ROOT_DIR/.env" ]; then
  # shellcheck disable=SC1091
  set -a && . "$ROOT_DIR/.env" && set +a
fi

BASE_DOMAIN="${CF_OPT_BASE_DOMAIN:-example.com}"
TUNNEL_NAME="${CF_OPT_TUNNEL_NAME:-nas-tunnel}"
NAS_PORT="${INIT_NAS_PORT:-5666}"
CF_UID="${CF_OPT_UID:-$(id -u)}"
CF_GID="${CF_OPT_GID:-$(id -g)}"

mkdir -p "$ROOT_DIR/config" "$ROOT_DIR/optimizer/state"
chmod 700 "$ROOT_DIR/config" "$ROOT_DIR/optimizer/state"

if [ ! -f "$ROOT_DIR/build/cloudflared" ] || [ -z "$(find "$ROOT_DIR/optimizer/bin" -maxdepth 2 -name cfst 2>/dev/null)" ]; then
  echo "==> Binaries missing, running scripts/fetch-binaries.sh..."
  "$ROOT_DIR/scripts/fetch-binaries.sh"
fi

echo "==> Building local Docker images..."
BUILD_NET_ARGS=()
if [ -n "${DOCKER_BUILD_NETWORK:-}" ]; then
  BUILD_NET_ARGS=(--network="${DOCKER_BUILD_NETWORK}")
fi
docker build "${BUILD_NET_ARGS[@]}" -f docker/cloudflared.Dockerfile -t cloudflared:local .
docker build "${BUILD_NET_ARGS[@]}" -f docker/optimizer.Dockerfile -t cf-optimizer:local .

AUTH_FILE="$ROOT_DIR/optimizer/state/auth.env"
gen_secret() {
  # 32 chars from an unambiguous alphabet, sourced from /dev/urandom.
  LC_ALL=C tr -dc 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789' < /dev/urandom | head -c 32
}
if [ ! -f "$AUTH_FILE" ]; then
  echo "==> Generating Web UI password & API token ($AUTH_FILE)..."
  {
    printf 'CF_OPT_PASSWORD=%s\n' "$(gen_secret)"
    printf 'CF_OPT_TOKEN=%s\n' "$(gen_secret)"
    printf 'CF_OPT_COOKIE_SECRET=%s\n' "$(gen_secret)"
    printf 'CF_OPT_HUB_SECRET=%s\n' "$(gen_secret)"
  } > "$AUTH_FILE"
  chmod 600 "$AUTH_FILE"
  echo "    Generated login password:"
  grep '^CF_OPT_PASSWORD=' "$AUTH_FILE"
elif ! grep -q '^CF_OPT_HUB_SECRET=' "$AUTH_FILE"; then
  echo "==> Backfilling CF_OPT_HUB_SECRET into $AUTH_FILE..."
  printf 'CF_OPT_HUB_SECRET=%s\n' "$(gen_secret)" >> "$AUTH_FILE"
  chmod 600 "$AUTH_FILE"
fi

if [ ! -f "$ROOT_DIR/config/cert.pem" ]; then
  echo "==> Starting Cloudflare browser login (select zone: ${BASE_DOMAIN})..."
  docker run --rm --user "${CF_UID}:${CF_GID}" --network host \
    -e HOME=/tmp/cf \
    -v "$ROOT_DIR/config:/tmp/cf/.cloudflared" \
    cloudflared:local tunnel login
  chmod 600 "$ROOT_DIR/config/cert.pem"
fi

if [ -z "$(ls -1 "$ROOT_DIR"/config/*.json 2>/dev/null || true)" ]; then
  echo "==> Creating tunnel: ${TUNNEL_NAME}..."
  docker run --rm --user "${CF_UID}:${CF_GID}" --network host \
    -e TUNNEL_ORIGIN_CERT=/etc/cloudflared/cert.pem \
    -v "$ROOT_DIR/config:/etc/cloudflared" \
    cloudflared:local tunnel create "$TUNNEL_NAME"
fi

TUNNEL_JSON="$(ls -1 "$ROOT_DIR"/config/*.json | head -n 1)"
TUNNEL_ID="$(basename "$TUNNEL_JSON" .json)"
chmod 600 "$TUNNEL_JSON"

if [ ! -f "$ROOT_DIR/config/config.yml" ]; then
  echo "==> Writing initial config/config.yml for *.${BASE_DOMAIN}..."
  cat > "$ROOT_DIR/config/config.yml" << EOF
tunnel: ${TUNNEL_ID}
credentials-file: /etc/cloudflared/${TUNNEL_ID}.json

ingress:
  - hostname: nas.${BASE_DOMAIN}
    service: http://127.0.0.1:${NAS_PORT}
  - hostname: cf-opt.${BASE_DOMAIN}
    service: http://127.0.0.1:${CF_OPT_PORT:-18099}
  - hostname: ssh.${BASE_DOMAIN}
    service: ssh://127.0.0.1:22
  - service: http_status:404
EOF

  for host in "nas.${BASE_DOMAIN}" "cf-opt.${BASE_DOMAIN}" "ssh.${BASE_DOMAIN}"; do
    echo "==> Binding Cloudflare DNS CNAME: ${host}..."
    docker run --rm --user "${CF_UID}:${CF_GID}" --network host \
      -e TUNNEL_ORIGIN_CERT=/etc/cloudflared/cert.pem \
      -v "$ROOT_DIR/config:/etc/cloudflared" \
      cloudflared:local tunnel route dns "$TUNNEL_NAME" "$host" || true
  done
fi

if [ ! -f "$ROOT_DIR/config/edge.env" ]; then
  cp "$ROOT_DIR/config/edge.env.example" "$ROOT_DIR/config/edge.env"
fi

echo "==> Validating ingress rules & starting services..."
docker run --rm --user "${CF_UID}:${CF_GID}" \
  -v "$ROOT_DIR/config:/etc/cloudflared:ro" \
  cloudflared:local tunnel --config /etc/cloudflared/config.yml ingress validate

docker compose up -d
echo "==> Bootstrap complete. Open https://cf-opt.${BASE_DOMAIN} or http://127.0.0.1:${CF_OPT_PORT:-18099}."
echo "==> Hub Node URL: https://cf-opt.${BASE_DOMAIN}"
grep '^CF_OPT_HUB_SECRET=' "$AUTH_FILE" || true
