#!/usr/bin/env bash
set -euo pipefail

# Run local unit tests, sync sanitized code & compose files to NAS (preserving all live secrets/state/binaries),
# rebuild cf-optimizer:local on NAS, run container unit tests, and recreate containers cleanly.

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
DEPLOY_ENV="${DEPLOY_ENV_FILE:-$ROOT_DIR/.deploy.env}"

if [ ! -f "$DEPLOY_ENV" ]; then
  echo "Missing $DEPLOY_ENV. Copy .deploy.env.example to .deploy.env and fill in your NAS details." >&2
  exit 1
fi

# shellcheck disable=SC1090
set -a && . "$DEPLOY_ENV" && set +a

: "${DEPLOY_HOST:?DEPLOY_HOST is required in .deploy.env}"
: "${DEPLOY_DIR:?DEPLOY_DIR is required in .deploy.env}"

echo "==> 1. Running local syntax check & unit tests..."
python3 -m py_compile "$ROOT_DIR"/optimizer/app/*.py "$ROOT_DIR"/optimizer/tests/*.py "$ROOT_DIR"/scripts/install.py "$ROOT_DIR"/cli/cf-opt
python3 -m unittest discover -s "$ROOT_DIR/optimizer/tests" -v

echo "==> 2. Syncing project files to ${DEPLOY_HOST}:${DEPLOY_DIR} (excluding config/, state/, binaries)..."
SSH_ARGS=(-o BatchMode=yes -o ConnectTimeout=15)
if [ -n "${DEPLOY_SSH_OPTS:-}" ]; then
  # shellcheck disable=SC2206
  SSH_ARGS+=($DEPLOY_SSH_OPTS)
fi

COPYFILE_DISABLE=1 tar -C "$ROOT_DIR" \
  --exclude='.git' \
  --exclude='.deploy.env' \
  --exclude='.deploy.*.env' \
  --exclude='.env' \
  --exclude='config/cert.pem' \
  --exclude='config/*.json' \
  --exclude='config/config.yml' \
  --exclude='config/config.yml.bak' \
  --exclude='config/edge.env' \
  --exclude='config/edge.env.bak' \
  --exclude='optimizer/state' \
  --exclude='optimizer/bin' \
  --exclude='build' \
  --exclude='__pycache__' \
  --exclude='*.pyc' \
  -cf - \
  docker-compose.yml \
  docker-compose.desktop.yml \
  README.md \
  assets \
  .gitignore \
  .deploy.env.example \
  docker \
  config/config.yml.example \
  config/edge.env.example \
  optimizer/auth.env.example \
  optimizer/app \
  optimizer/web \
  optimizer/tests \
  cli \
  scripts \
  | ssh "${SSH_ARGS[@]}" "$DEPLOY_HOST" "mkdir -p '${DEPLOY_DIR}' && tar -C '${DEPLOY_DIR}' -xf -"

echo "==> 3. Writing remote .env & running container build/tests/deploy on NAS..."
REMOTE_ENV_CONTENT="$(cat << EOF
CF_OPT_UID=${CF_OPT_UID:-1000}
CF_OPT_GID=${CF_OPT_GID:-1000}
CF_OPT_DOCKER_GID=${CF_OPT_DOCKER_GID:-999}
CF_OPT_BASE_DOMAIN=${CF_OPT_BASE_DOMAIN:-example.com}
CF_OPT_TUNNEL_NAME=${CF_OPT_TUNNEL_NAME:-nas-tunnel}
CF_OPT_VERIFY_HOST=${CF_OPT_VERIFY_HOST:-nas.example.com}
CF_OPT_MANAGED_HOSTS=${CF_OPT_MANAGED_HOSTS:-nas.example.com,cf-opt.example.com,ssh.example.com}
CF_OPT_PROTECTED_HOSTS=${CF_OPT_PROTECTED_HOSTS:-cf-opt.example.com,ssh.example.com}
CF_OPT_LAN_IP=${CF_OPT_LAN_IP:-192.168.1.100}
CF_OPT_PORT=${CF_OPT_PORT:-18099}
CF_OPT_DNS_PORT=${CF_OPT_DNS_PORT:-18053}
EOF
)"

ssh "${SSH_ARGS[@]}" "$DEPLOY_HOST" bash -s -- "$DEPLOY_DIR" "${DOCKER_BUILD_NETWORK:-}" << REMOTE
set -euo pipefail
DEPLOY_DIR="\$1"
BUILD_NET="\${2:-}"
cd "\$DEPLOY_DIR"

if [ -n "\$BUILD_NET" ]; then
  set -- --network="\$BUILD_NET"
else
  set --
fi

cat > "\$DEPLOY_DIR/.env" << 'ENVEOF'
${REMOTE_ENV_CONTENT}
ENVEOF
chmod 600 "\$DEPLOY_DIR/.env"

chmod 755 docker/entrypoint-cloudflared.sh cli/cf-opt scripts/*.sh scripts/install.py
mkdir -p "\$HOME/.local/bin"
ln -sf "\$DEPLOY_DIR/cli/cf-opt" "\$HOME/.local/bin/cf-opt"
ln -sf "\$DEPLOY_DIR/cli/cf-opt" "\$DEPLOY_DIR/cf-opt"

if ! docker image inspect cloudflared:local >/dev/null 2>&1; then
  echo "--- Building cloudflared:local ---"
  docker build "\$@" -f docker/cloudflared.Dockerfile -t cloudflared:local .
fi

echo "--- Building cf-optimizer:local ---"
docker build "\$@" -f docker/optimizer.Dockerfile -t cf-optimizer:local .

echo "--- Running container unit tests ---"
docker run --rm --entrypoint python3 cf-optimizer:local -m unittest discover -s /app/tests -v

echo "--- Updating containers via docker compose ---"
docker compose up -d
sleep 4

echo "--- Health & static assets verification ---"
docker ps --filter name="cloudflared|cf-optimizer" --format "table {{.Names}}\t{{.Image}}\t{{.Status}}"
curl --noproxy '*' -fsS "http://127.0.0.1:${CF_OPT_PORT:-18099}/healthz" && echo ""
curl --noproxy '*' -fsS -o /dev/null -w "GET / -> %{http_code} (%{content_type})\n" "http://127.0.0.1:${CF_OPT_PORT:-18099}/"
curl --noproxy '*' -fsS -o /dev/null -w "GET /styles.css -> %{http_code} (%{content_type})\n" "http://127.0.0.1:${CF_OPT_PORT:-18099}/styles.css"
curl --noproxy '*' -fsS -o /dev/null -w "GET /app.js -> %{http_code} (%{content_type})\n" "http://127.0.0.1:${CF_OPT_PORT:-18099}/app.js"
if command -v python3 >/dev/null 2>&1; then
  "\$DEPLOY_DIR/cli/cf-opt" routes list
else
  docker run --rm --network=host \
    -v "\$DEPLOY_DIR/cli/cf-opt:/tmp/cf-opt:ro" \
    -v "\$DEPLOY_DIR/optimizer/state/auth.env:/tmp/auth.env:ro" \
    -e CF_OPT_AUTH_FILE=/tmp/auth.env \
    -e "CF_OPT_URL=http://127.0.0.1:${CF_OPT_PORT:-18099}" \
    --entrypoint python3 cf-optimizer:local /tmp/cf-opt routes list
fi
REMOTE

echo "==> Deployment complete and verified."
