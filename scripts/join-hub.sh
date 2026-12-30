#!/usr/bin/env sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)

HUB_URL="https://cf-opt-oracle.fwqaaq.com"
NODE_ID=""
NODE_NAME=""
DOMAIN=""
BASE_DOMAIN=""
MODE="auto"
TUNNEL_NAME=""
PORT="18099"
DNS_PORT="18053"
LAN_IP=""
PROXY_URL=""
BIN_PATH=""
INSTALL_SERVICE=1
DRY_RUN=0

usage() {
  cat <<'EOF'
cf-tunnel-kit 多节点一键接入脚本 (Linux / macOS)

用法:
  ./scripts/join-hub.sh [选项]

选项:
  --hub <URL>           总控 Hub 地址 (默认: https://cf-opt-oracle.fwqaaq.com)
  --node-id <ID>        节点唯一 ID，仅允许字母/数字/._- (默认: 本机主机名)
  --name <名称>         面板显示名称 (默认: 同 --node-id)
  --domain <域名>       本节点独立管理域名，如 cf-opt-mac.fwqaaq.com (也可填根域名自动拼接 cf-opt-<id>)
  --base-domain <域名>  显式指定 Cloudflare 根域名 (默认从 --domain 或 --hub 自动推导)
  --mode <模式>         运行模式: auto | native | docker (默认: auto)
  --tunnel <名称>       自定义隧道名称 (默认按平台自动命名，幂等重跑时保留已有配置)
  --port <端口>         控制台本地端口 (默认: 18099)
  --dns-port <端口>     内置优选 DNS UDP 端口 (默认: 18053)
  --lan-ip <IP>         本机局域网 IP (默认自动探测)
  --proxy <URL>         下载二进制时使用的 HTTP 代理 (如 http://127.0.0.1:7890)
  --bin <路径>          显式指定 cf-opt 二进制路径 (默认自动查找或下载)
  --no-service          仅安装配置，不注册/启动系统自启服务
  --dry-run             仅校验参数并输出接入 JSON / curl 示例，不修改本机文件
  -h, --help            显示此帮助信息

示例:
  ./scripts/join-hub.sh \
    --hub https://cf-opt-oracle.fwqaaq.com \
    --node-id mac \
    --name "Mac Mini" \
    --domain cf-opt-mac.fwqaaq.com
EOF
}

log_step() {
  printf '%s\n' "==> $1"
}

die() {
  printf '%s\n' "ERROR: $1" >&2
  if [ -n "${2:-}" ]; then
    printf '%s\n' "提示: $2" >&2
  fi
  exit 1
}

json_escape() {
  printf '%s' "$1" | awk '
    BEGIN { ORS="" }
    {
      gsub(/\\/, "\\\\")
      gsub(/"/, "\\\"")
      gsub(/\t/, "\\t")
      gsub(/\r/, "\\r")
      if (NR > 1) printf "\\n"
      printf "%s", $0
    }
  '
}

to_lower() {
  printf '%s' "$1" | tr '[:upper:]' '[:lower:]'
}

trim_slashes() {
  printf '%s' "$1" | sed 's:/*$::'
}

extract_host() {
  printf '%s' "$1" | sed -e 's|^https\{0,1\}://||' -e 's|/.*$||' -e 's|:.*$||'
}

derive_root_domain() {
  host=$(to_lower "$1")
  case "$host" in
    *.*.*)
      printf '%s' "${host#*.}"
      ;;
    *.*)
      printf '%s' "$host"
      ;;
    *)
      printf ''
      ;;
  esac
}

read_kv_file() {
  file="$1"
  key="$2"
  if [ ! -f "$file" ]; then
    return 0
  fi
  awk -F= -v k="$key" '$1 == k { sub(/^[^=]*=/, ""); print; exit }' "$file" | tr -d '\r'
}

sanitize_node_id() {
  printf '%s' "$1" \
    | tr '[:upper:]' '[:lower:]' \
    | tr -cs 'a-z0-9_.-' '-' \
    | sed -e 's/^[^a-z0-9]*//' -e 's/[-.]*$//' \
    | cut -c1-64
}

resolve_cf_opt_bin() {
  if [ -n "$BIN_PATH" ]; then
    [ -x "$BIN_PATH" ] || die "指定的 --bin 不存在或不可执行: $BIN_PATH"
    printf '%s' "$BIN_PATH"
    return 0
  fi
  if [ -x "$ROOT_DIR/build/cf-opt" ]; then
    printf '%s' "$ROOT_DIR/build/cf-opt"
    return 0
  fi
  if [ -x "$ROOT_DIR/dist/cf-opt-${OS_NAME}-${ARCH_NAME}" ]; then
    printf '%s' "$ROOT_DIR/dist/cf-opt-${OS_NAME}-${ARCH_NAME}"
    return 0
  fi
  if command -v cf-opt >/dev/null 2>&1; then
    command -v cf-opt
    return 0
  fi

  release_base="${CF_OPT_RELEASE_BASE:-https://github.com/fwqaaq/cf-tunnel-kit/releases/latest/download}"
  release_base=$(trim_slashes "$release_base")
  asset_name="cf-opt-${OS_NAME}-${ARCH_NAME}"
  download_url="${release_base}/${asset_name}"
  target_bin="$ROOT_DIR/build/cf-opt"
  tmp_bin="${target_bin}.tmp.$$"

  mkdir -p "$ROOT_DIR/build"
  log_step "本地未找到 cf-opt，正在从 ${download_url} 下载..."
  if command -v curl >/dev/null 2>&1; then
    if [ -n "$PROXY_URL" ]; then
      if ! curl -fsSL --connect-timeout 15 --max-time 180 -x "$PROXY_URL" "$download_url" -o "$tmp_bin"; then
        rm -f "$tmp_bin"
        die "下载 cf-opt 失败: $download_url" "可手动构建或放入 ./build/cf-opt 后重试，或通过 --bin 指定路径"
      fi
    else
      if ! curl -fsSL --connect-timeout 15 --max-time 180 "$download_url" -o "$tmp_bin"; then
        rm -f "$tmp_bin"
        die "下载 cf-opt 失败: $download_url" "若网络受限可追加 --proxy http://127.0.0.1:7890，或手动放入 ./build/cf-opt"
      fi
    fi
  elif command -v wget >/dev/null 2>&1; then
    if [ -n "$PROXY_URL" ]; then
      if ! https_proxy="$PROXY_URL" http_proxy="$PROXY_URL" wget -qO "$tmp_bin" "$download_url"; then
        rm -f "$tmp_bin"
        die "下载 cf-opt 失败: $download_url" "可手动放入 ./build/cf-opt 或通过 --bin 指定路径"
      fi
    else
      if ! wget -qO "$tmp_bin" "$download_url"; then
        rm -f "$tmp_bin"
        die "下载 cf-opt 失败: $download_url" "可手动放入 ./build/cf-opt 或通过 --bin 指定路径"
      fi
    fi
  else
    die "未找到 curl 或 wget，无法自动下载 cf-opt" "请先安装 curl 或手动将 cf-opt 放入 ./build/cf-opt"
  fi

  chmod 755 "$tmp_bin"
  mv "$tmp_bin" "$target_bin"
  if [ "$OS_NAME" = "darwin" ] && command -v xattr >/dev/null 2>&1; then
    xattr -cr "$target_bin" 2>/dev/null || true
  fi
  printf '%s' "$target_bin"
}

while [ $# -gt 0 ]; do
  case "$1" in
    --hub)
      [ $# -ge 2 ] || die "--hub 缺少参数值" "运行 $0 --help 查看用法"
      HUB_URL="$2"
      shift 2
      ;;
    --hub=*)
      HUB_URL="${1#*=}"
      shift
      ;;
    --node-id)
      [ $# -ge 2 ] || die "--node-id 缺少参数值" "运行 $0 --help 查看用法"
      NODE_ID="$2"
      shift 2
      ;;
    --node-id=*)
      NODE_ID="${1#*=}"
      shift
      ;;
    --name)
      [ $# -ge 2 ] || die "--name 缺少参数值" "运行 $0 --help 查看用法"
      NODE_NAME="$2"
      shift 2
      ;;
    --name=*)
      NODE_NAME="${1#*=}"
      shift
      ;;
    --domain)
      [ $# -ge 2 ] || die "--domain 缺少参数值" "运行 $0 --help 查看用法"
      DOMAIN="$2"
      shift 2
      ;;
    --domain=*)
      DOMAIN="${1#*=}"
      shift
      ;;
    --base-domain)
      [ $# -ge 2 ] || die "--base-domain 缺少参数值" "运行 $0 --help 查看用法"
      BASE_DOMAIN="$2"
      shift 2
      ;;
    --base-domain=*)
      BASE_DOMAIN="${1#*=}"
      shift
      ;;
    --mode)
      [ $# -ge 2 ] || die "--mode 缺少参数值" "可选值: auto | native | docker"
      MODE="$2"
      shift 2
      ;;
    --mode=*)
      MODE="${1#*=}"
      shift
      ;;
    --tunnel)
      [ $# -ge 2 ] || die "--tunnel 缺少参数值"
      TUNNEL_NAME="$2"
      shift 2
      ;;
    --tunnel=*)
      TUNNEL_NAME="${1#*=}"
      shift
      ;;
    --port)
      [ $# -ge 2 ] || die "--port 缺少参数值"
      PORT="$2"
      shift 2
      ;;
    --port=*)
      PORT="${1#*=}"
      shift
      ;;
    --dns-port)
      [ $# -ge 2 ] || die "--dns-port 缺少参数值"
      DNS_PORT="$2"
      shift 2
      ;;
    --dns-port=*)
      DNS_PORT="${1#*=}"
      shift
      ;;
    --lan-ip)
      [ $# -ge 2 ] || die "--lan-ip 缺少参数值"
      LAN_IP="$2"
      shift 2
      ;;
    --lan-ip=*)
      LAN_IP="${1#*=}"
      shift
      ;;
    --proxy)
      [ $# -ge 2 ] || die "--proxy 缺少参数值"
      PROXY_URL="$2"
      shift 2
      ;;
    --proxy=*)
      PROXY_URL="${1#*=}"
      shift
      ;;
    --bin)
      [ $# -ge 2 ] || die "--bin 缺少参数值"
      BIN_PATH="$2"
      shift 2
      ;;
    --bin=*)
      BIN_PATH="${1#*=}"
      shift
      ;;
    --no-service)
      INSTALL_SERVICE=0
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "未知参数: $1" "运行 $0 --help 查看可用参数"
      ;;
  esac
done

HUB_URL=$(trim_slashes "$HUB_URL")
case "$HUB_URL" in
  http://*|https://*) ;;
  *)
    die "无效的 --hub 地址: $HUB_URL" "请提供完整 http:// 或 https:// URL，例如 https://cf-opt-oracle.fwqaaq.com"
    ;;
esac

case "$MODE" in
  auto|native|docker) ;;
  *)
    die "无效的 --mode: $MODE" "可选值为 auto、native 或 docker"
    ;;
esac

if [ -z "$NODE_ID" ]; then
  raw_host=$(hostname -s 2>/dev/null || hostname 2>/dev/null || printf 'node')
  NODE_ID=$(sanitize_node_id "$raw_host")
  [ -n "$NODE_ID" ] || NODE_ID="node"
fi

if ! printf '%s' "$NODE_ID" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$'; then
  die "无效的 --node-id: $NODE_ID" "仅允许字母、数字、点、下划线和连字符，且需以字母或数字开头（1-64位）"
fi

if [ -z "$NODE_NAME" ]; then
  NODE_NAME="$NODE_ID"
fi

ENV_FILE="$ROOT_DIR/.env"
AUTH_FILE="$ROOT_DIR/optimizer/state/auth.env"

DOMAIN=$(to_lower "$DOMAIN")
BASE_DOMAIN=$(to_lower "$BASE_DOMAIN")

if [ -z "$BASE_DOMAIN" ] && [ -f "$ENV_FILE" ]; then
  BASE_DOMAIN=$(to_lower "$(read_kv_file "$ENV_FILE" "CF_OPT_BASE_DOMAIN")")
fi

if [ -z "$DOMAIN" ]; then
  if [ -z "$BASE_DOMAIN" ]; then
    hub_host=$(extract_host "$HUB_URL")
    BASE_DOMAIN=$(derive_root_domain "$hub_host")
  fi
  [ -n "$BASE_DOMAIN" ] || die "无法推导默认管理域名，请显式传入 --domain" "示例: --domain cf-opt-${NODE_ID}.example.com"
  MGMT_HOST="cf-opt-${NODE_ID}.${BASE_DOMAIN}"
else
  case "$DOMAIN" in
    *.*.*)
      MGMT_HOST="$DOMAIN"
      [ -n "$BASE_DOMAIN" ] || BASE_DOMAIN=$(derive_root_domain "$DOMAIN")
      ;;
    *.*)
      [ -n "$BASE_DOMAIN" ] || BASE_DOMAIN="$DOMAIN"
      MGMT_HOST="cf-opt-${NODE_ID}.${BASE_DOMAIN}"
      ;;
    *)
      die "无效的 --domain: $DOMAIN" "请传入完整域名（如 cf-opt-${NODE_ID}.fwqaaq.com）或根域名（如 fwqaaq.com）"
      ;;
  esac
fi

[ -n "$BASE_DOMAIN" ] || die "无法确定 Cloudflare 根域名" "请追加 --base-domain <根域名>"

OS_RAW=$(uname -s 2>/dev/null || printf 'unknown')
ARCH_RAW=$(uname -m 2>/dev/null || printf 'unknown')
case "$OS_RAW" in
  Linux) OS_NAME="linux" ;;
  Darwin) OS_NAME="darwin" ;;
  *) die "不支持的操作系统: $OS_RAW" "Windows 请改用 scripts/join-hub.ps1" ;;
esac
case "$ARCH_RAW" in
  x86_64|amd64) ARCH_NAME="amd64" ;;
  aarch64|arm64) ARCH_NAME="arm64" ;;
  *) ARCH_NAME="$ARCH_RAW" ;;
esac

log_step "[1/5] 检测平台与参数: ${OS_NAME}/${ARCH_RAW} | node_id=${NODE_ID} | mgmt=${MGMT_HOST} | hub=${HUB_URL}"

if [ "$MODE" = "auto" ]; then
  if [ -f "$ENV_FILE" ]; then
    prev_runtime=$(read_kv_file "$ENV_FILE" "CF_OPT_RUNTIME")
    if [ "$prev_runtime" = "docker" ] || [ "$prev_runtime" = "native" ]; then
      EFFECTIVE_RUNTIME="$prev_runtime"
    elif [ "$OS_NAME" = "linux" ] && command -v docker >/dev/null 2>&1; then
      EFFECTIVE_RUNTIME="docker"
    else
      EFFECTIVE_RUNTIME="native"
    fi
  elif [ "$OS_NAME" = "linux" ] && command -v docker >/dev/null 2>&1; then
    EFFECTIVE_RUNTIME="docker"
  else
    EFFECTIVE_RUNTIME="native"
  fi
else
  EFFECTIVE_RUNTIME="$MODE"
fi

PUBLIC_URL="https://${MGMT_HOST}"

if [ "$DRY_RUN" -eq 1 ]; then
  log_step "[2/5] Dry-run 模式: 跳过安装与文件写入"
  HUB_SECRET="<dry-run-generated-CF_OPT_HUB_SECRET>"
  if [ -f "$AUTH_FILE" ]; then
    existing_sec=$(read_kv_file "$AUTH_FILE" "CF_OPT_HUB_SECRET")
    if [ -n "$existing_sec" ]; then
      HUB_SECRET="$existing_sec"
    fi
  fi
else
  log_step "[2/5] 查找或获取 cf-opt 静态二进制..."
  CF_OPT_BIN=$(resolve_cf_opt_bin)

  if [ -f "$ENV_FILE" ] || [ -f "$AUTH_FILE" ]; then
    log_step "[3/5] 检测到已有节点配置，将以幂等模式保留路由与密钥并补齐 Hub 心跳..."
  else
    log_step "[3/5] 首次接入，将通过 cf-opt install 完成二进制下载、隧道授权与服务初始化..."
  fi

  log_step "[4/5] 执行 ${CF_OPT_BIN} install..."
  set -- "$CF_OPT_BIN" install \
    --root "$ROOT_DIR" \
    --step all \
    --mode "$MODE" \
    --domain "$BASE_DOMAIN" \
    --mgmt-sub "$MGMT_HOST" \
    --hub-url "$HUB_URL" \
    --node-id "$NODE_ID" \
    --port "$PORT" \
    --dns-port "$DNS_PORT" \
    --non-interactive \
    --preserve-existing

  if [ -n "$TUNNEL_NAME" ]; then
    set -- "$@" --tunnel "$TUNNEL_NAME"
  fi
  if [ -n "$LAN_IP" ]; then
    set -- "$@" --lan-ip "$LAN_IP"
  fi
  if [ -n "$PROXY_URL" ]; then
    set -- "$@" --proxy "$PROXY_URL"
  fi
  if [ "$INSTALL_SERVICE" -eq 1 ]; then
    set -- "$@" --install-service
  fi

  if ! "$@"; then
    die "cf-opt install 执行失败" "若因网络或 Cloudflare 授权中断，可追加 --proxy 或先手动运行 $CF_OPT_BIN install --step login 后重跑本脚本（幂等安全）"
  fi

  if [ -f "$ENV_FILE" ]; then
    actual_runtime=$(read_kv_file "$ENV_FILE" "CF_OPT_RUNTIME")
    [ -z "$actual_runtime" ] || EFFECTIVE_RUNTIME="$actual_runtime"
    actual_domain=$(read_kv_file "$ENV_FILE" "CF_OPT_BASE_DOMAIN")
    [ -z "$actual_domain" ] || BASE_DOMAIN="$actual_domain"
  fi

  HUB_SECRET=$(read_kv_file "$AUTH_FILE" "CF_OPT_HUB_SECRET")
  [ -n "$HUB_SECRET" ] || die "未能从 $AUTH_FILE 读取 CF_OPT_HUB_SECRET" "请检查 optimizer/state/auth.env 权限或重跑 $CF_OPT_BIN install"
fi

log_step "[5/5] 生成总控面板导入 JSON 与 curl 注册示例..."

ESC_ID=$(json_escape "$NODE_ID")
ESC_NAME=$(json_escape "$NODE_NAME")
ESC_URL=$(json_escape "$PUBLIC_URL")
ESC_SECRET=$(json_escape "$HUB_SECRET")
ESC_HOST=$(json_escape "$MGMT_HOST")
ESC_HUB=$(json_escape "$HUB_URL")
ESC_BASE=$(json_escape "$BASE_DOMAIN")
ESC_RT=$(json_escape "$EFFECTIVE_RUNTIME")

NODE_JSON_COMPACT="{\"id\":\"${ESC_ID}\",\"name\":\"${ESC_NAME}\",\"mode\":\"remote\",\"public_url\":\"${ESC_URL}\",\"secret\":\"${ESC_SECRET}\",\"management_hosts\":[\"${ESC_HOST}\"]}"
if [ "$DRY_RUN" -eq 1 ]; then
  DRY_FLAG="true"
else
  DRY_FLAG="false"
fi

printf '\n'
printf '%s\n' "==================== 可粘贴到总控面板的节点 JSON ===================="
printf '{\n'
printf '  "id": "%s",\n' "$ESC_ID"
printf '  "name": "%s",\n' "$ESC_NAME"
printf '  "mode": "remote",\n'
printf '  "public_url": "%s",\n' "$ESC_URL"
printf '  "secret": "%s",\n' "$ESC_SECRET"
printf '  "management_hosts": [\n'
printf '    "%s"\n' "$ESC_HOST"
printf '  ]\n'
printf '}\n'
printf '%s\n' "===================================================================="
printf '\n'
printf '%s\n' "==================== curl 注册命令示例 ============================="
printf 'curl -fsS -X POST "%s/api/hub/nodes/upsert" \\\n' "$HUB_URL"
printf '  -H "Authorization: Bearer <HUB_ADMIN_TOKEN>" \\\n'
printf '  -H "Content-Type: application/json" \\\n'
printf "  -d '%s'\n" "$NODE_JSON_COMPACT"
printf '%s\n' "===================================================================="
printf '\n'
printf '{"ok":true,"dry_run":%s,"node_id":"%s","name":"%s","hub_url":"%s","public_url":"%s","base_domain":"%s","runtime":"%s","node":%s}\n' \
  "$DRY_FLAG" "$ESC_ID" "$ESC_NAME" "$ESC_HUB" "$ESC_URL" "$ESC_BASE" "$ESC_RT" "$NODE_JSON_COMPACT"
