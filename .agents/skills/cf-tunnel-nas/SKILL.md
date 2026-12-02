---
name: cf-tunnel-nas
description: >-
  Guide AI agents to install, configure, optimize, administer, and troubleshoot
  Cloudflare Tunnel (`cloudflared`) and the self-hosted `cf-optimizer` dual-segment
  acceleration, route management, and service discovery platform across Linux / NAS
  (fnOS / Debian Docker), macOS (`launchd` native or Docker Desktop), and Windows
  (Task Scheduler native or Docker Desktop). Use when one-click installing Cloudflare
  Tunnel via AI, adding or removing `hostname <-> service` ingress routes, tuning
  China ISP preferred Cloudflare IPs (CloudflareST / QUIC vs HTTP/2), setting up
  VS Code Remote-SSH over Cloudflare Tunnel, or troubleshooting `AllowTcpForwarding`,
  Gatekeeper, PowerShell curl, Error 1000/1034, or proxy routing detours.
---

# Cloudflare Tunnel 全平台一键安装与双段优选运维指南

本 Skill 指导 AI 在 **Linux / NAS、macOS 和 Windows** 上全自动部署、配置、调优与排障 **`cf-tunnel-kit`**（`cloudflared` + `cf-optimizer`），覆盖交互式一键安装、可视化与命令行路由管理、国内宽带优选节点调优，以及终端与 VS Code Remote-SSH 接入。

> [!NOTE]
> 先获取真实环境参数：在执行远端或本机操作前，优先读取项目根目录被 `.gitignore` 忽略的 `.deploy.env`、`.env` 或目标主机的 `config/config.yml`。切勿将个人真实域名、密钥、密码、内网 IP 或主机凭据写入仓库跟踪文件，文档与代码占位符统一使用 `example.com`、`192.168.1.100` 与 `nas-user`。

## 运行模式与全平台架构速览

| 目标平台 | 默认推荐模式 | 自启与守护机制 | 服务地址写法 | 关键约束 |
| --- | --- | --- | --- | --- |
| **Linux / NAS（fnOS、Debian 等）** | Docker（`CF_OPT_RUNTIME=docker`） | `docker-compose.yml`（`network_mode: host`） | `http://127.0.0.1:<端口>` | 以宿主机 `UID:DOCKER_GID` 运行，零 `sudo` |
| **macOS（Apple Silicon / Intel）** | 原生守护（`CF_OPT_RUNTIME=native`） | `launchd` 用户代理（免 `sudo`） | `http://127.0.0.1:<端口>` | `cf-optimizer` 托管 `cloudflared` 子进程与崩溃自愈；服务发现调用 `lsof` |
| **Windows（x64 / ARM64）** | 原生守护（`CF_OPT_RUNTIME=native`） | `schtasks` 登录静默任务 | `http://127.0.0.1:<端口>` | 使用 `System32\curl.exe` 与 `netstat -ano`；命令行包装器为 `cli/cf-opt.cmd` |
| **macOS / Windows（已装 Docker）** | Docker Desktop（`CF_OPT_DESKTOP_MODE=1`） | `docker-compose.desktop.yml` | `http://host.docker.internal:<端口>` | 映射 `18099` / `18053` 端口，容器通过 `cloudflared:20241` 拉指标 |
| **轻量 Linux VPS（无 Docker）** | 原生守护（`CF_OPT_RUNTIME=native`） | `systemd --user` 服务 | `http://127.0.0.1:<端口>` | 无需安装 Docker Engine |

## AI 交互式一键安装标准工作流（One-Click Install Playbook）

当用户要求“使用 `cf-tunnel-nas` 一键安装 Cloudflare Tunnel”时，严格按以下 4 步推进，尽量减少人工干预：

### 1. 只读环境嗅探

先判断安装目标在本机还是 SSH 远端（若通过 SSH 安装，遇到本地 DNS 返回 Fake-IP 超时时确认是否需走 IPv6 直连）：

1. **探测操作系统、CPU 架构与运行时**：
   - macOS / Linux：`uname -sm`、`python3 --version`、`which docker`、`id`、`ip` / 局域网 IP；
   - Windows PowerShell：`$PSVersionTable.PSVersion`、`[System.Environment]::Is64BitOperatingSystem`、`py -3 --version`、`Get-Command docker`。
2. **探测当前已监听服务与域名状态**：
   - 扫描本地已开放端口（Linux `ss -tln`、macOS `lsof -nP -iTCP -sTCP:LISTEN`、Windows `netstat -ano -p tcp`）及 `docker ps`，向用户提供直观的候选暴露服务清单；
   - 校验用户打算使用的域名是否已托管在 Cloudflare DNS（例如 `dig @223.5.5.5 +short <domain> NS` 是否返回 `*.ns.cloudflare.com`）；若不在 Cloudflare，主动提示并建议使用已在 Cloudflare 托管的域名。

### 2. 最小化交互确认

一次性向用户确认 3 个核心问题（给出明确推荐默认值）：

1. **托管在 Cloudflare 的主域名**（如 `example.com`，若仅做一级子域需注意免费 Universal SSL 限制）；
2. **运行形态偏好**（Linux/NAS 推荐 Docker，macOS/Windows 推荐免 Docker 原生守护）；
3. **首批需要暴露的本地服务**（列出探测到的服务端口供多选，并确认是否顺便配置 `ssh.<domain>` 供 VS Code Remote-SSH 使用）。

### 3. 非阻塞授权与全自动落地

优先使用仓库根目录统一的跨平台安装器 `scripts/install.py`（若用户本地尚未克隆仓库，先克隆至 `~/.cf-tunnel-kit` 或指定目录）：

1. **拉取对应平台二进制**：
   ```bash
   python3 scripts/install.py --step fetch [--mode native|docker] [--proxy http://127.0.0.1:7890]
   ```
   （Windows 使用 `py -3 scripts/install.py ...`；若目标为 Linux/NAS，会自动清理旧容器镜像拉取阻塞问题并清除 macOS Gatekeeper 隔离属性。）
2. **引导一次浏览器授权（唯一人工交互）**：
   在后台启动 `python3 scripts/install.py --step login`，第一时间从输出提取 `https://dash.cloudflare.com/argotunnel?...` 授权链接发给用户；提醒用户选择目标域名点击 **Authorize**，等待命令自动结束并落盘 `config/cert.pem`。
3. **建隧道、绑 DNS、注册自启并启动**：
   ```bash
   python3 scripts/install.py --step setup --non-interactive \
     --domain <BASE_DOMAIN> \
     --mode <native|docker> \
     --routes "<sub1>=http://127.0.0.1:<port1>,cf-opt=http://127.0.0.1:18099" \
     --install-service
   ```
   记住打印出的 `CF_OPT_PASSWORD`（位于 `optimizer/state/auth.env`），但不要把明文敏感凭据写入任何 Git 跟踪文件。

### 4. 四项闭环验收与交付

1. 验证 `http://127.0.0.1:18099/healthz` 返回 `200`；
2. 触发一次 `cf-opt scan all`（或引导用户登录控制台点击「全链路立即测速」），确认回源 `ha_connections >= 2`、访客端选出经 `HTTP 200` 验活的优选 IP，若国内家宽 QUIC 丢包则建议切换 `http2`；
3. 验证公网 `https://cf-opt.<BASE_DOMAIN>/` 与业务域名均返回 `200`，未授权 `/api/status` 返回 `401`；
4. 输出 `cf-opt export clash` 规则提示（解决客户端代理绕路问题）与登录密码、CLI 用法汇总。

## 日常运维规范

### 1. 新增、修改或删除 Tunnel 域名路由

优先引导用户在 Web 面板 **`https://cf-opt.<BASE_DOMAIN>`** 的「域名路由配置」页操作（支持从服务发现器一键填入，也支持手写地址并点击「测通」）。由 AI 通过 CLI 操作时：

```bash
cf-opt routes list
cf-opt routes discover
cf-opt routes set <子域名> http://127.0.0.1:<端口>
```

**关键防护规则**：

- 不要默认传递 `--overwrite-dns`，防止误覆盖已存在的线上业务或 Cloudflare Worker 自定义域名；
- 仅使用一级子域名（`*.example.com`），避免多级子域名超出免费 Universal SSL 证书覆盖范围；
- 修改或删除核心保护路由（`cf-opt`、`ssh`）时须显式二次确认（`--yes` 或 `confirm_protected: true`）；
- 若目标隧道是在 Cloudflare Zero Trust Dashboard 创建的远端受管隧道（`config_src=cloudflare`），且存在 `config/cert.pem`，`routes_mgr.py` 会在修改本地 `config.yml` 时自动通过 Cloudflare API 同步云端 Ingress；
- 若宿主机未安装 Python 3（如精简 Docker 宿主机），改用 `docker exec cf-optimizer cf-opt ...` 调用已内置的命令行工具；
- 自签名 HTTPS 源站（如端口 `5667`、`9443`）须加 `--no-tls-verify`；
- 若运行在 macOS / Windows 的 **Docker Desktop** 模式下反代宿主机服务，目标主机必须填 `host.docker.internal`（原生模式下直接填 `127.0.0.1`）。

### 2. 国内宽带双段优选与调优

- **回源段（主机 → Tunnel Edge）**：运行 `cf-opt scan tunnel` 扫描全部 40 个节点；若电信 / 联通晚高峰对 UDP `7844` QUIC 限速丢包，执行 `cf-opt use-tunnel auto --protocol http2 --ip-version auto`；若移动宽带因 IPv6 绕路欧洲（`fra` / `ams`）造成 SSH 超时或高抖动，执行 `cf-opt use-tunnel auto --protocol quic --ip-version 4` 锁定美西 IPv4 节点。
- **访客段（客户端 → Cloudflare Edge）**：运行 `cf-opt scan eyeball` 执行 `CloudflareST` 测速并用真实受管域名做 `HTTP 200` 验活；执行 `cf-opt export clash` 获取直连与优选规则，或在局域网将受管域名 DNS 指向上游 `<LAN_IP>:18053`。

### 3. 代码变更与增量发布

修改仓库源码或前端静态资源后，运行本地测试并在需要远端部署时执行增量发布（多主机可用 `DEPLOY_ENV_FILE` 隔离环境文件；受限网桥宿主机可配合 `DOCKER_BUILD_NETWORK=host`）：

```bash
python3 -m unittest discover -s optimizer/tests -v
./scripts/deploy-nas.sh
# 或针对独立目标环境文件：
DEPLOY_ENV_FILE=.deploy.node2.env ./scripts/deploy-nas.sh
```

详细 REST API 契约、`cf-opt` 参数说明与配置文件规范见 [api-and-cli.md](./references/api-and-cli.md)；全平台排障与常见避坑手册见 [troubleshooting.md](./references/troubleshooting.md)。

## 交付验证清单

1. **单元测试与敏感信息零泄露检查**：
   ```bash
   python3 -m unittest discover -s optimizer/tests -v
   ```
   确认 `.deploy.env`、`.env`、`config/*.pem`、`config/*.json`、`optimizer/state/` 均未被 Git 跟踪。
2. **服务健康与静态资源探活**：
   ```bash
   curl -fsS http://127.0.0.1:18099/healthz
   curl -fsSI https://cf-opt.<BASE_DOMAIN>/
   curl -fsSI https://cf-opt.<BASE_DOMAIN>/styles.css
   curl -fsSI https://cf-opt.<BASE_DOMAIN>/app.js
   ```
3. **公网端到端与鉴权回归**：
   - 未认证请求 `/api/status` 与 `/api/routes` 必须返回 `HTTP 401`；
   - 已配置 Web 入口返回 `HTTP 200`，内置 DNS `:18053` 返回当前生效优选 IP，配置的 SSH 隧道可免密直连。
