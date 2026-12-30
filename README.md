<div align="center">
  <img src="./assets/logo.svg" alt="cf-tunnel-kit 图标" width="96" height="96" />
  <h1>Cloudflare Tunnel 双段优选与路由控制台</h1>
  <p>面向 Linux / NAS、macOS 与 Windows 的 Cloudflare Tunnel 一键安装、双段节点优选、服务自动发现与可视化路由管理套件</p>
  <p>
    <img src="https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-0284C7" alt="Supported Platforms" />
    <img src="https://img.shields.io/badge/Cloudflare-Tunnel-F38020?logo=cloudflare&logoColor=white" alt="Cloudflare Tunnel" />
    <img src="https://img.shields.io/badge/Docker-Compose%20v2-2496ED?logo=docker&logoColor=white" alt="Docker Compose v2" />
    <img src="https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white" alt="Python 3.11+" />
    <img src="https://img.shields.io/badge/CloudflareST-v2.3+-0EA5E9?logo=speedtest&logoColor=white" alt="CloudflareSpeedTest" />
    <img src="https://img.shields.io/badge/Dependencies-Zero%20External-10B981" alt="Zero External Dependencies" />
  </p>
</div>

<p align="center">
  <img src="./assets/console-preview.svg" alt="CF Optimizer 控制台界面预览" width="880" />
</p>

## 简介

本项目是一套自托管的 Cloudflare Tunnel 运维与双段网络加速套件，支持 **Linux / NAS、macOS 与 Windows** 全平台运行。无论是家宽 NAS（Network Attached Storage，网络附属存储）、Mac mini、Windows 主机还是轻量云服务器，只需一套轻量编排或原生守护进程，即可同时解决内网服务免端口 HTTPS 暴露、国内运营商默认 Anycast 路由绕欧丢包，以及日常频繁手改 `config.yml` 的运维痛点。

服务端完全基于 Python 3 标准库、官方 `cloudflared` 静态二进制与 `CloudflareSpeedTest` 构建，无第三方 Python 框架依赖；Web 控制台采用原生静态资源直接托管，不依赖任何前端构建工具链或外部 CDN（Content Delivery Network，内容分发网络），开箱即用。

### 核心特性

- **双段全链路节点与协议优选**：同时优化「访客端 → Cloudflare 边缘」与「NAS 回源端 → Tunnel 边缘」两段路径。访客端通过 `CloudflareSpeedTest` 测速并对真实业务域名执行 `HTTP 200` 验活（自动剔除 `403` 节点）；回源端并发扫描全部 40 个 `region1` 与 `region2` 边缘节点，支持 `auto`、`quic` 和 `http2` 一键切换。
- **可视化路由管理与本地测通**：在 Web 控制台直接增删改查 `hostname ⇄ service` 映射，保存前可点击「测通」实时校验目标端口的 TCP 延迟与 HTTP 状态码，保存后自动完成 `ingress validate` 语法校验与 Cloudflare DNS（Domain Name System，域名系统）CNAME（Canonical Name，规范名称）绑定。
- **全平台双模部署**：支持 **Linux Docker**（`network_mode: host`）、**macOS / Windows 免 Docker 原生守护**（`launchd` / Windows 计划任务，无需安装 Docker Desktop，零虚拟机损耗）以及 **Docker Desktop** 兼容模式，提供统一的 `scripts/install.py` 安装器。
- **容器与宿主机服务自动发现**：通过 Docker Engine Unix Socket 与宿主机网络表（Linux 读取 `/proc/net/tcp*`、macOS 调用 `lsof`、Windows 调用 `netstat`）自动识别全部运行中容器与本地监听端口，按「推荐服务」、「未暴露」、「已暴露」和「敏感服务」智能分级，支持关键词检索与一键填入表单，同时也允许自由手写任意内网地址。
- **防抖调度与 15 s 自动回滚保护**：自动择优内置提速门槛（默认 `15 ms`）与冷却窗口（默认 `30 min`）防止频繁切换抖动；任何节点切换或路由变更都会在 15 s 内校验隧道高可用连接数（`ha_connections >= 2`），一旦异常立即自动还原备份配置并重启恢复。
- **内置轻量优选 DNS 与客户端规则导出**：在 UDP `18053` 端口提供受管域名实时优选解析（新增或删除路由后免重启即时热同步），并一键生成 Clash / Mihomo、Surge / Shadowrocket 和 `hosts` 直连优选配置，根治客户端代理绕路欧洲机房导致的高延迟。
- **核心入口防误删保护**：自动将控制台域名与 SSH（Secure Shell，安全外壳协议）隧道域名标记为「核心保护路由」，修改或删除前强制要求显式二次确认，避免误操作导致远程失联。
- **终端与 VS Code Remote-SSH 无缝支持**：原生支持 `ssh://` 隧道转发与保活参数配置，在无 IPv6 的纯 IPv4 外部网络下也能流畅使用终端和 VS Code 远程开发。

### 接入与优选模式对比

| 使用场景 | 访客端解析方式 | 回源端策略 | 生效范围与特点 |
| --- | --- | --- | --- |
| 家庭局域网全屋设备 | 路由器或 Clash `nameserver-policy` 指向 `<NAS_LAN_IP>:18053` | 自动锁定最优 4 个 Tunnel Edge + `http2` / `quic` | 局域网手机与电脑零配置自动跟随当前最快优选 IP |
| 外出办公笔记本 / 手机 | 导入面板生成的 Clash / Mihomo 或 Surge `DIRECT` + `hosts` 片段 | 同上 | 彻底绕开代理软件的境外绕路，直连高带宽优选节点 |
| 未配规则的公网访客 | 走 Cloudflare 默认公网橙云 CNAME 解析兜底 | 同上（回源段提速对所有访客生效） | 无需任何客户端配置即可通过标准 HTTPS 443 访问 |
| 双域名公网全端优选 | 启用 `dns_sync` Webhook 对接外部 DNS 与辅助域 Cloudflare for SaaS | 同上 | 陌生 4G / 5G 移动网络无需配规则也可直接命中优选 IP |

### 全平台运行模式对比

| 运行平台 | 默认推荐模式 | 自启与守护方式 | 目标服务写法 |
| --- | --- | --- | --- |
| Linux / NAS（飞牛 fnOS、Debian 等） | Docker（`docker-compose.yml`） | 容器 `restart: unless-stopped` | `http://127.0.0.1:<端口>` |
| macOS（Apple Silicon / Intel） | 原生守护（`CF_OPT_RUNTIME=native`） | `launchd` 用户代理（免 `sudo`） | `http://127.0.0.1:<端口>` |
| Windows（x64 / ARM64） | 原生守护（`CF_OPT_RUNTIME=native`） | 计划任务 `schtasks` 静默后台启动 | `http://127.0.0.1:<端口>` |
| macOS / Windows（已装 Docker） | Docker Desktop（`docker-compose.desktop.yml`） | 容器端口映射（`18099` / `18053`） | `http://host.docker.internal:<端口>` |
| 轻量 Linux VPS（无 Docker） | 原生守护（`CF_OPT_RUNTIME=native`） | `systemd --user` 用户服务 | `http://127.0.0.1:<端口>` |

## 系统架构与安全切换流程

套件由常驻隧道容器 `cloudflared` 与控制容器 `cf-optimizer` 协同运行，容器内显式清空全部代理环境变量，确保测速与回源始终走宽带直连。

```mermaid
flowchart TD
    C["浏览器 / 手机 / VS Code 客户端"] -->|"1. 直连优选 Eyeball IP (HTTPS :443)"| E["Cloudflare 边缘节点"]
    D["内置轻量优选 DNS (:18053) & 规则导出"] -.->|"下发实时最优 IP"| C
    E -->|"2. 经最优 Tunnel Edge 转发 (HTTP/2 或 QUIC)"| T["cloudflared 容器 (读取 config.yml & edge.env)"]
    O["cf-optimizer 控制台 (:18099) & CLI (cf-opt)"] -->|"3. 服务发现 / 语法预检 / 自动绑 DNS"| T
    O -->|"4. 扫描 40 个回源节点 & CloudflareST 200 验活"| D
    T -->|"5. 按 Hostname 分发"| S["NAS 本地服务 (Web 面板 / Docker 容器 / SSH :22)"]
```

当管理员在 Web 面板或通过 CLI（Command-Line Interface，命令行界面）修改路由与边缘节点时，系统按以下 4 步闭环保障零失联：

1. **前置语法与凭据校验**：先在临时文件渲染新配置，调用官方 `cloudflared tunnel ingress validate` 校验语法；若新增路由且勾选自动绑定 DNS，则调用 `cloudflared tunnel route dns` 创建 CNAME 记录（默认关闭覆盖开关，防止误改线上已有解析）。
2. **备份与原子替换**：将当前健康配置备份为 `.bak`，通过同文件系统临时文件加 `os.replace` 原子更新 `config.yml` 或 `edge.env`。
3. **平滑重载与指标探活**：通过 Docker Unix Socket 重启 `cloudflared`，在 15 s 窗口内轮询 Prometheus 指标端点 `127.0.0.1:20241/metrics` 检查活跃连接数与响应状态。
4. **异常秒级自动回滚**：若 15 s 内活跃连接不足 2 条或探活失败，系统立即自动还原 `.bak` 备份文件并二次重启恢复，同时将回滚原因写入审计日志。

## 快速开始

### 使用 AI 一键安装（推荐）

项目内置了标准化的 AI 运维技能 `.agents/skills/cf-tunnel-nas/`，兼容 Antigravity、Claude Code、Codex、Cursor 等主流 AI 编程助手。安装好 Skill 后，只需把一句话发给 AI，整个环境检测、下载安装、隧道创建、DNS 绑定、开机自启与全链路验证均由 AI 交互完成（全程只需你在浏览器点击一次 Cloudflare 授权链接）。

**（1）一行命令安装 Skill 到全局目录**

macOS / Linux 终端执行：

```bash
git clone <your-repo-url> ~/.cf-tunnel-kit && mkdir -p ~/.agents/skills && ln -sfn ~/.cf-tunnel-kit/.agents/skills/cf-tunnel-nas ~/.agents/skills/cf-tunnel-nas
```

Windows PowerShell 执行：

```powershell
git clone <your-repo-url> "$env:USERPROFILE\.cf-tunnel-kit"; New-Item -ItemType Directory -Force "$env:USERPROFILE\.agents\skills" | Out-Null; Copy-Item -Recurse -Force "$env:USERPROFILE\.cf-tunnel-kit\.agents\skills\cf-tunnel-nas" "$env:USERPROFILE\.agents\skills\cf-tunnel-nas"
```

> [!TIP]
> 如果你使用的是 Claude Code（读取 `~/.claude/skills/`），将上述目标目录中的 `.agents/skills` 替换为 `.claude/skills` 即可。

**（2）直接复制以下指令发给 AI**

- **场景 A：在当前电脑（macOS / Windows / Linux）一键安装**

```text
请使用 cf-tunnel-nas skill，帮我在当前这台电脑上全自动安装 Cloudflare Tunnel 和 cf-optimizer 优选控制台。先检查系统环境与正在监听的本地端口，再通过交互向我确认域名与需要暴露的服务，全程由你完成安装和健康验证。
```

- **场景 B：通过 SSH 在远端 NAS 或 Linux 服务器一键安装**

```text
请使用 cf-tunnel-nas skill，通过 SSH 连接到我的服务器（主机地址：<服务器地址或别名>，用户名：<SSH用户名>），全程由你安装 Cloudflare Tunnel、cf-optimizer 优选控制台并配置 VS Code Remote-SSH。有需要确认的域名、网络协议或端口问题请用交互方式问我。
```

- **场景 C：日常一键添加服务路由或排查慢速**

```text
请使用 cf-tunnel-nas skill，帮我扫描 NAS 上正在运行的服务并推荐适合暴露的端口；或者帮我把本地 8080 端口挂到 Cloudflare Tunnel，并执行一次联通/电信优选测速与排查。
```

### 手动部署前置条件

若希望手动执行命令行部署，请确认具备以下条件：

- 一个已将权威 NS（Name Server，域名服务器）托管在 Cloudflare 的域名（下文统一以 `example.com` 占位）
- **Go 静态单二进制（推荐，零依赖免 Python）**：直接下载或交叉编译 `cf-opt`（含 `serve` 守护引擎、`install` 安装器与全部 CLI 子命令；Linux / macOS / Windows 全平台通用）
- **Python 兼容模式（旧版兼容）**：Python 3.10 及以上版本
- **Docker 模式（Linux / NAS / Docker Desktop）**：Docker 与 Docker Compose v2，Linux 下建议当前用户已加入 `docker` 用户组

### 使用 Go 单二进制 `cf-opt install` 一键部署（推荐）

Go 版 `cf-opt` 将控制面服务（`cf-opt serve` / `cf-optimizer`）、全平台安装器（`cf-opt install`）与命令行工具（`status` / `scan` / `routes` / `hub` / `export`）合为单一零依赖静态二进制：

**（1）获取或编译 `cf-opt`**

```bash
# 从源码编译本机或五平台静态二进制（CGO_ENABLED=0 + timetzdata）
make build        # 生成 ./build/cf-opt
make build-all    # 生成 ./dist/cf-opt-{linux,darwin}-{amd64,arm64} 与 cf-opt-windows-{amd64,arm64}.exe
```

**（2）运行跨平台安装器**

Linux / macOS 执行：

```bash
./build/cf-opt install --install-service
```

Windows PowerShell 执行：

```powershell
.\build\cf-opt.exe install --install-service
```

安装器支持全套非交互参数（如 `--mode native|docker`、`--domain`、`--mgmt-sub`、`--tunnel`、`--hub-url`、`--node-id`、`--lan-ip`、`--port`、`--dns-port`、`--proxy`、`--non-interactive`、`--preserve-existing`），会自动下载官方 `cloudflared` 与 `CloudflareSpeedTest`，完成浏览器授权、建隧道、写 `.env` 与 `optimizer/state/auth.env`、配置自启服务并输出管理密码与 Hub 心跳信息。

> [!NOTE]
> 仍保留 Python 跨平台安装器 `scripts/install.py`（`python3 scripts/install.py --install-service` / `py -3 scripts/install.py --install-service`）供旧环境兼容；若在 macOS 或 Windows 上希望使用 **Docker Desktop** 而非原生守护模式，可追加 `--mode docker` 或运行 `docker compose -f docker-compose.desktop.yml up -d`。

### Linux / NAS Shell 脚本分步部署

若在 Linux / NAS 上偏好传统 Shell 分步操作：

**（1）配置环境变量**

```bash
cp .deploy.env.example .env
```

编辑 `.env`，按实际环境修改用户 UID / GID、主域名与宿主机局域网 IP：

```ini
CF_OPT_UID=1000
CF_OPT_GID=1000
CF_OPT_DOCKER_GID=994
CF_OPT_BASE_DOMAIN=example.com
CF_OPT_TUNNEL_NAME=nas-tunnel
CF_OPT_VERIFY_HOST=nas.example.com
CF_OPT_LAN_IP=192.168.1.100
```

**（2）拉取官方静态二进制并初始化**

```bash
./scripts/fetch-binaries.sh
./scripts/init-tunnel.sh
```

**（3）验证服务健康状态**

```bash
curl -sS http://127.0.0.1:18099/healthz
cf-opt status
```

正常情况下健康检查接口返回 `{"ok": true}`，随后即可通过 `https://cf-opt.example.com` 或 `http://192.168.1.100:18099` 登录控制台。

### 开发机增量同步发布

若在本地电脑维护代码或前端样式并发布到远端 NAS，复制 `.deploy.env.example` 为 `.deploy.env`（或 `.deploy.<目标>.env`，全部 `.deploy*.env` 均已被 `.gitignore` 排除，不会提交入库），填入 SSH 目标后直接执行：

```bash
cp .deploy.env.example .deploy.env
./scripts/deploy-nas.sh

# 管理多台设备时可指定独立环境文件：
DEPLOY_ENV_FILE=.deploy.node2.env ./scripts/deploy-nas.sh
```

发布脚本会先在本地运行全量单元测试，通过后仅增量同步代码与编排文件（严格跳过远端的 `config/` 证书路由、`optimizer/state/` 密码状态以及二进制目录），若目标机缺失 `cloudflared:local` 会自动构建，在远端容器内复跑单元测试后平滑更新容器。若远端宿主机 `dockerd` 禁用了网桥 `iptables`（例如 Android chroot 环境），可在对应 `.deploy*.env` 中设置 `DOCKER_BUILD_NETWORK=host` 启用宿主机网络构建。

### 环境变量与机密配置

| 变量名 | 存储位置 | 必填 | 说明 |
| --- | --- | --- | --- |
| `CF_OPT_BASE_DOMAIN` | `.env` / `.deploy.env` | 是 | 托管在 Cloudflare 的根域名（如 `example.com`） |
| `CF_OPT_TUNNEL_NAME` | `.env` / `.deploy.env` | 是 | Cloudflare Tunnel 名称（如 `nas-tunnel`），用于自动绑定 DNS |
| `CF_OPT_VERIFY_HOST` | `.env` / `.deploy.env` | 是 | 访客端优选 IP 验活时请求的目标域名（须返回 `HTTP 200`） |
| `CF_OPT_LAN_IP` | `.env` / `.deploy.env` | 是 | NAS 局域网 IPv4 地址，用于生成客户端规则与内置 DNS 指引 |
| `CF_OPT_UID` / `CF_OPT_GID` | `.env` / `.deploy.env` | 是 | 运行 `cloudflared` 的宿主机用户 UID 与 GID |
| `CF_OPT_DOCKER_GID` | `.env` / `.deploy.env` | 是 | 宿主机 `docker` 用户组 GID，供 `cf-optimizer` 访问 `/var/run/docker.sock` |
| `CF_OPT_PROTECTED_HOSTS` | `.env` / `.deploy.env` | 否 | 逗号分隔的核心保护域名列表，默认保护 `cf-opt` 与 `ssh` 子域名 |
| `CF_OPT_PORT` / `CF_OPT_DNS_PORT` | `.env` / `.deploy.env` | 否 | Web 控制台端口（默认 `18099`）与内置 UDP DNS 端口（默认 `18053`） |
| `DOCKER_BUILD_NETWORK` | `.deploy.env` | 否 | 可选 Docker 构建网络模式（例如无网桥宿主机填 `host`） |
| `CF_OPT_PASSWORD` | `optimizer/state/auth.env` | 是 | Web 控制台登录密码，由初始化脚本自动生成高熵随机字符串 |
| `CF_OPT_TOKEN` | `optimizer/state/auth.env` | 是 | CLI 与自动化调用 `/api/*` 使用的 Bearer Token |
| `CF_OPT_COOKIE_SECRET` | `optimizer/state/auth.env` | 是 | Web 登录态 `HttpOnly` Cookie 的 HMAC-SHA256 签名密钥 |

## Web 控制台与 CLI 使用指南

### 可视化路由与服务发现

登录控制台后，默认进入「域名路由配置」标签页：

1. **从服务发现一键填入**：在中部「服务器运行服务发现器」中可按「推荐服务」、「未暴露」、「已暴露」或「全部（含敏感）」筛选，也可输入容器名或端口号搜索，点击右侧「填入表单」即可自动带出建议子域名前缀与目标地址。
2. **自由手写任意服务**：若目标服务不在推荐列表中（或位于局域网其他设备如 `http://192.168.1.50:8080`），可直接在顶部表单填写子域名前缀与目标地址（支持 `http://`、`https://`、`ssh://`、`tcp://` 和 `rdp://`）。
3. **保存前测通与高级参数**：点击「测通」可即时探测本地 TCP 连通性与 HTTP 状态码；对自签名 HTTPS 源站（如端口 `5667`、`9443`）勾选 `noTLSVerify`，确认无误后点击「保存并热生效」。

### 双段优选与协议切换

- **访客端优选榜单**：点击「立即测速 (CloudflareST)」即可在约 35 s 内扫完 Cloudflare IP 段并完成真实域名 `HTTP 200` 验活，展示命中机房、TTFB（Time to First Byte，首字节时间）与实测下载带宽（MB/s）。可点击任意行的「启用并锁定」固定节点，或点击「恢复自动择优」。
- **回源 40 节点与协议胶囊**：在顶部右侧卡片可直接点击 `auto`、`quic`、`http2` 切换回源传输协议；在国内家庭宽带晚高峰对 UDP `7844` 限速时，切换至 `http2` 通常能显著提升连接稳定性。

### CLI 命令行速查

Go 单二进制 `cf-opt` 已在安装时自动软链至 `~/.local/bin/cf-opt`（Windows 为 `cf-opt.cmd`），并直接作为容器入口打包进 `cf-optimizer` 镜像（`/usr/local/bin/cf-opt` 与 `/usr/local/bin/cf-optimizer`）；宿主机即使无 Python 3 也可直接运行，或通过 `docker exec cf-optimizer cf-opt status` 调用，支持 `--node <ID>` 通过 Hub 代理操作远端节点：

| 命令 | 功能说明 |
| --- | --- |
| `cf-opt serve` | 启动控制面服务端（Web UI、API、Hub、DNS 与调度器） |
| `cf-opt install [flags]` | 跨平台安装器（支持 `--step fetch\|login\|setup\|service\|all` 与 `--non-interactive`） |
| `cf-opt status [--node ID]` | 查看访客端与回源端当前生效节点、机房、传输协议及实时 RTT（Round-Trip Time，往返时延） |
| `cf-opt scan [all\|eyeball\|tunnel] [--no-switch] [--node ID]` | 立即同步执行全链路、访客端或回源端测速并输出结果榜单 |
| `cf-opt use-eyeball <IP\|auto> [--node ID]` | 手动验活并锁定指定访客端优选 IP，或恢复自动择优模式 |
| `cf-opt use-tunnel <EDGES\|auto\|cf-default> [--node ID]` | 锁定回源 Edge 节点或模式，支持追加 `--protocol http2\|quic\|auto` 与 `--ip-version 4\|6\|auto` |
| `cf-opt routes list [--node ID]` | 列出当前 `config.yml` 中所有生效路由及核心保护标记 |
| `cf-opt routes discover [--all] [--node ID]` | 扫描宿主机运行中 Docker 容器与监听端口（加 `--all` 显示含敏感在内的全部端口） |
| `cf-opt routes set <host> <service> [--node ID]` | 新增或修改路由（支持 `--no-dns`、`--overwrite-dns`、`--no-tls-verify`、`--host-header`） |
| `cf-opt routes delete <hostname> [--yes] [--node ID]` | 删除指定路由并安全重载 `cloudflared`（修改或删除核心保护路由需加 `--yes`） |
| `cf-opt export [clash\|surge\|hosts] [--node ID]` | 在终端输出包含当前全部受管域名的客户端接入配置片段 |
| `cf-opt hub overview [--json]` | 查看 Hub 总控全局节点健康表或 JSON |
| `cf-opt hub scan-all [all\|eyeball\|tunnel] [--no-switch]` | 触发 Hub 所有在线节点并发测速 |
| `cf-opt version` | 查看当前二进制版本与 Git 提交信息 |

## 多节点统一控制台

当手头同时运行多台 NAS、桌面主机与云服务器时，可启用内置 **Hub 多节点总控** 模式：由一台总控节点统一聚合各节点的 Tunnel 状态、双段测速与路由管理，同时每台节点仍保留独立的本地 Web 控制台与自愈能力，互不单点依赖。

### 架构图（文字版）

```text
管理员浏览器 / AI Agent
        │  HTTPS (Cookie 会话认证)
        ▼
┌───────────────────────────────────────────────────────────┐
│  总控节点 Hub: oracle (https://cf-opt-oracle.fwqaaq.com)  │
│  ├─ mode=local  -> 本机直调 LocalDispatchFn               │
│  └─ mode=remote -> HubProxyClient (HMAC-SHA256 防重放签名) │
└───────┬───────────────────────┬───────────────────┬───────┘
        │ HTTPS /api/* +        │                   │
        │ 30s 心跳              │                   │
        ▼                       ▼                   ▼
┌───────────────┐       ┌───────────────┐   ┌───────────────┐
│ 节点 nas      │       │ 节点 mi10     │   │ 节点 screen   │
│ (mode=remote) │       │ (mode=remote) │   │ (mode=remote) │
│ 独立入口:     │       │ 独立入口:     │   │ 独立入口:     │
│ cf-opt.       │       │ cf-opt-mi10.  │   │ cf-opt-screen.│
│ fwqaaq.com    │       │ fwqaaq.com    │   │ fwqaaq.com    │
└───────────────┘       └───────────────┘   └───────────────┘
        ▲                       ▲                   ▲
        └──── 每 30s 主动 POST /api/hub/heartbeat ──┘
              (CF_OPT_HUB_URL + CF_OPT_NODE_ID + HMAC 签名)
```

### 现有节点清单与总控入口

- **总控统一入口**：`https://cf-opt-oracle.fwqaaq.com`（登录后顶部显示多节点切换栏与「全局总览」）

| 节点 ID | 显示名称 | 接入模式 | 独立管理域名（备用入口） | 说明 |
| --- | --- | --- | --- | --- |
| `oracle` | Oracle 总控 | `local` | `https://cf-opt-oracle.fwqaaq.com` | Hub 总控所在节点，本机进程直调 |
| `nas` | NAS 主力机 | `remote` | `https://cf-opt.fwqaaq.com` | 家宽 NAS（Docker `host` 模式） |
| `mi10` | Mi 10 节点 | `remote` | `https://cf-opt-mi10.fwqaaq.com` | Linux / Android 环境节点 |
| `screen` | Screen 节点 | `remote` | `https://cf-opt-screen.fwqaaq.com` | 远端屏幕/轻量终端节点 |

### 新增节点接入步骤（一键脚本 + 面板导入）

**第一步：在新机器上运行一键接入脚本**

脚本会自动检测平台、查找或下载零依赖 `cf-opt` 静态二进制并调用 `cf-opt install` 完成隧道与控制面初始化（已安装节点重跑幂等，不会覆盖已有证书、路由或密码；也可通过 `--bin` 指定本地二进制路径），自动写入 `CF_OPT_HUB_SECRET`、`CF_OPT_HUB_URL` 与 `CF_OPT_NODE_ID`，并在结尾输出节点 JSON：

- **Linux / macOS**：

```bash
bash scripts/join-hub.sh \
  --hub https://cf-opt-oracle.fwqaaq.com \
  --node-id mac \
  --name "Mac Mini" \
  --domain cf-opt-mac.fwqaaq.com
```

- **Windows（PowerShell）**：

```powershell
powershell -ExecutionPolicy Bypass -File scripts/join-hub.ps1 `
  --hub https://cf-opt-oracle.fwqaaq.com `
  --node-id win `
  --name "Windows PC" `
  --domain cf-opt-win.fwqaaq.com
```

> [!TIP]
> 支持 `--dry-run` 仅校验参数并输出 JSON / curl 示例而不修改本机文件；脚本最后一行会输出单行机器可读 JSON 摘要，便于 AI Agent 直接解析并调用 Hub API 注册。

**第二步：在总控面板导入并验证**

1. 打开总控入口 `https://cf-opt-oracle.fwqaaq.com`，点击顶部导航栏「**⚙ 节点管理**」→「**+ 新增节点**」。
2. 在弹窗内的「**📥 新增节点接入说明与 JSON 一键导入**」中，将新机器脚本输出的节点 JSON 粘贴到文本框，点击「**解析并填充表单**」（自动填充 `id`、`name`、`mode=remote`、`public_url`、`secret` 与 `management_hosts`）。
3. 点击底部「**🔌 测试连接**」，确认返回 `连接与 HMAC 鉴权成功` 与版本号一致后，点击「**💾 保存节点**」即可纳入全局总览与切节点管理。

### 心跳机制说明

- **主动上报**：配置了 `CF_OPT_HUB_URL` 与 `CF_OPT_NODE_ID` 的节点每 **30 s** 向总控 `POST /api/hub/heartbeat` 发送一次心跳，使用节点自身的 `CF_OPT_HUB_SECRET` 进行 HMAC-SHA256 签名（防重放 Nonce + 时间窗校验），携带隧道连接数、优选节点、协议与版本号摘要。
- **双维健康判定**：总控同时执行主动轮询与心跳保活（默认 TTL `90 s`）：
  - 当总控公网拉取失败但心跳仍新鲜时，面板标记为「**隧道中断（进程在线）**」，便于区分公网链路故障与节点宕机；
  - 若节点在面板中被禁用（`enabled: false`），心跳请求会被总控明确拒绝（`403`）。

### 备用独立域名说明

- 每个远端节点的 `public_url`（如 `https://cf-opt-win.fwqaaq.com`）与 `management_hosts` 均作为独立受保护路由保留在节点本地。
- 即使总控节点临时维护、重启或跨区链路波动，管理员仍可直接打开各节点的独立管理域名登录本地控制台进行测速、改路由或排障，不产生单点控制故障。
- 总控同时内置**跨节点管理域名防抢占校验**：不允许通过 Hub 代理修改其他节点已声明的 `management_hosts`，防止误操作覆盖节点管理入口。

## API 参考

### 公开探活与静态资源

以下端点无需携带认证凭据即可访问：

| 方法与路径 | 说明 |
| --- | --- |
| `GET /healthz` | 容器健康探活，返回 `{"ok": true}` |
| `GET /` · `/styles.css` · `/app.js` | 托管 Web 控制台单页应用静态资源 |
| `GET /api/auth/check` | 检查当前浏览器 Cookie 或请求头是否已通过认证，并返回 `base_domain` |
| `POST /api/login` · `POST /api/logout` | 校验管理密码并签发或清除 `HttpOnly` 签名会话 Cookie |

### 优选控制与路由管理 API

所有受保护接口均需携带 `Authorization: Bearer <CF_OPT_TOKEN>` 请求头或已登录的会话 Cookie，未授权请求统一返回 `401`：

| 方法与路径 | 说明 |
| --- | --- |
| `GET /api/status` | 查询双段当前生效节点、Prometheus 实时连接指标、调度策略与最近审计日志 |
| `POST /api/scan` | 触发测速任务，支持同步等待（`sync: true`）或后台异步执行（返回 `202`） |
| `POST /api/eyeball/select` | 切换访客端模式（`auto` 或 `manual`）并验活指定 IP |
| `POST /api/tunnel/select` | 切换回源端模式（`auto`、`manual`、`cf-default`）、协议与 IP 栈，内置 15 s 自动回滚 |
| `GET /api/routes` | 读取当前 `config.yml` 路由数组、保护状态与 YAML 原文 |
| `GET /api/services/discover` | 实时扫描并返回分级后的 Docker 容器与宿主机监听服务列表 |
| `POST /api/routes/probe` | 探测目标 `service` 地址的本地 TCP 延迟与 HTTP 状态码 |
| `POST /api/routes/upsert` · `POST /api/routes/delete` | 新增、编辑或删除单条 Tunnel 路由，自动热同步至内置 DNS 与导出列表 |
| `GET /api/export/:format` | 导出 `clash`、`surge` 或 `hosts` 纯文本客户端配置 |
| `POST /api/settings` | 更新自动测速周期、防抖阈值、冷却期及外部 DNS Webhook 同步配置 |

## 多端接入指南

### Clash / Mihomo 与 Surge 直连优选配置

客户端开启代理工具时，若未配置分流规则，访问受管域名往往会被转发至远端代理节点，形成二次绕路。可在控制台「一键客户端接入」页直接复制最新配置加入客户端：

```yaml
# 1. 置顶加入直连规则，避免受管域名经过境外代理节点绕路
rules:
  - DOMAIN,nas.example.com,DIRECT
  - DOMAIN,cf-opt.example.com,DIRECT
  - DOMAIN,ssh.example.com,DIRECT

# 2A. 局域网推荐：指向 NAS 内置优选 DNS，自动跟随节点切换且无需手改 IP
dns:
  nameserver-policy:
    'nas.example.com': '192.168.1.100:18053'
    'cf-opt.example.com': '192.168.1.100:18053'
    'ssh.example.com': '192.168.1.100:18053'

# 2B. 外网移动办公备选：直接静态绑定当前优选 IP
# hosts:
#   'nas.example.com': '104.17.145.203'
#   'cf-opt.example.com': '104.17.145.203'
#   'ssh.example.com': '104.17.145.203'
```

### 终端与 VS Code Remote-SSH 接入

1. 确认已在路由列表配置 `ssh.example.com -> ssh://127.0.0.1:22`。
2. 在客户端电脑安装 `cloudflared`（macOS 可执行 `brew install cloudflared`），并在 `~/.ssh/config` 中添加主机条目：

```sshconfig
Host nas-cf
  HostName ssh.example.com
  User nas-user
  IdentityFile ~/.ssh/id_ed25519
  IdentitiesOnly yes
  ProxyCommand /opt/homebrew/bin/cloudflared access ssh --hostname %h
  ServerAliveInterval 30
  ServerAliveCountMax 3
```

3. 终端执行 `ssh nas-cf` 即可免密登录；在 VS Code 中安装官方 **Remote - SSH** 扩展并连接 `nas-cf` 即可打开远程工作区（`ServerAliveInterval 30` 可防止 Cloudflare WebSocket 空闲超时断连）。建议同时在 Cloudflare Zero Trust 控制台中为 `ssh.example.com` 添加免费邮箱 OTP（One-Time Password，一次性密码）访问策略。

> [!TIP]
> 若本机终端环境导出有 `HTTP_PROXY` / `HTTPS_PROXY` 环境变量，建议在 `~/.ssh/config` 的 `ProxyCommand` 前显式剥离代理变量，避免 `cloudflared access ssh` 走本地 HTTP 代理引发握手超时：
> `ProxyCommand env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY /opt/homebrew/bin/cloudflared access ssh --hostname %h`

## 项目结构与模块职责

### 目录结构

```text
cf-tunnel-kit/
├── assets/
│   ├── logo.svg                    # Apple 圆角玻璃质感项目图标
│   └── console-preview.svg         # Web 控制台高清矢量界面预览图
├── cmd/cf-opt/                     # Go 统一单二进制入口（serve / install / CLI 子命令）
├── internal/                       # 零外部依赖 Go 核心模块（config/auth/engine/hub/web/cli/installer 等）
├── cli/
│   ├── cf-opt                      # Python 兼容版 CLI（供旧环境保留）
│   └── cf-opt.cmd                  # Windows CMD / PowerShell 命令行包装器
├── config/
│   ├── config.yml.example          # Cloudflare Tunnel Ingress 路由模板
│   └── edge.env.example            # 回源节点与传输协议动态参数模板
├── docker/
│   ├── cloudflared.Dockerfile      # 基于官方静态二进制与 debian:12 的隧道镜像
│   ├── optimizer.Dockerfile        # Go 多阶段静态编译 + debian:12-slim 单二进制控制镜像
│   └── entrypoint-cloudflared.sh   # 读取 edge.env 动态注入 --edge 与 --protocol 的启动脚本
├── optimizer/
│   ├── auth.env.example            # 管理密码、Bearer Token 与签名密钥模板
│   ├── app/                        # Python 兼容版后端核心模块
│   ├── web/                        # 独立静态前端（index.html、styles.css、app.js，Go 通过 embed.FS 内嵌）
│   └── tests/
│       └── test_optimizer.py       # 单元测试与 Python-Go 双端契约测试套件
├── scripts/
│   ├── install.py                  # Python 兼容版跨平台安装器
│   ├── join-hub.sh                 # Linux / macOS 一键接入 Hub 脚本（自动使用/下载 Go 版 cf-opt）
│   ├── join-hub.ps1                # Windows 一键接入 Hub 脚本（自动使用/下载 Go 版 cf-opt.exe）
│   ├── fetch-binaries.sh           # Linux / macOS 架构探测与二进制下载脚本
│   ├── init-tunnel.sh              # Linux / NAS Docker 引导与自动授权建隧道脚本
│   └── deploy-nas.sh               # 本地单测校验与远端 NAS 无损增量发布脚本
├── .agents/skills/cf-tunnel-nas/   # AI 代理全平台一键安装与排障 Skill
├── .deploy.env.example             # 远端发布配置模板
├── Makefile                        # Go 本机/五平台静态交叉编译与测试任务
├── go.mod                          # Go 模块定义（零外部依赖）
├── docker-compose.yml              # Linux / NAS 宿主机网络双容器编排文件
└── docker-compose.desktop.yml      # macOS / Windows Docker Desktop 兼容编排文件
```

### 核心模块职责

| 模块路径 | 职责说明 |
| --- | --- |
| `optimizer/app/main.py` | 应用主入口，按 `CF_OPT_RUNTIME` 选择 Docker 或原生守护模式，装配服务、调度与优雅退出 |
| `optimizer/app/runtime_ctrl.py` | 运行时控制器，提供 Docker Socket/CLI 与跨平台原生 `cloudflared` 子进程守护及热重启 |
| `optimizer/app/config.py` | 跨平台路径与二进制探测、环境变量解析、原子 JSON 持久化（`StateStore`）及会话认证（`AuthManager`） |
| `optimizer/app/engine.py` | 核心协调器，串联双段定时测速、手动锁定、动态受管域名聚合与多格式客户端规则生成 |
| `optimizer/app/tunnel_scanner.py` | 并发探测 `region1` 与 `region2` 共 40 个回源节点延迟丢包、解析 Prometheus 指标并执行防抖切换判定 |
| `optimizer/app/tunnel_mgr.py` | 白名单校验生成 `edge.env`，通过运行时控制器平滑重启及 15 s 指标与公网探活失败自动回滚 |
| `optimizer/app/eyeball_scanner.py` | 调用 `CloudflareSpeedTest` 扫描全网 IP 段，并发对目标域名做真实 `HTTP 200` 与机房代码验活 |
| `optimizer/app/routes_mgr.py` | 无依赖解析与渲染 `config.yml`、本地端口测通、调用 `ingress validate` 与 `route dns`、兼容同步 Dashboard 云端受管隧道（`config_src=cloudflare`）及路由级回滚保护 |
| `optimizer/app/service_discovery.py` | 跨平台自动发现本地服务（Docker + Linux `/proc` / macOS `lsof` / Windows `netstat`），智能分级并关联域名 |
| `optimizer/app/dns_server.py` | 基于标准库实现的 RFC 1035 轻量 UDP DNS 服务器，支持受管域名动态热同步与非受管域名上游转发 |
| `optimizer/app/dns_sync.py` | 可插拔外部 DNS Webhook 回调模块，预留双域名 Cloudflare for SaaS 自动化对接能力 |
| `optimizer/app/docker_api.py` | 基于 Unix Domain Socket 的零依赖 Docker Engine HTTP 客户端，支持容器查询与带 `kill` 回退的快速重启 |
| `optimizer/app/web.py` | 多线程 HTTP 服务端，统一托管前端静态资源与全部受鉴权保护的 `/api/*` 接口 |

## 本地开发与测试

项目采用 **Go 主实现 + Python 兼容/契约测试** 双轨验证，Go 核心代码零外部依赖（仅用标准库），Docker 控制镜像采用 Go 多阶段静态编译（`debian:12-slim` 运行单二进制 `cf-optimizer` + `cfst`），同时自带不依赖外部网络和线上 Cloudflare 账号的 Go 单测与 Python-Go 双端契约对照测试：

```bash
# Go 静态检查、竞态检测与全量单元测试（零外部依赖）
go vet ./...
go test -race -count=1 ./...

# 五平台静态交叉编译（产物位于 dist/）
make build-all

# Python 字节码语法静态检查
python3 -m py_compile optimizer/app/*.py optimizer/tests/*.py scripts/install.py cli/cf-opt

# 运行全部 Python 单元测试（含 Python-Go 32 项双端契约测试与 Hub/CLI/Installer 测试）
python3 -m unittest discover -s optimizer/tests -v

# Shell 脚本语法静态检查
sh -n docker/entrypoint-cloudflared.sh scripts/join-hub.sh
bash -n scripts/fetch-binaries.sh scripts/init-tunnel.sh scripts/deploy-nas.sh
```

## 常见问题

### 单域名能否直接将优选 IP 写入 Cloudflare 公网权威 DNS

不能。Cloudflare 禁止在同区 DNS 中把记录直接指向 Cloudflare 边缘 IP（会触发 `Error 1000`），也不允许在同一域名内同时配置子域 NS 委派与 Cloudflare for SaaS 自定义主机名（会触发 `Error 1034` 或 `Error 1406`）。单域名场景下请配合本项目内置优选 DNS（`:18053`）与客户端规则使用；若希望陌生外网移动设备零配置命中优选 IP，需准备第二个托管在 Cloudflare 的辅助域名作为 SaaS 回退源，并通过面板中的 Webhook 接口同步至外部 DNS 服务商。

### 飞牛 fnOS 连接 VS Code Remote-SSH 报端口转发被禁止如何解决

飞牛 fnOS 默认在 `/etc/ssh/sshd_config.d/trim_sshd.conf` 中写入了 `AllowTcpForwarding no`，由于主配置文件头部先加载 `sshd_config.d/*.conf`，按 OpenSSH 首条匹配生效原则会覆盖后续配置。在 NAS 终端创建按字母序优先加载的配置文件并重启 `ssh` 服务即可永久生效（不会断开当前终端连接）：

```bash
echo "AllowTcpForwarding yes" | sudo tee /etc/ssh/sshd_config.d/00-allow-vscode.conf
sudo sshd -t && sudo systemctl restart ssh
```

### 国内家庭宽带环境下回源协议与 IP 栈选择策略

默认 `auto` 会优先尝试基于 UDP `7844` 的 QUIC（Quick UDP Internet Connections，快速用户数据报协议互联网连接）并混合扫描 IPv4 与 IPv6 边缘节点，通常按两类常见运营商表现选择锁定策略：

- **电信 / 联通晚高峰对 UDP 限速丢包**：表现为活跃连接跌落至 `4/4` 以下或网页首字节时间波动，可在控制台切换为 `http2`（TCP `7844`）获得更稳定的吞吐表现。
- **移动宽带 IPv6 绕路欧洲机房导致卡顿或 SSH 超时**：部分移动宽带下 `2606:4700:*` IPv6 Anycast 会路由至法兰克福（`fra`）等欧洲节点，高 RTT 叠加 TCP 队头阻塞易导致 `ssh` 握手超时。此时建议锁定 **QUIC + 纯 IPv4**（`cf-opt use-tunnel auto --protocol quic --ip-version 4`），使回源连接稳定落在美西（`lax` / `sjc`）节点。

### 能否通过同一域名加不同端口号访问多个 NAS 内置服务

不能。Cloudflare 边缘仅监听固定的标准 HTTP / HTTPS 端口，且 Tunnel 路由按主机名与路径匹配而非客户端目标端口。对于共用同一主 Web 端口并通过子路径区分的内置应用（例如飞牛影视 `/v`），直接访问 `https://nas.example.com` 即可完整使用；对于监听独立端口的容器服务，请在控制台为其分别绑定单级子域名（`*.example.com`，避免使用多级子域名以兼容免费 Universal SSL 证书）。
