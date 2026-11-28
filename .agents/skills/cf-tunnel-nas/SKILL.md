---
name: cf-tunnel-nas
description: >-
  Guide AI agents to deploy, configure, optimize, administer, and troubleshoot
  Cloudflare Tunnel (`cloudflared`) and the self-hosted `cf-optimizer` dual-segment
  acceleration, route management, and service discovery platform on Linux / NAS hosts
  (including fnOS / Debian Docker). Use when installing Cloudflare Tunnel on a NAS,
  adding or removing `hostname <-> service` ingress routes, tuning China ISP preferred
  Cloudflare IPs (CloudflareST / QUIC vs HTTP/2), setting up VS Code Remote-SSH over
  Cloudflare Tunnel, or troubleshooting `AllowTcpForwarding`, Error 1000/1034, or
  proxy routing detours.
---

# Cloudflare Tunnel 与 NAS 双段优选运维指南

本 Skill 指导 AI 高效部署、配置、调优与排障基于 **`cf-tunnel-kit`**（`cloudflared` + `cf-optimizer`）的 NAS 内网穿透与双段优选平台，覆盖新机初始化、可视化与命令行路由管理、国内宽带优选节点调优，以及终端与 VS Code Remote-SSH 接入。

> [!NOTE]
> 先获取真实环境参数：在执行远端操作前，优先读取项目根目录被 `.gitignore` 忽略的 `.deploy.env`（或检查目标主机的 `/etc/cloudflared/config.yml` 与 `~/.ssh/config`）。切勿将个人真实域名、密钥、密码、内网 IP 或主机凭据写入仓库跟踪文件，文档与代码占位符统一使用 `example.com`、`192.168.1.100` 与 `nas-user`。

## 架构速览与职责分工

| 组件 | 运行载体 | 核心职责 | 关键约束 |
| --- | --- | --- | --- |
| **`cloudflared`** | Docker 容器（`network_mode: host`） | 维持 4 条高可用隧道连接，将 `*.example.com` 转发至本地服务 | 通过 `docker/entrypoint-cloudflared.sh` 读取 `config/edge.env` 动态注入 `--protocol`、`--edge-ip-version` 和 `--edge` |
| **`cf-optimizer`** | Docker 容器（`Web :18099`、`DNS :18053/udp`） | 双段测速优选、路由管理、Docker/宿主机服务发现、15 s 失败自动回滚 | 以宿主机 `UID:DOCKER_GID` 运行，零 `sudo`；容器内清空全部代理环境变量确保宽带直连 |
| **`cli/cf-opt`** | 宿主机 CLI（软链至 `~/.local/bin/cf-opt`） | 调用本地 `127.0.0.1:18099/api/*` 完成运维 | 自动从 `optimizer/state/auth.env` 读取 Bearer Token |

## 标准操作流程

### 1. 新主机首次部署

1. 复制 `.deploy.env.example` 为 `.env`（宿主机）与 `.deploy.env`（开发机），填入正确的 `CF_OPT_UID`、`CF_OPT_GID`、`CF_OPT_DOCKER_GID`、`CF_OPT_BASE_DOMAIN`、`CF_OPT_TUNNEL_NAME` 和 `CF_OPT_LAN_IP`。
2. 在目标主机执行 `./scripts/fetch-binaries.sh` 下载官方最新 `cloudflared` 与 `CloudflareSpeedTest`（若默认 Docker Hub 镜像源拉取卡顿，本项目始终使用官方静态二进制加本地 `debian:12` 构建，避免镜像层超时）。
3. 执行 `./scripts/init-tunnel.sh`：自动生成 `chmod 600` 的 `optimizer/state/auth.env`，发起一次性 `cloudflared tunnel login` 浏览器授权，创建隧道并绑定首批域名（`nas`、`cf-opt`、`ssh`）。

### 2. 新增、修改或删除 Tunnel 域名路由

优先引导用户在 Web 面板 **`https://cf-opt.<BASE_DOMAIN>`** 的“域名路由配置”页操作（支持从服务发现器一键填入，也支持手写地址并点击“测通”）。由 AI 通过 CLI 或 API 操作时：

1. 查看现有路由与可暴露服务：
   ```bash
   cf-opt routes list
   cf-opt routes discover
   ```
2. 绑定新服务（默认自动做 `ingress validate`、调用 `cloudflared tunnel route dns`、原子写 `config.yml`、15 s 健康检查失败自动回滚，并免重启热同步至内置 DNS `:18053`）：
   ```bash
   cf-opt routes set <子域名> http://127.0.0.1:<端口>
   ```
3. **关键防护规则**：
   - 不要默认传递 `--overwrite-dns`，防止误覆盖已存在的线上业务或 Cloudflare Worker 自定义域名；
   - 仅使用一级子域名（`*.example.com`），避免多级子域名超出免费 Universal SSL 证书覆盖范围；
   - 修改或删除核心保护路由（`cf-opt`、`ssh`）时须显式二次确认（`--yes` 或 `confirm_protected: true`）；
   - 自签名 HTTPS 源站（如端口 `5667`、`9443`）须加 `--no-tls-verify`。

### 3. 国内宽带双段优选与调优

Cloudflare Tunnel 访问延迟由两段叠加构成，排查慢速时必须分段定位：

1. **回源段（NAS → Cloudflare Tunnel Edge）**：
   - 运行 `cf-opt scan tunnel` 扫描全部 40 个 `region1` 与 `region2` 节点；
   - 若国内家宽晚高峰出现 QUIC（UDP `7844`）丢包、连接不足 `4/4` 或 TTFB 抖动，切换至基于 TCP `7844` 的 HTTP/2：
     ```bash
     cf-opt use-tunnel auto --protocol http2 --ip-version auto
     ```
2. **访客段（客户端 → Cloudflare Edge）**：
   - 运行 `cf-opt scan eyeball` 执行 `CloudflareST` 测速并用真实受管域名做 `HTTP 200` 验活（自动过滤返回 `403` 的无效 IP）；
   - 执行 `cf-opt export clash`（或 `surge`、`hosts`）导出直连与优选规则，消除代理客户端绕路欧洲等远端机房的问题，或在局域网将受管域名 DNS 上游指向 `<NAS_LAN_IP>:18053`。

### 4. 配置终端与 VS Code Remote-SSH over Tunnel

1. 确认隧道已配置 `ssh.<BASE_DOMAIN> -> ssh://127.0.0.1:22`。
2. 在本机安装 `cloudflared`（macOS：`brew install cloudflared`），在 `~/.ssh/config` 添加使用 `ProxyCommand /opt/homebrew/bin/cloudflared access ssh --hostname %h`、`ServerAliveInterval 30` 和 `ServerAliveCountMax 3` 的主机条目。
3. 若 VS Code Remote-SSH 报 `channel open failed: administratively prohibited`，检查目标主机 `AllowTcpForwarding`（飞牛 fnOS 常见覆盖陷阱详见参考文档）。

### 5. 代码变更与增量发布

修改 `cf-tunnel-kit` 中的后端、前端或脚本后，使用统一发布脚本验证并部署：

```bash
./scripts/deploy-nas.sh
```

脚本会自动执行本地单测、脱敏增量同步（严格保留远端 `config/`、`optimizer/state/` 与二进制目录）、容器内复跑单元测试以及健康检查。

详细 REST API 契约、`cf-opt` 参数说明与配置文件规范见 [api-and-cli.md](./references/api-and-cli.md)；高频网络与系统排障手册见 [troubleshooting.md](./references/troubleshooting.md)。

## 交付验证清单

每次完成配置变更、代码升级或排障后，依次执行以下检查：

1. **本地与容器单元测试**：
   ```bash
   python3 -m unittest discover -s optimizer/tests -v
   ```
2. **敏感信息零泄露检查（提交 Git 前必跑）**：
   确认 `.deploy.env`、`.env`、`config/*.pem`、`config/*.json`、`optimizer/state/` 均未被 Git 跟踪，且代码与文档中无个人真实域名或密码。
3. **服务健康与静态资源探活**：
   ```bash
   curl -fsS http://127.0.0.1:18099/healthz
   curl -fsSI https://cf-opt.<BASE_DOMAIN>/
   curl -fsSI https://cf-opt.<BASE_DOMAIN>/styles.css
   curl -fsSI https://cf-opt.<BASE_DOMAIN>/app.js
   ```
4. **公网端到端与鉴权回归**：
   - 未认证请求 `/api/status` 与 `/api/routes` 必须返回 `HTTP 401`；
   - 已配置 Web 入口返回 `HTTP 200`，内置 DNS `:18053` 返回当前生效优选 IP，`ssh nas-cf` 免密直连成功。
