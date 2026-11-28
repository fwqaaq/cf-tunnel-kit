# cf-tunnel-kit

面向家庭宽带 NAS（Network Attached Storage，网络附属存储）与 Linux 主机的 Cloudflare Tunnel 一体化部署与双段优选工具套件。

本项目提供动态 `cloudflared` 编排、双段自动与手动节点优选、Web 可视化路由与服务发现控制台、内置轻量优选 DNS（Domain Name System，域名系统）以及 `cf-opt` CLI（Command-Line Interface，命令行界面）。所有组件均基于 Python 3 标准库与官方静态二进制构建，无需外部构建工具，也不依赖第三方前端 CDN（Content Delivery Network，内容分发网络）。

## 核心能力

- **可视化路由管理**：在 Web 面板中直接管理 `hostname ⇄ service` 映射，支持自动发现宿主机运行中的 Docker 容器与监听端口，也支持自由手写任意本地或内网目标地址。
- **双段节点与协议优选**：同时优化访客端边缘 IP（集成 `CloudflareSpeedTest` 实测带宽与真实域名 HTTP 200 验活）和回源端 Tunnel Edge（扫描全部 40 个 `region1` 与 `region2` 节点，支持 `auto`、`quic` 和 `http2` 一键切换）。
- **防抖与自动回滚保护**：自动择优内置提速门槛与冷却期，任何回源节点切换或路由修改都会在 15 s 内校验隧道活跃连接数，失败时自动还原备份配置。
- **内置轻量优选 DNS 与规则导出**：在 UDP `18053` 端口提供受管域名实时优选解析，并同步导出 Clash / Mihomo、Surge / Shadowrocket 和 `hosts` 配置片段，解决客户端代理绕路境外机房的问题。
- **SSH over Cloudflare Tunnel 支持**：支持通过 `ssh://127.0.0.1:22` 与本机 `cloudflared access ssh` 配合，在纯 IPv4 环境下使用终端和 VS Code Remote-SSH 访问 NAS。

## 系统架构

```mermaid
flowchart TB
    subgraph HOST["NAS / Linux 宿主机（直连优选，不经过代理）"]
        subgraph OPT["cf-optimizer 容器（Web :18099 / DNS :18053 / CLI cf-opt）"]
            ROUTES["路由管理与服务发现\nDocker API + /proc/net/tcp\n自动校验与绑定 DNS"]
            TSCAN["回源段优选\n40 节点 TCP 7844 扫描\nPrometheus RTT 监控 + 15 s 回滚"]
            ESCAN["访客段优选\nCloudflareST 测速 + HTTP 200 验活"]
            DNS["内置轻量 UDP DNS :18053\n热同步 config.yml 受管域名"]
        end

        CFD["cloudflared 容器\n读取 config.yml 与 edge.env"]
        APPS["本地 Web / Docker / SSH 服务"]
    end

    ROUTES --> CFD
    TSCAN --> CFD
    ESCAN --> DNS
    ROUTES --> DNS
    CFD --> APPS
    CFD -- "最优 Tunnel Edge + HTTP/2 或 QUIC" --> EDGE["Cloudflare Edge"]
    CLIENT["浏览器 / 手机 / VS Code"] -- "优选 Eyeball IP 或默认代理" --> EDGE
    DNS -. "DNS / Clash / Surge / Hosts" .-> CLIENT
```

## 目录结构

```text
cf-tunnel-kit/
├── docker-compose.yml              # 全参数化双容器编排
├── .deploy.env.example             # 远端部署与环境参数模板
├── docker/
│   ├── cloudflared.Dockerfile      # 官方 cloudflared 静态镜像
│   ├── optimizer.Dockerfile        # Python 3.11 + curl + CloudflareST 镜像
│   └── entrypoint-cloudflared.sh   # 读取 edge.env 动态拼装隧道参数
├── config/
│   ├── config.yml.example          # Tunnel Ingress 路由模板
│   └── edge.env.example            # 回源节点与协议参数模板
├── optimizer/
│   ├── auth.env.example            # Web 面板密码与 API Token 模板
│   ├── app/                        # 零依赖 Python 后端引擎与 REST API
│   ├── web/                        # 独立静态前端（index.html、styles.css、app.js）
│   └── tests/                      # 单元测试套件
├── cli/
│   └── cf-opt                      # 命令行管理工具
├── scripts/
│   ├── fetch-binaries.sh           # 下载官方最新 cloudflared 与 CloudflareST
│   ├── init-tunnel.sh              # 新机首次引导初始化脚本
│   └── deploy-nas.sh               # 本地测试并增量同步部署至远端 NAS
└── .agents/skills/cf-tunnel-nas/   # AI 代理运维与排障 Skill
```

## 快速上手

### 前置条件

1. 拥有一个已将权威 DNS 托管在 Cloudflare 的域名（下文以 `example.com` 占位）。
2. 目标 Linux 主机或 NAS 已安装 Docker 与 Docker Compose v2，且操作用户已加入 `docker` 用户组（无需 `sudo`）。
3. 若从开发机远端同步部署，需具备到目标主机的 SSH 免密连接。

### 在新主机首次部署

在目标主机克隆仓库后，按顺序执行以下 4 步即可上线：

```bash
git clone <your-repo-url> cf-tunnel-kit
cd cf-tunnel-kit

# 1. 准备环境变量文件，修改域名、UID/GID 与内网 IP
cp .deploy.env.example .env
vim .env

# 2. 下载官方最新 cloudflared 与 CloudflareST 二进制（支持 amd64 与 arm64）
./scripts/fetch-binaries.sh

# 3. 执行首次初始化（生成随机强密码、浏览器授权登录、创建隧道并启动服务）
./scripts/init-tunnel.sh
```

初始化过程中会输出一条 Cloudflare 官方授权链接。在浏览器打开该链接并选择目标域名确认后，脚本会自动完成隧道创建、DNS CNAME（Canonical Name，规范名称）绑定、语法校验与容器启动。

### 从本机增量同步更新至 NAS

在开发机复制 `.deploy.env.example` 为 `.deploy.env`（已纳入 `.gitignore`，不会入库）并填写真实部署目标后，运行发布脚本：

```bash
cp .deploy.env.example .deploy.env
vim .deploy.env
./scripts/deploy-nas.sh
```

该脚本会先在本地执行全量单元测试，再增量同步源码与编排文件（自动跳过目标机上的证书、凭据、运行态和二进制目录），并在远端容器内复跑单元测试后平滑重启服务。

## Web 面板与 CLI 使用指南

### Web 控制面板

部署完成后，可通过公网 `https://cf-opt.example.com` 或局域网 `http://192.168.1.100:18099` 打开面板，使用 `optimizer/state/auth.env` 中生成的 `CF_OPT_PASSWORD` 登录。

面板包含 5 个核心功能页：

1. **域名路由配置**：顶部支持直接手写子域名与目标地址（`http://`、`https://`、`ssh://`、`tcp://`）并点击“测通”校验本地端口；中部内置服务发现器，支持按关键词搜索及“推荐服务、未暴露、已暴露、全部”筛选并一键填入表单；底部展示已生效路由与 `config.yml` 只读原文。
2. **访客端优选榜单**：展示 `CloudflareST` 测速并经目标域名 `HTTP 200` 验活后的节点榜单（含机房代码、TTFB 和下载速度 MB/s），支持一键手动锁定或恢复自动择优。
3. **回源 40 节点**：展示 `region1` 与 `region2` 全部 40 个 IPv4/IPv6 Tunnel Edge 节点的延迟、抖动与丢包率，支持勾选 1~4 个节点手动锁定，以及一键切换 `auto`、`quic` 和 `http2` 协议。
4. **一键客户端接入**：实时导出包含全部受管域名的 Clash / Mihomo、Surge / Shadowrocket 和 `hosts` 配置。
5. **自动调节策略与日志**：调整定时测速周期、防抖提速门槛、冷却期、劣化 RTT 阈值、外部 DNS Webhook 同步配置，以及查看完整切换与回滚审计记录。

### CLI 常用命令

部署脚本会自动将 `cli/cf-opt` 软链至 `~/.local/bin/cf-opt`：

```bash
# 查看两段优选状态与实时活跃连接
cf-opt status

# 立即执行测速（可选 all、eyeball 或 tunnel）
cf-opt scan all

# 手动锁定访客端优选 IP，或恢复自动择优
cf-opt use-eyeball 104.17.145.203
cf-opt use-eyeball auto

# 切换回源协议或手动锁定 Tunnel Edge 节点
cf-opt use-tunnel auto --protocol http2 --ip-version auto
cf-opt use-tunnel 198.41.200.33:7844,198.41.192.167:7844 --protocol http2

# 域名路由与服务发现管理
cf-opt routes list
cf-opt routes discover
cf-opt routes set app http://127.0.0.1:8080
cf-opt routes delete app.example.com

# 导出客户端直连与优选规则
cf-opt export clash
```

## 客户端提速接入

客户端开启代理工具时，访问 `*.example.com` 可能被代理转发至欧洲或远端节点，导致首字节延迟升高。建议将受管域名加入代理客户端的直连规则，并配合 NAS 内置优选 DNS（UDP `18053`）或静态 `hosts` 生效：

```yaml
rules:
  - DOMAIN,nas.example.com,DIRECT
  - DOMAIN,cf-opt.example.com,DIRECT
  - DOMAIN,ssh.example.com,DIRECT

# 局域网推荐：自动跟随 NAS 优选节点变化
dns:
  nameserver-policy:
    'nas.example.com': '192.168.1.100:18053'
    'cf-opt.example.com': '192.168.1.100:18053'
    'ssh.example.com': '192.168.1.100:18053'
```

## 通过 Cloudflare Tunnel 使用终端与 VS Code Remote-SSH

1. 在 Web 面板或 `config.yml` 中配置 `ssh.example.com -> ssh://127.0.0.1:22`。
2. 在本机安装 `cloudflared`（macOS 可执行 `brew install cloudflared`）。
3. 在本机 `~/.ssh/config` 中添加如下配置：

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

配置完成后，终端直接运行 `ssh nas-cf` 即可登录；在 VS Code 中安装 **Remote - SSH** 扩展并连接 `nas-cf` 即可远程开发。建议在 Cloudflare Zero Trust 控制台中为 `ssh.example.com` 开启免费邮箱 OTP（One-Time Password，一次性密码）访问策略以增强安全性。

## 常见问题

### 单域名能否把优选 IP 直接写入 Cloudflare 公网 DNS？

不能。Cloudflare 禁止同区 DNS 记录直接指向 Cloudflare 边缘 IP（触发 Error 1000），也不支持在同一域名内同时做子域 NS 委派与 Cloudflare for SaaS（触发 Error 1034 / 1406）。单域名场景下可通过本项目内置 DNS（`18053`）与客户端规则实现优选；若需陌生外网设备零配置生效，需准备第二个托管在 Cloudflare 的辅助域名作为 SaaS 回退源，并在外部 DNS 接入本项目的 `dns_sync` Webhook 接口。

### 国内家庭宽带下 QUIC 与 HTTP/2 如何选择？

部分家庭宽带运营商在晚高峰会对 UDP `7844` 端口的 QUIC 流量限速或丢包，表现为隧道连接掉线或网页 TTFB 明显飙升。可在 Web 面板或通过 `cf-opt use-tunnel auto --protocol http2` 切换为基于 TCP `7844` 的 HTTP/2 协议。

### 飞牛 fnOS 使用 VS Code Remote-SSH 提示 TCP 端口转发被禁止如何处理？

飞牛 fnOS 自带的 `/etc/ssh/sshd_config.d/trim_sshd.conf` 默认写入了 `AllowTcpForwarding no`，按 OpenSSH 首条匹配生效规则会覆盖主配置文件。在 NAS 上创建按字母序排在更前面的配置文件并重启 `ssh` 即可解决：

```bash
echo "AllowTcpForwarding yes" | sudo tee /etc/ssh/sshd_config.d/00-allow-vscode.conf
sudo sshd -t && sudo systemctl restart ssh
```

### Cloudflare Tunnel 能否通过“域名加任意端口”访问服务？

不能。Cloudflare 边缘仅监听固定 HTTP/HTTPS 端口，且 Tunnel 路由按主机名与路径匹配。对于集成在同一主端口下的子路径应用（如飞牛内置影视 `/v`），直接访问 `https://nas.example.com` 即可使用；对于独立监听端口的服务，请分别分配一级子域名（`*.example.com`，避免使用多级子域名以兼容免费 Universal SSL 证书）。

## 本地开发与测试

项目使用 Python 3 标准库内置的 `unittest` 框架，不依赖线上 Cloudflare 账号即可运行完整单元测试：

```bash
python3 -m unittest discover -s optimizer/tests -v
```
