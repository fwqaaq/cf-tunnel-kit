# 高频排障与避坑手册

本文档汇总国内家庭宽带、飞牛 fnOS 与 Cloudflare Tunnel 联动时最常见的故障根因及处理方案。

## 1. 访客端延迟高或绕路欧洲机房

**现象**：客户端访问 `https://nas.example.com` 时 `TTFB` 超过 1.5 s，响应头 `cf-ray` 尾缀为 `AMS`、`FRA` 或 `CDG` 等欧洲机房；或者直连默认 Anycast IP 时出现 6 s 超时。

**排查与解决**：

1. 检查是否开启了代理客户端（Clash / Mihomo / Surge）且全局或规则把目标域名转发到了欧洲代理节点。
2. 在 Web 面板运行 `CloudflareST` 测速，确认已选出经 `HTTP 200` 验活且带宽稳定的优选 IP（例如命中 `SJC`、`HKG`、`NRT` 或 `SIN`）。
3. 将面板“一键客户端接入”导出的 `DIRECT` 规则与 `nameserver-policy`（指向 `<NAS_LAN_IP>:18053`）或 `hosts` 写入客户端配置。

## 2. 家庭宽带回源 QUIC 丢包或 IPv6 绕路欧洲

**现象**：`cfst` 对优选 IP 测速可达 30 MB/s 以上，但通过 Tunnel 访问内网页面时 TTFB 仍高达数秒、SSH 频繁超时，或 `cf-opt status` 显示活跃连接少于 `4/4` / 落点在 `fra`、`ams` 等欧洲机房。

**排查与解决**：

1. **电信 / 联通晚高峰对 UDP `7844` 限速丢包**：切换回源协议为 TCP `7844` 的 HTTP/2：
   ```bash
   cf-opt use-tunnel auto --protocol http2 --ip-version auto
   ```
2. **移动宽带 IPv6 绕路欧洲（如 `fra`）导致高延迟与 SSH 超时**：部分移动宽带下 `2606:4700:*` IPv6 Anycast 会绕行欧洲，TCP 测速看似接近但实际 QUIC / HTTP/2 吞吐与 SSH 抖动极大；锁定美西 IPv4 节点即可显著改善：
   ```bash
   cf-opt use-tunnel auto --protocol quic --ip-version 4
   ```
3. 通过 `docker logs --tail 20 cloudflared` 确认连接均按预期协议与机房注册成功。

## 3. 单域名 Cloudflare for SaaS 报 Error 1000 / 1034 / 1406

**原因**：

- Cloudflare 禁止在同区 DNS 中把记录直接指向 Cloudflare 边缘 IP（触发 Error 1000）。
- Cloudflare 禁止在同一域名下既做子域 NS 委派又给自己开通 SaaS 自定义主机名（触发 Error 1034 / 1406 或路由死循环）。
- 若主域名承载了 Cloudflare Workers 或 Email Routing，切勿将根域名的权威 NS 迁离 Cloudflare。

**正确做法**：

- **单域名方案**：保持主域名留在 Cloudflare 橙云兜底，使用本项目内置 DNS（`:18053`）和客户端规则下发优选 IP。
- **双域名公网全端优选方案**：准备第二个托管在 Cloudflare 的辅助域名作为 SaaS 回退源，将访问域名（或其子域 NS 委派）托管在阿里云 DNS、DNSPod 或华为云 DNS，再接入 `cf-optimizer` 的 `dns_sync` 回调自动刷新记录。

## 4. VS Code Remote-SSH 卡在端口转发或报 `administratively prohibited`

**现象**：终端 `ssh nas-cf` 可以登录，但 VS Code Remote-SSH 报错 `channel open failed: administratively prohibited` 或一直卡在 `Waiting for port forwarding to be ready`。

**原因**：飞牛 fnOS 等系统在 `/etc/ssh/sshd_config.d/trim_sshd.conf` 中设置了 `AllowTcpForwarding no`。由于 `/etc/ssh/sshd_config` 在文件头部先执行 `Include /etc/ssh/sshd_config.d/*.conf`，按 OpenSSH 首条匹配生效原则，该配置会覆盖主文件后方的 `AllowTcpForwarding yes`。

**解决**：

1. 在目标 NAS 上新增字母序排在 `trim_sshd.conf` 之前的配置并重启 `ssh`（`KillMode=process` 不会断开当前 SSH 会话）：
   ```bash
   echo "AllowTcpForwarding yes" | sudo tee /etc/ssh/sshd_config.d/00-allow-vscode.conf
   sudo sshd -t && sudo systemctl restart ssh
   sudo sshd -T | grep allowtcpforwarding
   ```
2. 清理 NAS 上残留的旧远程服务进程并重连：
   ```bash
   pkill -f '\.vscode-server' || true
   ```
3. 在本机 VS Code 中执行 `Remote-SSH: Kill Local Connection Server For Host` 后重新连接。

## 5. `CloudflareST` 测速超时或产出假优选 IP（403）

**原因**：

- 默认 `-n 200 -t 4 -dn 10 -dt 10 -sl 2` 扫描全网 5,955 个网段并等待 10 个高速 IP 时，总耗时可能超过 100 s。
- 部分 Cloudflare 企业专用 Anycast IP（如 `104.16.132.229`）对第三方域名会直接返回 `HTTP 403`。

**本项目内置对策**：

- `eyeball_scanner.py` 默认使用 `-n 500 -t 2 -dn 6 -dt 5 -sl 0` 与官方 25 MB 端点 `https://speed.cloudflare.com/__down?bytes=25000000`，通常在 35 s~45 s 内稳定完成。
- 所有候选 IP 必须通过真实目标域名的 `curl --resolve <VERIFY_HOST>:443:<IP>` 验证并返回 `HTTP 200` 后，才会被标记为可用节点。

## 6. Docker Hub 拉取官方镜像卡顿或失败

**现象**：在家庭宽带上执行 `docker pull cloudflare/cloudflared:latest` 时镜像层长时间卡在 `Waiting` 或加速源返回 `401`。

**对策**：本项目不从 Docker Hub 拉取 `cloudflare/cloudflared`，而是通过 `./scripts/fetch-binaries.sh` 从 GitHub Releases 直连下载官方静态二进制，并基于本地缓存的 `debian:12` 构建 `cloudflared:local` 与 `cf-optimizer:local`。

## 7. 删除路由后 Cloudflare DNS 里仍有 CNAME 记录

**说明**：`cloudflared tunnel login` 签发的 `cert.pem` 仅具备创建和覆盖 CNAME 的权限，不具备删除 DNS 记录的权限。在 Web 面板或 CLI 中删除路由后，`config.yml` 会立即移除该规则并重载容器，外部访问会立刻返回 `404`（不会继续暴露内网服务）。如需彻底清理残留 CNAME，可稍后在 Cloudflare DNS 控制台手动删除。

## 8. macOS / Windows 跨平台部署常见坑位

- **macOS 提示“无法验证开发者”或二进制被拦截**：`scripts/install.py` 会自动对下载的 `cloudflared` 与 `cfst` 执行 `xattr -cr`；如手动下载，请执行 `xattr -cr build/ optimizer/bin/` 解除 Gatekeeper 隔离。
- **Windows PowerShell 中 `curl` 报错参数不识别**：PowerShell 中的 `curl` 默认是 `Invoke-WebRequest` 的别名。后端代码在 Windows 下会自动显式调用 `C:\Windows\System32\curl.exe`；你在终端手动测试接口时也请改用 `curl.exe` 或 `Invoke-RestMethod`。
- **macOS / Windows 使用 Docker Desktop 无法访问宿主机端口**：Docker Desktop 运行在虚拟机中，`127.0.0.1` 仅指向容器自身，请改用 `docker compose -f docker-compose.desktop.yml up -d`，并将路由目标地址写成 `http://host.docker.internal:<端口>`（或直接改用免 Docker 的原生模式 `--mode native`）。
- **Windows 防火墙拦截局域网访问 `:18099` 或 `:18053`**：若需要从局域网其他设备访问控制面板或内置 DNS，请在 Windows Defender 防火墙放行 TCP `18099` 与 UDP `18053` 入站规则，或直接通过公网域名 `https://cf-opt.example.com` 访问。

## 9. 受限 Docker 宿主机（Android chroot / 无 Python / 无 iptables）与存量云端隧道避坑

- **宿主机 `dockerd` 禁用 `iptables` 导致 `docker build` 超时**：在 `.deploy.<目标>.env` 中设置 `DOCKER_BUILD_NETWORK=host` 或在执行 `scripts/init-tunnel.sh` 前导出 `DOCKER_BUILD_NETWORK=host`，同时若本地已有可用基础镜像（如 `debian-test:latest`），先执行 `docker tag <本地镜像> debian:12` 跳过公网拉取卡死。
- **宿主机未安装 `python3`**：脚本 `fetch-binaries.sh`、`init-tunnel.sh` 与 `deploy-nas.sh` 已内置无 Python 回退，日常运维请使用容器内置命令 `docker exec cf-optimizer cf-opt <子命令>`。
- **在 Cloudflare Dashboard 创建的存量隧道（`config_src=cloudflare`）修改本地 `config.yml` 不生效**：`cloudflared` 会优先拉取 Zero Trust 控制台云端配置并忽略本地 `ingress`。确保 `config/cert.pem` 存在（若缺失可先运行 `tunnel login` 授权），`routes_mgr.py` 在保存或删除路由时会自动检测 `config_src` 并同步更新 Cloudflare 云端配置。
- **Android chroot / `crun-nocg` 容器重启卡顿与息屏休眠**：容器无 cgroup 时 `docker restart` 可能因等待优雅停机而阻塞，后端 `docker_api.py` 已采用 `stop` 超时后自动 `kill` + `start` 回退；若宿主机为 Android 设备，息屏进入 Doze / Wi-Fi 省电会导致局域网延迟剧烈抖动，长期作服务器建议接电源并开启防休眠，同时排查 Magisk `/data/adb/service.d/` 下是否遗留旧 `cloudflared` 自启脚本避免抢占连接。
- **本地终端开启代理导致 `cloudflared access ssh` 握手超时**：在 `~/.ssh/config` 中为目标主机显式剥离代理环境变量：
  ```sshconfig
  ProxyCommand env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY /opt/homebrew/bin/cloudflared access ssh --hostname %h
  ```
