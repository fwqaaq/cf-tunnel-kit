# API 契约、CLI 参数与配置文件参考

本文档提供 `cf-optimizer` 的 REST API（Representational State Transfer Application Programming Interface，表述性状态转移应用程序编程接口）规范、`cf-opt` 命令行用法以及配置文件格式定义。

## 鉴权机制

除以下只读探活与静态资源路径外，所有 `/api/*` 接口均强制校验身份，未通过时返回 `HTTP 401`：

- 免鉴权路径：`GET /healthz`、`GET /`、`GET /index.html`、`GET /styles.css`、`GET /app.js`、`GET /api/auth/check`、`POST /api/login`、`POST /api/logout`。
- Web 浏览器鉴权：调用 `POST /api/login`（请求体 `{"password": "<CF_OPT_PASSWORD>"}`）获取 HMAC-SHA256 签名的 `HttpOnly` Cookie（`cf_opt_session`，有效期 7 天）。
- CLI 与自动化鉴权：在请求头携带 `Authorization: Bearer <CF_OPT_TOKEN>`。

## REST API 端点清单

### 状态、测速与优选控制

| 方法与路径 | 说明 | 请求体示例 |
| --- | --- | --- |
| `GET /api/status` | 获取两段当前生效节点、实时 Prometheus 指标、调度策略与审计日志 | 无 |
| `POST /api/scan` | 触发测速（`sync: true` 同步等待，`false` 后台执行） | `{"target": "all", "sync": true, "auto_switch": true}` |
| `POST /api/eyeball/select` | 手动锁定访客端优选 IP（自动做 `HTTP 200` 验活）或恢复自动 | `{"mode": "manual", "ip": "104.17.145.203"}` 或 `{"mode": "auto"}` |
| `POST /api/tunnel/select` | 切换回源模式、Edge 节点、协议或 IP 栈（含 15 s 失败自动回滚） | `{"mode": "auto", "protocol": "http2", "ip_version": "auto"}` |
| `POST /api/settings` | 更新自动测速周期、防抖门槛、冷却期与 Webhook 配置 | `{"tunnel_improve_threshold_ms": 15, "tunnel_cooldown_min": 30}` |
| `GET /api/export/{fmt}` | 导出客户端配置，`fmt` 支持 `clash`、`surge` 和 `hosts` | 无 |

### 域名路由管理与服务发现

| 方法与路径 | 说明 | 请求体示例 |
| --- | --- | --- |
| `GET /api/routes` | 读取当前 `/etc/cloudflared/config.yml` 解析结果、保护标记与原文 | 无 |
| `GET /api/services/discover` | 实时扫描 Docker 容器与 `/proc/net/tcp*` 宿主机监听端口并分级 | 无 |
| `POST /api/routes/probe` | 探测本地或内网目标服务的 TCP 延迟与 HTTP 状态码 | `{"service": "http://127.0.0.1:8080"}` |
| `POST /api/routes/upsert` | 新增或编辑路由（校验语法、可选绑 DNS、兼容同步 `config_src=cloudflare` 云端配置、重启验活与自动回滚） | `{"hostname": "app", "service": "http://127.0.0.1:8080", "bind_dns": true, "overwrite_dns": false, "no_tls_verify": false}` |
| `POST /api/routes/delete` | 移除指定路由并安全重载 `cloudflared`（受保护路由需传 `confirm_protected: true`，云端受管隧道同步清理） | `{"hostname": "app.example.com", "confirm_protected": false}` |

## `cf-opt` CLI 命令参考

`cf-opt` 支持通过环境变量覆盖连接地址与凭据文件，且已内置打包到 `cf-optimizer` 容器 `/usr/local/bin/cf-opt`（宿主机无二进制时可直接执行 `docker exec cf-optimizer cf-opt ...`）：

- `CF_OPT_URL`：默认 `http://127.0.0.1:18099`。
- `CF_OPT_AUTH_FILE`：宿主机默认自动定位同级目录 `optimizer/state/auth.env`，容器内默认 `/data/auth.env`。
- `CF_OPT_TOKEN`：直接指定 Bearer Token（优先级高于文件）。

常用子命令（Windows 下使用 `cf-opt.cmd`）：

```bash
cf-opt status
cf-opt scan [all|eyeball|tunnel] [--no-switch]
cf-opt use-eyeball <IP|auto>
cf-opt use-tunnel <EP1,EP2|auto|cf-default> [--protocol auto|quic|http2] [--ip-version auto|4|6]
cf-opt export [clash|surge|hosts]
cf-opt routes list
cf-opt routes discover [--all]
cf-opt routes set <hostname> <service> [--no-dns] [--overwrite-dns] [--no-tls-verify] [--host-header HOST] [--yes]
cf-opt routes delete <hostname> [--yes]
```

## 核心配置文件规范

### `config/config.yml`

由 Go 版 `internal/routes` 维护，写入前强制经 `cloudflared tunnel --config <tmp> ingress validate` 校验，末尾固定保留 `http_status:404` 兜底规则：

```yaml
tunnel: 00000000-0000-0000-0000-000000000000
credentials-file: /etc/cloudflared/00000000-0000-0000-0000-000000000000.json

ingress:
  - hostname: nas.example.com
    service: http://127.0.0.1:5666
  - hostname: tls-app.example.com
    service: https://127.0.0.1:8443
    originRequest:
      noTLSVerify: true
      httpHostHeader: internal.local
  - hostname: ssh.example.com
    service: ssh://127.0.0.1:22
  - service: http_status:404
```

### `config/edge.env`

由 Go 版 `internal/tunnel` 原子更新并由 `docker/entrypoint-cloudflared.sh` 读取：

```sh
CF_PROTOCOL=http2
CF_EDGE_IP_VERSION=auto
CF_EDGES=[2606:4700:a0::1]:7844,[2606:4700:a0::3]:7844,[2606:4700:a8::6]:7844,[2606:4700:a8::5]:7844
```

### 外部 DNS Webhook 回调载荷（预留 SaaS 扩展）

当 `settings.dns_sync.enabled` 为 `true` 时，访客端优选 IP 切换后会向 `webhook_url` 发送 `POST` 请求（若配置密钥则附带请求头 `X-Webhook-Secret`）：

```json
{
  "event": "eyeball_ip_updated",
  "hosts": ["nas.example.com", "cf-opt.example.com", "ssh.example.com"],
  "ip": "104.17.145.203",
  "colo": "SJC",
  "speed_mbps": 34.92,
  "ttfb_ms": 761.7,
  "ts": 1795890000
}
```
