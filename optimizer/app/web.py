import json
import platform
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional, Tuple
from urllib.parse import parse_qs, unquote, urlparse

import config
from engine import OptimizerEngine
from routes_mgr import normalize_hostname, probe_service

STATIC_ASSETS = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/styles.css": ("styles.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "application/javascript; charset=utf-8"),
}

BLOCKED_NODE_PROXY_PREFIXES = ("/api/hub", "/api/nodes", "/api/login", "/api/logout")


def _json_response(status: int, payload: Dict[str, Any]) -> Tuple[int, str, bytes]:
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    return status, "application/json; charset=utf-8", raw


def _parse_json_bytes(raw: bytes) -> Dict[str, Any]:
    if not raw:
        return {}
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("json body must be an object")
    return data


def build_local_dispatcher(
    store: config.StateStore,
    engine: OptimizerEngine,
    hub: Optional[Any] = None,
):
    def dispatch(
        method: str,
        path_with_query: str,
        raw_body: bytes = b"",
        actor: str = "",
    ) -> Tuple[int, str, bytes]:
        parsed = urlparse(path_with_query)
        path = parsed.path
        query = parse_qs(parsed.query)
        m = method.upper()

        if m == "GET":
            if path == "/api/status":
                engine.refresh_live_metrics()
                snap = store.snapshot()
                ds = snap.get("settings", {}).get("dns_sync", {})
                if ds.get("webhook_secret"):
                    ds["webhook_secret"] = "***"
                prot_hosts = (
                    engine.routes_mgr.get_protected_hosts()
                    if hasattr(engine.routes_mgr, "get_protected_hosts")
                    else getattr(engine.routes_mgr, "protected_hosts", ())
                )
                return _json_response(
                    200,
                    {
                        "ok": True,
                        "app_version": config.APP_VERSION,
                        "api_version": config.API_VERSION,
                        "hub_enabled": bool(hub and hub.is_enabled()),
                        "protected_hosts": sorted(prot_hosts),
                        "managed_hosts": engine.get_managed_hosts(),
                        "base_domain": getattr(engine.routes_mgr, "base_domain", config.BASE_DOMAIN),
                        "tunnel_name": getattr(engine.routes_mgr, "tunnel_name", config.TUNNEL_NAME),
                        "verify_host": getattr(engine.tunnel_mgr, "verify_host", config.VERIFY_HOST),
                        "lan_ip": config.LAN_IP,
                        "dns_port": config.DNS_PORT,
                        "runtime": config.RUNTIME_MODE,
                        "platform": platform.system(),
                        "desktop_mode": config.DESKTOP_MODE,
                        "state": snap,
                    },
                )

            if path.startswith("/api/ops/"):
                op_id = unquote(path[len("/api/ops/"):]).strip("/")
                if not op_id or "/" in op_id:
                    return _json_response(404, {"ok": False, "error": "operation not found"})
                op = engine.get_op(op_id)
                if op is None:
                    return _json_response(404, {"ok": False, "error": f"operation not found: {op_id}"})
                return _json_response(200, {"ok": True, **op})

            if path == "/api/routes":
                return _json_response(200, engine.list_routes())

            if path == "/api/services/discover":
                return _json_response(200, engine.discover_services())

            if path.startswith("/api/export/"):
                fmt = path.split("/")[-1]
                if fmt not in {"hosts", "clash", "surge"}:
                    return _json_response(404, {"ok": False, "error": "unknown export format"})
                txt = engine.export_client_config(fmt)
                return 200, "text/plain; charset=utf-8", txt.encode("utf-8")

            return _json_response(404, {"ok": False, "error": "not found"})

        if m == "POST":
            is_async = query.get("async", [""])[0].strip().lower() in {"1", "true", "yes"}
            try:
                body = _parse_json_bytes(raw_body)
            except Exception as exc:
                return _json_response(400, {"ok": False, "error": f"invalid json: {exc}"})

            if path == "/api/scan":
                target = str(body.get("target") or "all").lower()
                sync = bool(body.get("sync", False))
                allow_auto = bool(body.get("auto_switch", True))
                if target not in {"all", "eyeball", "tunnel"}:
                    return _json_response(400, {"ok": False, "error": "target must be all|eyeball|tunnel"})

                if sync:
                    res: Dict[str, Any] = {"ok": True}
                    if target in {"all", "tunnel"}:
                        res["tunnel"] = engine.scan_tunnel(allow_auto_switch=allow_auto)
                    if target in {"all", "eyeball"}:
                        res["eyeball"] = engine.scan_eyeball(allow_auto_switch=allow_auto)
                    return _json_response(200, res)

                def _bg() -> None:
                    if target in {"all", "tunnel"}:
                        engine.scan_tunnel(allow_auto_switch=allow_auto)
                    if target in {"all", "eyeball"}:
                        engine.scan_eyeball(allow_auto_switch=allow_auto)

                threading.Thread(target=_bg, daemon=True).start()
                return _json_response(202, {"ok": True, "started": target})

            if path == "/api/eyeball/select":
                res = engine.select_eyeball(
                    mode=str(body.get("mode") or "auto"),
                    ip=str(body.get("ip") or ""),
                )
                return _json_response(200 if res.get("ok") else 400, res)

            if path == "/api/tunnel/select":
                edges = body.get("edges")
                if isinstance(edges, str):
                    edges = [e.strip() for e in edges.split(",") if e.strip()]
                mode = str(body.get("mode") or "auto")
                edges_list = edges if isinstance(edges, list) else None
                protocol = body.get("protocol")
                ip_version = body.get("ip_version")
                verify_timeout = int(body.get("verify_timeout") or 15)

                if is_async:
                    pre = engine.precheck_select_tunnel(
                        mode=mode,
                        edges=edges_list,
                        protocol=protocol,
                        ip_version=ip_version,
                    )
                    if not pre.get("ok"):
                        return _json_response(400, pre)
                    op_id = engine.submit_async_op(
                        "tunnel/select",
                        lambda: engine.select_tunnel(
                            mode=mode,
                            edges=edges_list,
                            protocol=protocol,
                            ip_version=ip_version,
                            verify_timeout=verify_timeout,
                            actor=actor,
                        ),
                        delay_sec=0.2,
                        actor=actor,
                    )
                    return _json_response(202, {"ok": True, "async": True, "op_id": op_id})

                res = engine.select_tunnel(
                    mode=mode,
                    edges=edges_list,
                    protocol=protocol,
                    ip_version=ip_version,
                    verify_timeout=verify_timeout,
                    actor=actor,
                )
                return _json_response(200 if res.get("ok") else 400, res)

            if path == "/api/settings":
                res = engine.update_settings(body, actor=actor)
                return _json_response(200, res)

            if path == "/api/routes/probe":
                res = probe_service(str(body.get("service") or ""))
                return _json_response(200 if res.get("ok") else 400, res)

            if path == "/api/routes/upsert":
                hostname_raw = str(body.get("hostname") or "")
                service_raw = str(body.get("service") or "")
                orig_hostname = str(body.get("orig_hostname") or "")
                bind_dns = bool(body.get("bind_dns", True))
                overwrite_dns = bool(body.get("overwrite_dns", False))
                no_tls_verify = bool(body.get("no_tls_verify", False))
                http_host_header = str(body.get("http_host_header") or "")
                confirm_protected = bool(body.get("confirm_protected", False))
                verify_timeout = int(body.get("verify_timeout") or 15)

                if is_async:
                    pre = engine.precheck_upsert_route(
                        hostname_raw=hostname_raw,
                        service_raw=service_raw,
                        orig_hostname=orig_hostname,
                        no_tls_verify=no_tls_verify,
                        http_host_header=http_host_header,
                        confirm_protected=confirm_protected,
                    )
                    if not pre.get("ok"):
                        return _json_response(400, pre)
                    op_id = engine.submit_async_op(
                        "routes/upsert",
                        lambda: engine.upsert_route(
                            hostname_raw=hostname_raw,
                            service_raw=service_raw,
                            orig_hostname=orig_hostname,
                            bind_dns=bind_dns,
                            overwrite_dns=overwrite_dns,
                            no_tls_verify=no_tls_verify,
                            http_host_header=http_host_header,
                            confirm_protected=confirm_protected,
                            verify_timeout=verify_timeout,
                            actor=actor,
                        ),
                        delay_sec=0.2,
                        actor=actor,
                    )
                    return _json_response(202, {"ok": True, "async": True, "op_id": op_id})

                res = engine.upsert_route(
                    hostname_raw=hostname_raw,
                    service_raw=service_raw,
                    orig_hostname=orig_hostname,
                    bind_dns=bind_dns,
                    overwrite_dns=overwrite_dns,
                    no_tls_verify=no_tls_verify,
                    http_host_header=http_host_header,
                    confirm_protected=confirm_protected,
                    verify_timeout=verify_timeout,
                    actor=actor,
                )
                return _json_response(200 if res.get("ok") else 400, res)

            if path == "/api/routes/delete":
                hostname_raw = str(body.get("hostname") or "")
                confirm_protected = bool(body.get("confirm_protected", False))
                verify_timeout = int(body.get("verify_timeout") or 15)

                if is_async:
                    pre = engine.precheck_delete_route(
                        hostname_raw=hostname_raw,
                        confirm_protected=confirm_protected,
                    )
                    if not pre.get("ok"):
                        return _json_response(400, pre)
                    op_id = engine.submit_async_op(
                        "routes/delete",
                        lambda: engine.delete_route(
                            hostname_raw=hostname_raw,
                            confirm_protected=confirm_protected,
                            verify_timeout=verify_timeout,
                            actor=actor,
                        ),
                        delay_sec=0.2,
                        actor=actor,
                    )
                    return _json_response(202, {"ok": True, "async": True, "op_id": op_id})

                res = engine.delete_route(
                    hostname_raw=hostname_raw,
                    confirm_protected=confirm_protected,
                    verify_timeout=verify_timeout,
                    actor=actor,
                )
                return _json_response(200 if res.get("ok") else 400, res)

            return _json_response(404, {"ok": False, "error": "not found"})

        return _json_response(405, {"ok": False, "error": "method not allowed"})

    return dispatch


def create_server(
    port: int,
    auth: config.AuthManager,
    store: config.StateStore,
    engine: OptimizerEngine,
    web_dir: Optional[Path] = None,
    hub: Optional[Any] = None,
) -> ThreadingHTTPServer:
    assets_root = web_dir or config.WEB_DIR
    local_dispatch = build_local_dispatcher(store=store, engine=engine, hub=hub)
    if hub is not None and hasattr(hub, "set_local_dispatch"):
        hub.set_local_dispatch(local_dispatch)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            pass

        def _send_bytes(
            self,
            status: int,
            body: bytes,
            content_type: str,
            extra_headers: Dict[str, str] | None = None,
        ) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _send_json(
            self,
            status: int,
            payload: Dict[str, Any],
            extra_headers: Dict[str, str] | None = None,
        ) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self._send_bytes(status, raw, "application/json; charset=utf-8", extra_headers)

        def _read_raw_body(self) -> bytes:
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length <= 0:
                return b""
            if length > 1024 * 256:
                raise ValueError("body too large")
            return self.rfile.read(length)

        def _client_ip(self) -> str:
            cf_ip = (self.headers.get("CF-Connecting-IP") or "").strip()
            if cf_ip:
                return cf_ip.split(",")[0].strip()
            if self.client_address:
                return str(self.client_address[0])
            return ""

        def _is_https_request(self) -> bool:
            proto = (self.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower()
            return proto == "https"

        def _request_actor(self) -> str:
            if auth.has_hub_headers(self.headers):
                return (self.headers.get("X-CF-Hub-Actor") or "").strip() or "hub"
            return ""

        def _require_auth(self, raw_body: bytes = b"") -> bool:
            ok, err = auth.verify_request(self.command, self.path, raw_body, self.headers)
            if ok:
                return True
            if err == "clock_skew":
                self._send_json(
                    HTTPStatus.UNAUTHORIZED,
                    {"ok": False, "error": "clock_skew", "server_ts": int(time.time())},
                )
            elif err == "replay_detected":
                self._send_json(
                    HTTPStatus.UNAUTHORIZED,
                    {"ok": False, "error": "replay_detected"},
                )
            else:
                self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "unauthorized"})
            return False

        def _require_admin_auth(self) -> bool:
            if auth.has_hub_headers(self.headers):
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"ok": False, "error": "hub endpoints require admin login"},
                )
                return False
            return self._require_auth(raw_body=b"")

        def _check_cross_node_route_conflict(
            self,
            node_id: str,
            node: Dict[str, Any],
            subpath: str,
            raw_body: bytes,
        ) -> Optional[str]:
            if hub is None or subpath not in ("/api/routes/upsert", "/api/routes/delete"):
                return None
            try:
                body = _parse_json_bytes(raw_body)
            except Exception:
                return None

            candidates = []
            for key in ("hostname", "orig_hostname"):
                val = str(body.get(key) or "").strip()
                if val:
                    candidates.append(val)
            if not candidates:
                return None

            base_domain = hub.poller.get_node_base_domain(node_id)
            if not base_domain and node.get("public_url"):
                pub_host = (urlparse(str(node.get("public_url"))).hostname or "").lower().rstrip(".")
                if pub_host.count(".") >= 2:
                    base_domain = pub_host.split(".", 1)[1]

            for raw_host in candidates:
                norm = ""
                if base_domain:
                    try:
                        norm, _ = normalize_hostname(raw_host, base_domain)
                    except ValueError:
                        norm = raw_host.strip().lower().rstrip(".")
                else:
                    norm = raw_host.strip().lower().rstrip(".")
                conflict_node = hub.registry.is_other_node_mgmt_host(node_id, norm)
                if conflict_node:
                    return f"拒绝跨节点操作管理域名 {norm}（属于节点 {conflict_node}）"
            return None

        def _handle_node_proxy(self, method: str, path: str, query: str, raw_body: bytes) -> None:
            if hub is None:
                self._send_json(404, {"ok": False, "error": "hub is not initialized"})
                return

            rest = path[len("/api/nodes/"):]
            parts = rest.split("/", 1)
            if len(parts) < 2 or not parts[0] or not parts[1]:
                self._send_json(404, {"ok": False, "error": "invalid node proxy path"})
                return

            node_id = unquote(parts[0])
            subpath = "/" + parts[1].lstrip("/")
            if not subpath.startswith("/api/") or any(
                subpath == p or subpath.startswith(p + "/") for p in BLOCKED_NODE_PROXY_PREFIXES
            ):
                self._send_json(403, {"ok": False, "error": f"forbidden proxy subpath: {subpath}"})
                return

            node = hub.registry.get_node(node_id)
            if node is None:
                self._send_json(404, {"ok": False, "error": f"node not found: {node_id}"})
                return

            if method == "POST":
                conflict_msg = self._check_cross_node_route_conflict(node_id, node, subpath, raw_body)
                if conflict_msg:
                    self._send_json(403, {"ok": False, "error": conflict_msg})
                    return

            if node.get("mode") == "local":
                target_path = f"{subpath}?{query}" if query else subpath
                status, ctype, resp_bytes = local_dispatch(method, target_path, raw_body, "hub")
                self._send_bytes(status, resp_bytes, ctype)
                return

            status, ctype, resp_bytes = hub.proxy.forward(
                node=node,
                method=method,
                subpath=subpath,
                query=query,
                body_bytes=raw_body,
                actor="hub",
            )
            self._send_bytes(status, resp_bytes, ctype)

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path

            if path == "/healthz":
                self._send_json(200, {"ok": True})
                return

            if path in STATIC_ASSETS:
                fname, ctype = STATIC_ASSETS[path]
                fpath = assets_root / fname
                if not fpath.exists():
                    self._send_json(500, {"ok": False, "error": f"missing static asset: {fname}"})
                    return
                self._send_bytes(200, fpath.read_bytes(), ctype)
                return

            if path == "/api/auth/check":
                authed, _ = auth.verify_request("GET", self.path, b"", self.headers)
                self._send_json(
                    200,
                    {
                        "authenticated": authed,
                        "base_domain": config.BASE_DOMAIN,
                        "app_version": config.APP_VERSION,
                        "api_version": config.API_VERSION,
                        "hub_enabled": bool(hub and hub.is_enabled()),
                    },
                )
                return

            if path.startswith("/api/hub/"):
                if not self._require_admin_auth():
                    return
                if hub is None:
                    self._send_json(404, {"ok": False, "error": "hub is not initialized"})
                    return
                if path == "/api/hub/overview":
                    self._send_json(200, hub.get_overview())
                    return
                if path == "/api/hub/nodes":
                    self._send_json(200, {"ok": True, "nodes": hub.registry.list_nodes(include_secret=False)})
                    return
                self._send_json(404, {"ok": False, "error": "not found"})
                return

            if path.startswith("/api/nodes/"):
                if not self._require_admin_auth():
                    return
                self._handle_node_proxy("GET", path, parsed.query, b"")
                return

            if not self._require_auth(raw_body=b""):
                return

            status, ctype, resp_bytes = local_dispatch("GET", self.path, b"", self._request_actor())
            self._send_bytes(status, resp_bytes, ctype)

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path

            if path == "/api/login":
                client_ip = self._client_ip()
                allowed, retry_after = auth.check_login_allowed(client_ip)
                if not allowed:
                    self._send_json(
                        HTTPStatus.TOO_MANY_REQUESTS,
                        {
                            "ok": False,
                            "error": f"Too Many Requests: 登录失败次数过多，请 {retry_after} 秒后再试",
                            "retry_after": retry_after,
                        },
                        {"Retry-After": str(retry_after)},
                    )
                    return
                try:
                    raw_body = self._read_raw_body()
                    body = _parse_json_bytes(raw_body)
                except Exception as exc:
                    self._send_json(400, {"ok": False, "error": f"invalid json: {exc}"})
                    return
                pwd = str(body.get("password") or "")
                pwd_ok = auth.verify_password(pwd)
                auth.record_login_result(client_ip, ok=pwd_ok)
                if not pwd_ok:
                    self._send_json(401, {"ok": False, "error": "密码错误"})
                    return
                cookie_val = auth.issue_session_value()
                cookie_hdr = (
                    f"{auth.COOKIE_NAME}={cookie_val}; Path=/; HttpOnly; SameSite=Lax; "
                    f"Max-Age={auth.TTL_SECONDS}"
                )
                if self._is_https_request():
                    cookie_hdr += "; Secure"
                self._send_json(200, {"ok": True}, {"Set-Cookie": cookie_hdr})
                return

            if path == "/api/logout":
                cookie_hdr = f"{auth.COOKIE_NAME}=; Path=/; HttpOnly; Max-Age=0"
                if self._is_https_request():
                    cookie_hdr += "; Secure"
                self._send_json(
                    200,
                    {"ok": True},
                    {"Set-Cookie": cookie_hdr},
                )
                return

            if path == "/api/hub/heartbeat":
                if hub is None:
                    self._send_json(404, {"ok": False, "error": "hub is not initialized"})
                    return
                try:
                    raw_body = self._read_raw_body()
                except Exception as exc:
                    self._send_json(400, {"ok": False, "error": f"invalid body: {exc}"})
                    return
                try:
                    body = _parse_json_bytes(raw_body)
                except Exception as exc:
                    self._send_json(400, {"ok": False, "error": f"invalid json: {exc}"})
                    return
                node_id = str(body.get("node_id") or "").strip()
                if not node_id:
                    self._send_json(400, {"ok": False, "error": "missing node_id"})
                    return
                node = hub.registry.get_node(node_id)
                if node is None:
                    self._send_json(404, {"ok": False, "error": f"node not found: {node_id}"})
                    return
                node_secret = str(node.get("secret") or "")
                if not node_secret and node.get("mode") == "local":
                    node_secret = auth.hub_secret
                ok, err = auth.verify_hub_signature(
                    self.headers,
                    "POST",
                    self.path,
                    raw_body,
                    secret=node_secret,
                )
                if not ok:
                    self._send_json(401, {"ok": False, "error": err})
                    return
                if not node.get("enabled", True):
                    self._send_json(403, {"ok": False, "error": "node disabled"})
                    return
                res = hub.record_heartbeat(node_id, body)
                self._send_json(200, {"ok": True, **res})
                return

            if path.startswith("/api/hub/") or path.startswith("/api/nodes/"):
                if not self._require_admin_auth():
                    return
                try:
                    raw_body = self._read_raw_body()
                except Exception as exc:
                    self._send_json(400, {"ok": False, "error": f"invalid body: {exc}"})
                    return

                if path.startswith("/api/nodes/"):
                    self._handle_node_proxy("POST", path, parsed.query, raw_body)
                    return

                if hub is None:
                    self._send_json(404, {"ok": False, "error": "hub is not initialized"})
                    return

                try:
                    body = _parse_json_bytes(raw_body)
                except Exception as exc:
                    self._send_json(400, {"ok": False, "error": f"invalid json: {exc}"})
                    return

                if path == "/api/hub/nodes/upsert":
                    try:
                        node = hub.upsert_node(body)
                    except ValueError as exc:
                        self._send_json(400, {"ok": False, "error": str(exc)})
                        return
                    threading.Thread(
                        target=lambda: hub.poller.probe_node(node["id"]),
                        daemon=True,
                    ).start()
                    self._send_json(200, {"ok": True, "node": node})
                    return

                if path == "/api/hub/nodes/delete":
                    node_id = str(body.get("id") or "").strip()
                    if not node_id:
                        self._send_json(400, {"ok": False, "error": "missing node id"})
                        return
                    if not hub.delete_node(node_id):
                        self._send_json(404, {"ok": False, "error": f"node not found: {node_id}"})
                        return
                    self._send_json(200, {"ok": True, "id": node_id})
                    return

                if path == "/api/hub/nodes/test":
                    try:
                        res = hub.test_node(body)
                    except ValueError as exc:
                        self._send_json(400, {"ok": False, "error": str(exc)})
                        return
                    self._send_json(200, res)
                    return

                if path == "/api/hub/scan_all":
                    target = str(body.get("target") or "all").lower()
                    auto_switch = bool(body.get("auto_switch", True))
                    try:
                        res = hub.scan_all(target=target, auto_switch=auto_switch, actor="hub")
                    except ValueError as exc:
                        self._send_json(400, {"ok": False, "error": str(exc)})
                        return
                    self._send_json(200, res)
                    return

                self._send_json(404, {"ok": False, "error": "not found"})
                return

            if auth.has_hub_headers(self.headers):
                try:
                    raw_body = self._read_raw_body()
                except Exception as exc:
                    self._send_json(400, {"ok": False, "error": f"invalid body: {exc}"})
                    return
                if not self._require_auth(raw_body=raw_body):
                    return
            else:
                if not self._require_auth(raw_body=b""):
                    return
                try:
                    raw_body = self._read_raw_body()
                except Exception as exc:
                    self._send_json(400, {"ok": False, "error": f"invalid body: {exc}"})
                    return

            status, ctype, resp_bytes = local_dispatch("POST", self.path, raw_body, self._request_actor())
            self._send_bytes(status, resp_bytes, ctype)

    return ThreadingHTTPServer(("0.0.0.0", port), Handler)
