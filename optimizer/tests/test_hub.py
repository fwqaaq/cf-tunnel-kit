import http.server
import importlib.machinery
import importlib.util
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent.parent / "app"
WEB_DIR = Path(__file__).resolve().parent.parent / "web"
CLI_PATH = Path(__file__).resolve().parent.parent.parent / "cli" / "cf-opt"
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

import config  # noqa: E402
from engine import OptimizerEngine  # noqa: E402
from hub import HubManager, HubProxyClient, NodeRegistry  # noqa: E402
from routes_mgr import RoutesManager  # noqa: E402
from tunnel_mgr import TunnelManager  # noqa: E402
from web import create_server  # noqa: E402

SCRIPTS_DIR = Path(__file__).resolve().parent.parent.parent / "scripts"
if not SCRIPTS_DIR.exists():
    SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
import install as installer  # noqa: E402


class _FakeDocker:
    def __init__(self):
        self.restarts = 0

    def restart_container(self, name, timeout=5):
        self.restarts += 1
        return True, "restarted"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _make_engine(
    root: Path,
    base_domain: str,
    tunnel_name: str,
    protected_hosts=None,
    hub_url=None,
    node_id=None,
    hub_secret=None,
) -> tuple[config.StateStore, OptimizerEngine]:
    cfg_dir = root / "cfg"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    (cfg_dir / "config.yml").write_text(
        f"tunnel: tid-1\ncredentials-file: /etc/cloudflared/tid-1.json\ningress:\n"
        f"  - hostname: app.{base_domain}\n    service: http://127.0.0.1:8080\n"
        f"  - service: http_status:404\n",
        encoding="utf-8",
    )
    store = config.StateStore(root / "state.json")
    docker = _FakeDocker()
    tmgr = TunnelManager(
        config_dir=cfg_dir,
        container_name="cloudflared",
        metrics_url="http://127.0.0.1:20241/metrics",
        verify_host=f"app.{base_domain}",
        controller=docker,
        metrics_reader=lambda _u: {
            "reachable": True,
            "ha_connections": 4,
            "avg_smoothed_rtt_ms": 42.5,
            "protocol_detected": "quic",
            "locations": [{"location": "sin01"}],
        },
        http_prober=lambda _h, _ip: (True, 200),
    )
    rmgr = RoutesManager(
        config_dir=cfg_dir,
        base_domain=base_domain,
        tunnel_name=tunnel_name,
        protected_hosts=protected_hosts or (f"cf-opt.{base_domain}",),
        controller=docker,
        metrics_reader=lambda _u: {"reachable": True, "ha_connections": 4},
        validator=lambda _b, _p: (True, "ok"),
        dns_router=lambda _b, _c, _t, _h, _ov: (True, "CNAME ok"),
        remote_syncer=lambda _cert, _c: (True, "synced"),
    )
    eng = OptimizerEngine(
        store=store,
        tunnel_mgr=tmgr,
        routes_mgr=rmgr,
        hub_url=hub_url,
        node_id=node_id,
        hub_secret=hub_secret,
    )
    return store, eng


class HubUnitTests(unittest.TestCase):
    def setUp(self) -> None:
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _http_call(
        self,
        port: int,
        method: str,
        path: str,
        body=None,
        headers=None,
        timeout: float = 10.0,
    ):
        hdrs = {"Connection": "close"}
        if headers:
            hdrs.update(headers)
        data = None
        if body is not None:
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}{path}",
            data=data,
            headers=hdrs,
            method=method,
        )
        try:
            with self._opener.open(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                return resp.status, json.loads(raw)
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            return exc.code, json.loads(raw)

    def test_node_registry_atomic_chmod_sanitize_and_mgmt_hosts(self):
        with tempfile.TemporaryDirectory() as td:
            nodes_path = Path(td) / "nodes.json"
            reg = NodeRegistry(nodes_path=nodes_path)

            n1 = reg.upsert_node(
                {
                    "id": "local",
                    "name": "Oracle Hub",
                    "mode": "local",
                    "public_url": "https://cf-opt-oracle.example.com",
                    "management_hosts": ["ssh-oracle.example.com"],
                }
            )
            self.assertEqual(n1["id"], "local")
            self.assertFalse(n1["has_secret"])
            self.assertNotIn("secret", n1)

            n2 = reg.upsert_node(
                {
                    "id": "nas",
                    "name": "Home NAS",
                    "mode": "remote",
                    "public_url": "https://cf-opt.example.com/",
                    "secret": "sec-nas-123",
                    "cf_access_client_id": "cid-1",
                    "cf_access_client_secret": "csec-1",
                    "management_hosts": ["ssh.example.com"],
                }
            )
            self.assertTrue(n2["has_secret"])
            self.assertTrue(n2["has_cf_access"])
            self.assertNotIn("secret", n2)
            self.assertNotIn("cf_access_client_secret", n2)
            self.assertEqual(n2["public_url"], "https://cf-opt.example.com")

            if not config.IS_WINDOWS:
                mode = stat.S_IMODE(os.stat(nodes_path).st_mode)
                self.assertEqual(mode, 0o600)

            # Updating without secret preserves existing secret
            n2_upd = reg.upsert_node(
                {
                    "id": "nas",
                    "name": "Home NAS v2",
                    "mode": "remote",
                    "public_url": "https://cf-opt.example.com",
                }
            )
            self.assertTrue(n2_upd["has_secret"])
            self.assertEqual(reg.get_node("nas")["secret"], "sec-nas-123")

            # Reload from disk
            reg2 = NodeRegistry(nodes_path=nodes_path)
            sanitized = reg2.list_nodes(include_secret=False)
            self.assertEqual(len(sanitized), 2)
            for item in sanitized:
                self.assertNotIn("secret", item)
                self.assertNotIn("cf_access_client_secret", item)

            # Management domain conflict check
            self.assertEqual(reg2.is_other_node_mgmt_host("nas", "cf-opt-oracle.example.com"), "local")
            self.assertEqual(reg2.is_other_node_mgmt_host("nas", "ssh-oracle.example.com"), "local")
            self.assertIsNone(reg2.is_other_node_mgmt_host("nas", "cf-opt.example.com"))
            self.assertIsNone(reg2.is_other_node_mgmt_host("nas", "app.example.com"))

            self.assertTrue(reg2.delete_node("nas"))
            self.assertFalse(reg2.delete_node("nas"))

    def test_gateway_error_wrapping_530(self):
        class _Gateway530Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = b"<html><body>Error 530 Origin DNS Error</body></html>"
                self.send_response(530)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, fmt, *args):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Gateway530Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            proxy = HubProxyClient()
            status, ct, raw = proxy.forward(
                node={
                    "id": "broken",
                    "public_url": f"http://127.0.0.1:{srv.server_address[1]}",
                    "secret": "s1",
                },
                method="GET",
                subpath="/api/status",
            )
            self.assertEqual(status, 530)
            self.assertIn("application/json", ct)
            payload = json.loads(raw.decode("utf-8"))
            self.assertFalse(payload["ok"])
            self.assertTrue(payload["gateway_error"])
            self.assertEqual(payload["http_status"], 530)
            self.assertIn("530", payload["error"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_hub_e2e_proxy_overview_offline_isolation_and_preemption_guard(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            agent_secret = "agent-hmac-secret-999"
            hub_secret = "hub-hmac-secret-111"

            # 1. Start remote Agent server
            agent_store, agent_eng = _make_engine(
                root / "agent",
                base_domain="remote.example.com",
                tunnel_name="nas-tunnel",
                protected_hosts=("cf-opt.remote.example.com",),
            )
            agent_auth = config.AuthManager(
                password="apw",
                token="atok",
                cookie_secret="acsec",
                hub_secret=agent_secret,
            )
            agent_srv = create_server(0, agent_auth, agent_store, agent_eng, web_dir=WEB_DIR)
            agent_port = agent_srv.server_address[1]
            threading.Thread(target=agent_srv.serve_forever, daemon=True).start()

            # 2. Start Hub server
            hub_store, hub_eng = _make_engine(
                root / "hub",
                base_domain="hub.example.com",
                tunnel_name="oracle-tunnel",
                protected_hosts=("cf-opt-oracle.hub.example.com",),
            )
            hub_auth = config.AuthManager(
                password="hpw",
                token="htok",
                cookie_secret="hcsec",
                hub_secret=hub_secret,
            )
            hub = HubManager(nodes_path=root / "nodes.json", enabled=True)
            hub_srv = create_server(0, hub_auth, hub_store, hub_eng, web_dir=WEB_DIR, hub=hub)
            hub_port = hub_srv.server_address[1]
            threading.Thread(target=hub_srv.serve_forever, daemon=True).start()

            unused_port = _free_port()
            admin_hdr = {"Authorization": "Bearer htok"}

            try:
                # Upsert local, remote, bad_secret, and offline nodes via API
                for spec in (
                    {
                        "id": "oracle",
                        "name": "Oracle Hub",
                        "mode": "local",
                        "public_url": "https://cf-opt-oracle.hub.example.com",
                        "management_hosts": ["ssh-oracle.hub.example.com"],
                    },
                    {
                        "id": "nas",
                        "name": "Home NAS",
                        "mode": "remote",
                        "public_url": f"http://127.0.0.1:{agent_port}",
                        "secret": agent_secret,
                        "management_hosts": ["cf-opt.remote.example.com", "ssh-nas.remote.example.com"],
                    },
                    {
                        "id": "badauth",
                        "name": "Bad Secret Node",
                        "mode": "remote",
                        "public_url": f"http://127.0.0.1:{agent_port}",
                        "secret": "wrong-secret",
                    },
                    {
                        "id": "offline1",
                        "name": "Offline Win",
                        "mode": "remote",
                        "public_url": f"http://127.0.0.1:{unused_port}",
                        "secret": "irrelevant",
                    },
                ):
                    st, body = self._http_call(
                        hub_port, "POST", "/api/hub/nodes/upsert", body=spec, headers=admin_hdr
                    )
                    self.assertEqual(st, 200)
                    self.assertTrue(body["ok"])

                # GET /api/hub/nodes masks secrets
                st_nodes, res_nodes = self._http_call(
                    hub_port, "GET", "/api/hub/nodes", headers=admin_hdr
                )
                self.assertEqual(st_nodes, 200)
                self.assertEqual(len(res_nodes["nodes"]), 4)
                raw_nodes_json = json.dumps(res_nodes)
                self.assertNotIn(agent_secret, raw_nodes_json)
                self.assertNotIn("wrong-secret", raw_nodes_json)

                # Poll once synchronously for deterministic overview check
                hub.poller.poll_once(force=True)
                t0 = time.monotonic()
                st_ov, res_ov = self._http_call(
                    hub_port, "GET", "/api/hub/overview", headers=admin_hdr
                )
                self.assertLess(time.monotonic() - t0, 1.0)
                self.assertEqual(st_ov, 200)
                self.assertEqual(res_ov["counts"]["total"], 4)
                self.assertEqual(res_ov["counts"]["online"], 2)
                self.assertEqual(res_ov["counts"]["offline"], 2)

                by_id = {n["id"]: n for n in res_ov["nodes"]}
                self.assertTrue(by_id["oracle"]["online"])
                self.assertEqual(by_id["oracle"]["health"], "healthy")
                self.assertTrue(by_id["nas"]["online"])
                self.assertEqual(by_id["nas"]["health"], "healthy")
                self.assertEqual(by_id["nas"]["summary"]["base_domain"], "remote.example.com")
                self.assertFalse(by_id["badauth"]["online"])
                self.assertEqual(by_id["badauth"]["health"], "auth_error")
                self.assertFalse(by_id["offline1"]["online"])
                self.assertEqual(by_id["offline1"]["health"], "offline")

                # Offline backoff: immediate poll_once(force=False) skips offline1 (remains at failures=1)
                with hub.poller._lock:
                    fail_before = hub.poller._cache["offline1"]["consecutive_failures"]
                hub.poller.poll_once(force=False)
                with hub.poller._lock:
                    fail_after = hub.poller._cache["offline1"]["consecutive_failures"]
                self.assertEqual(fail_before, fail_after)

                # Local proxy (in-process)
                st_loc, res_loc = self._http_call(
                    hub_port, "GET", "/api/nodes/oracle/api/status", headers=admin_hdr
                )
                self.assertEqual(st_loc, 200)
                self.assertEqual(res_loc["base_domain"], "hub.example.com")
                self.assertTrue(res_loc["hub_enabled"])

                # Remote proxy GET
                st_rem, res_rem = self._http_call(
                    hub_port, "GET", "/api/nodes/nas/api/status", headers=admin_hdr
                )
                self.assertEqual(st_rem, 200)
                self.assertEqual(res_rem["base_domain"], "remote.example.com")

                # Remote proxy POST async + op polling + actor audit
                st_sel, res_sel = self._http_call(
                    hub_port,
                    "POST",
                    "/api/nodes/nas/api/tunnel/select?async=1",
                    body={"mode": "manual", "edges": ["198.41.200.33:7844"], "verify_timeout": 1},
                    headers=admin_hdr,
                )
                self.assertEqual(st_sel, 202)
                op_id = res_sel["op_id"]
                op_res = None
                for _ in range(40):
                    st_op, body_op = self._http_call(
                        hub_port, "GET", f"/api/nodes/nas/api/ops/{op_id}", headers=admin_hdr
                    )
                    self.assertEqual(st_op, 200)
                    if body_op["status"] != "running":
                        op_res = body_op
                        break
                    time.sleep(0.05)
                self.assertIsNotNone(op_res)
                self.assertEqual(op_res["status"], "done")
                self.assertTrue(op_res["result"]["ok"])
                self.assertTrue(
                    any(h.get("actor") == "hub" for h in agent_store.snapshot().get("history", []))
                )

                # Cross-node management domain preemption guard (403)
                st_guard1, res_guard1 = self._http_call(
                    hub_port,
                    "POST",
                    "/api/nodes/nas/api/routes/upsert",
                    body={"hostname": "cf-opt-oracle.hub.example.com", "service": "http://127.0.0.1:9000"},
                    headers=admin_hdr,
                )
                self.assertEqual(st_guard1, 403)
                self.assertIn("oracle", res_guard1["error"])

                st_guard2, res_guard2 = self._http_call(
                    hub_port,
                    "POST",
                    "/api/nodes/oracle/api/routes/upsert",
                    body={"hostname": "ssh-nas.remote.example.com", "service": "ssh://127.0.0.1:22"},
                    headers=admin_hdr,
                )
                self.assertEqual(st_guard2, 403)
                self.assertIn("nas", res_guard2["error"])

                # Guard also checks orig_hostname on upsert and hostname on delete
                st_guard3, _ = self._http_call(
                    hub_port,
                    "POST",
                    "/api/nodes/nas/api/routes/delete",
                    body={"hostname": "ssh-oracle.hub.example.com", "confirm_protected": True},
                    headers=admin_hdr,
                )
                self.assertEqual(st_guard3, 403)

                # Normal route upsert through proxy works
                st_rt, res_rt = self._http_call(
                    hub_port,
                    "POST",
                    "/api/nodes/nas/api/routes/upsert",
                    body={"hostname": "jellyfin", "service": "http://127.0.0.1:8096", "verify_timeout": 1},
                    headers=admin_hdr,
                )
                self.assertEqual(st_rt, 200)
                self.assertTrue(res_rt["ok"])
                self.assertIn("jellyfin.remote.example.com", agent_eng.get_managed_hosts())

                # Hub endpoints reject HMAC-signed requests (require admin login)
                hmac_hdrs = HubProxyClient.sign_headers(
                    secret=hub_secret, method="GET", path_with_query="/api/hub/overview", actor="nas"
                )
                st_lat, _ = self._http_call(
                    hub_port, "GET", "/api/hub/overview", headers=hmac_hdrs
                )
                self.assertEqual(st_lat, 403)

                # Node test endpoint (both success & failure diagnosis)
                st_test_ok, res_test_ok = self._http_call(
                    hub_port,
                    "POST",
                    "/api/hub/nodes/test",
                    body={"id": "nas"},
                    headers=admin_hdr,
                )
                self.assertEqual(st_test_ok, 200)
                self.assertTrue(res_test_ok["ok"])
                self.assertTrue(res_test_ok["version_ok"])

                st_test_bad, res_test_bad = self._http_call(
                    hub_port,
                    "POST",
                    "/api/hub/nodes/test",
                    body={"id": "badauth"},
                    headers=admin_hdr,
                )
                self.assertEqual(st_test_bad, 200)
                self.assertFalse(res_test_bad["ok"])
                self.assertEqual(res_test_bad["http_status"], 401)
                self.assertIn("HMAC", res_test_bad["diagnosis"])

                # scan_all skips offline nodes and triggers online nodes
                st_sa, res_sa = self._http_call(
                    hub_port,
                    "POST",
                    "/api/hub/scan_all",
                    body={"target": "tunnel", "auto_switch": False},
                    headers=admin_hdr,
                )
                self.assertEqual(st_sa, 200)
                self.assertTrue(res_sa["ok"])
                self.assertEqual(res_sa["triggered"], 2)
                self.assertTrue(res_sa["results"]["offline1"]["skipped"])
                self.assertTrue(res_sa["results"]["nas"]["ok"])
                self.assertTrue(res_sa["results"]["oracle"]["ok"])

                # Delete node
                st_del, res_del = self._http_call(
                    hub_port,
                    "POST",
                    "/api/hub/nodes/delete",
                    body={"id": "offline1"},
                    headers=admin_hdr,
                )
                self.assertEqual(st_del, 200)
                self.assertTrue(res_del["ok"])
            finally:
                hub.stop()
                hub_srv.shutdown()
                hub_srv.server_close()
                agent_srv.shutdown()
                agent_srv.server_close()

    def test_cli_cf_opt_node_rewrite_and_hub_table(self):
        loader = importlib.machinery.SourceFileLoader("cf_opt_cli", str(CLI_PATH))
        spec = importlib.util.spec_from_loader("cf_opt_cli", loader)
        cli = importlib.util.module_from_spec(spec)
        loader.exec_module(cli)

        self.assertEqual(cli.resolve_api_path("/api/status", ""), "/api/status")
        self.assertEqual(cli.resolve_api_path("/api/status", "nas"), "/api/nodes/nas/api/status")
        self.assertEqual(cli.resolve_api_path("/api/hub/overview", "nas"), "/api/hub/overview")

        tbl = cli.format_hub_overview_table(
            {
                "counts": {"total": 2, "online": 1, "healthy": 1, "degraded": 0, "offline": 1},
                "nodes": [
                    {
                        "id": "oracle",
                        "name": "Oracle",
                        "online": True,
                        "health": "healthy",
                        "app_version": "1.2.0",
                        "api_version": 2,
                        "summary": {
                            "ha_connections": 4,
                            "tunnel_rtt_ms": 45.2,
                            "eyeball_ip": "104.16.1.1",
                            "eyeball_speed_mbps": 18.5,
                        },
                    },
                    {
                        "id": "nas",
                        "name": "Home NAS",
                        "online": False,
                        "health": "offline",
                        "error": "node offline",
                        "summary": {},
                    },
                ],
            }
        )
        self.assertIn("oracle", tbl)
        self.assertIn("104.16.1.1", tbl)
        self.assertIn("node offline", tbl)
        self.assertIn("隧道中断=0", tbl)

        tbl_td = cli.format_hub_overview_table(
            {
                "counts": {"total": 1, "online": 0, "healthy": 0, "degraded": 0, "tunnel_down": 1, "offline": 0},
                "nodes": [
                    {
                        "id": "win",
                        "name": "Windows PC",
                        "online": False,
                        "heartbeat_fresh": True,
                        "health": "tunnel_down",
                        "error": "节点不可达",
                        "summary": {"ha_connections": 0},
                    }
                ],
            }
        )
        self.assertIn("隧道中断=1", tbl_td)
        self.assertIn("tunnel_down", tbl_td)
        self.assertIn("进程在线 (单向心跳正常", tbl_td)

    def test_p3_hub_web_assets_and_hooks(self):
        html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
        js = (WEB_DIR / "app.js").read_text(encoding="utf-8")
        css = (WEB_DIR / "styles.css").read_text(encoding="utf-8")

        # Hub UI containers exist and are hidden by default for single-node mode
        for marker in (
            'id="hubNavBar" class="hub-nav hidden"',
            'id="hubOverviewView" class="hidden"',
            'id="activeNodeBanner" class="node-banner hidden"',
            'id="nodeDetailView"',
            'id="nodeManageModal" class="modal-backdrop hidden"',
        ):
            self.assertIn(marker, html)

        # P3 JS functions & async op polling hooks
        for marker in (
            "function resolveApiUrl(",
            "async function switchNode(",
            "async function callMutatingApiWithOp(",
            "SWITCH_SEQ",
            "AbortController",
            "loadHubOverview",
            "openNodeModal",
            "testHubNode",
        ):
            self.assertIn(marker, js)

        # P3 CSS classes & mobile breakpoint
        for marker in (
            ".hub-nav",
            ".node-pill",
            ".overview-grid",
            ".node-card",
            ".node-banner",
            ".modal-backdrop",
            "@media (max-width:720px)",
        ):
            self.assertIn(marker, css)

    def test_p4_hub_web_assets_and_hooks(self):
        js = (WEB_DIR / "app.js").read_text(encoding="utf-8")
        for marker in (
            "tunnel_down",
            "heartbeat_fresh",
            "process_online",
            "隧道中断",
            "单向心跳正常",
            "进程在线",
        ):
            self.assertIn(marker, js)

    def test_p4_heartbeat_auth_and_tunnel_down_vs_offline(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            hub_store, hub_eng = _make_engine(root / "hub", "hub.example.com", "hub-tunnel")
            hub_auth = config.AuthManager(password="hpw", token="htok", cookie_secret="hcsec", hub_secret="hub-main-sec")
            hub = HubManager(nodes_path=root / "nodes.json", enabled=True, heartbeat_ttl_sec=60.0)
            hub_srv = create_server(0, hub_auth, hub_store, hub_eng, web_dir=WEB_DIR, hub=hub)
            hub_port = hub_srv.server_address[1]
            threading.Thread(target=hub_srv.serve_forever, daemon=True).start()
            admin_hdr = {"Authorization": "Bearer htok"}
            unused_port = _free_port()

            def signed_hb_call(secret: str, body: dict, ts_offset: int = 0, nonce: str = None):
                hdrs = HubProxyClient.sign_headers(
                    secret=secret,
                    method="POST",
                    path_with_query="/api/hub/heartbeat",
                    body_bytes=json.dumps(body).encode("utf-8"),
                    ts=int(time.time()) + ts_offset,
                    nonce=nonce,
                )
                return self._http_call(hub_port, "POST", "/api/hub/heartbeat", body=body, headers=hdrs)

            try:
                # Register remote Windows node whose public_url is unreachable
                st, _ = self._http_call(
                    hub_port,
                    "POST",
                    "/api/hub/nodes/upsert",
                    body={
                        "id": "win",
                        "name": "Windows Host",
                        "mode": "remote",
                        "platform": "Windows",
                        "public_url": f"http://127.0.0.1:{unused_port}",
                        "secret": "win-secret-123",
                        "enabled": True,
                    },
                    headers=admin_hdr,
                )
                self.assertEqual(st, 200)

                hb_payload = {
                    "node_id": "win",
                    "sent_at": int(time.time()),
                    "app_version": config.APP_VERSION,
                    "api_version": config.API_VERSION,
                    "base_domain": "example.com",
                    "tunnel_name": "win-tunnel",
                    "managed_hosts": ["win.example.com", "cf-opt-win.example.com"],
                    "platform": "Windows",
                    "runtime": "native",
                    "desktop_mode": True,
                    "state": {
                        "eyeball": {"active_ip": "104.16.2.2", "active_colo": "SJC", "active_speed_mbps": 22.5, "mode": "auto"},
                        "tunnel": {"mode": "auto", "protocol": "quic", "live_metrics": {"ha_connections": 0, "reachable": False}},
                    },
                }

                # 1. Missing node_id -> 400
                st_miss, _ = signed_hb_call("win-secret-123", {"sent_at": 1})
                self.assertEqual(st_miss, 400)

                # 2. Unknown node -> 404
                st_404, _ = signed_hb_call("win-secret-123", {"node_id": "ghost"})
                self.assertEqual(st_404, 404)

                # 3. Wrong secret -> 401
                st_bad_sec, bad_sec_body = signed_hb_call("wrong-secret", hb_payload)
                self.assertEqual(st_bad_sec, 401)
                self.assertEqual(bad_sec_body["error"], "unauthorized")

                # 4. Clock skew -> 401
                st_skew, skew_body = signed_hb_call("win-secret-123", hb_payload, ts_offset=-120)
                self.assertEqual(st_skew, 401)
                self.assertEqual(skew_body["error"], "clock_skew")

                # 5. Valid HMAC heartbeat -> 200
                st_ok, ok_body = signed_hb_call("win-secret-123", hb_payload, nonce="hb-nonce-1")
                self.assertEqual(st_ok, 200)
                self.assertTrue(ok_body["ok"])
                self.assertEqual(ok_body["node_id"], "win")

                # 6. Replay with same nonce -> 401
                st_rep, rep_body = signed_hb_call("win-secret-123", hb_payload, nonce="hb-nonce-1")
                self.assertEqual(st_rep, 401)
                self.assertEqual(rep_body["error"], "replay_detected")

                # 7. Public poll fails, but heartbeat is fresh -> tunnel_down (process_online=True)
                hub.poller.poll_once(force=True)
                st_ov1, ov1 = self._http_call(hub_port, "GET", "/api/hub/overview", headers=admin_hdr)
                self.assertEqual(st_ov1, 200)
                self.assertEqual(ov1["counts"]["tunnel_down"], 1)
                self.assertEqual(ov1["counts"]["offline"], 0)
                self.assertEqual(ov1["counts"]["online"], 0)
                win_node1 = next(n for n in ov1["nodes"] if n["id"] == "win")
                self.assertFalse(win_node1["online"])
                self.assertTrue(win_node1["process_online"])
                self.assertTrue(win_node1["heartbeat_fresh"])
                self.assertEqual(win_node1["health"], "tunnel_down")
                self.assertEqual(win_node1["summary"]["eyeball_ip"], "104.16.2.2")
                self.assertEqual(win_node1["summary"]["tunnel_name"], "win-tunnel")
                self.assertEqual(win_node1["summary"]["routes_count"], 2)

                # 8. After heartbeat TTL expires -> offline
                future_mono = time.monotonic() + 120.0
                with unittest.mock.patch("hub.time.monotonic", return_value=future_mono):
                    st_ov2, ov2 = self._http_call(hub_port, "GET", "/api/hub/overview", headers=admin_hdr)
                self.assertEqual(st_ov2, 200)
                self.assertEqual(ov2["counts"]["offline"], 1)
                self.assertEqual(ov2["counts"]["tunnel_down"], 0)
                win_node2 = next(n for n in ov2["nodes"] if n["id"] == "win")
                self.assertFalse(win_node2["online"])
                self.assertFalse(win_node2["process_online"])
                self.assertFalse(win_node2["heartbeat_fresh"])
                self.assertEqual(win_node2["health"], "offline")

                # 9. Disabled node rejects heartbeat -> 403
                st_dis_up, _ = self._http_call(
                    hub_port,
                    "POST",
                    "/api/hub/nodes/upsert",
                    body={
                        "id": "win",
                        "name": "Windows Host",
                        "mode": "remote",
                        "public_url": f"http://127.0.0.1:{unused_port}",
                        "enabled": False,
                    },
                    headers=admin_hdr,
                )
                self.assertEqual(st_dis_up, 200)
                st_dis, _ = signed_hb_call("win-secret-123", hb_payload)
                self.assertEqual(st_dis, 403)
            finally:
                hub.stop()
                hub_srv.shutdown()
                hub_srv.server_close()

    def test_p4_agent_heartbeat_disabled_and_enabled(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # 1. Disabled by default when CF_OPT_HUB_URL / CF_OPT_NODE_ID not configured
            store_off, eng_off = _make_engine(root / "agent_off", "off.example.com", "off-tunnel")
            self.assertFalse(eng_off.is_heartbeat_enabled())
            ok_off, err_off = eng_off.send_heartbeat_once()
            self.assertFalse(ok_off)
            self.assertEqual(err_off, "heartbeat_disabled")

            # Verify start_schedulers does NOT spawn hub-heartbeat thread when unconfigured
            with unittest.mock.patch.object(eng_off, "_tunnel_loop"), unittest.mock.patch.object(eng_off, "_eyeball_loop"):
                eng_off.start_schedulers()
                thread_names = [t.name for t in eng_off._threads]
                eng_off.stop()
            self.assertEqual(set(thread_names), {"tunnel-sched", "eyeball-sched"})
            self.assertNotIn("hub-heartbeat", thread_names)

            # 2. Enabled: Agent pushes HMAC-signed heartbeat to real Hub server
            hub_store, hub_eng = _make_engine(root / "hub", "hub.example.com", "hub-tunnel")
            hub_auth = config.AuthManager(password="hpw", token="htok", cookie_secret="hcsec", hub_secret="hub-sec")
            hub = HubManager(nodes_path=root / "nodes.json", enabled=True)
            hub_srv = create_server(0, hub_auth, hub_store, hub_eng, web_dir=WEB_DIR, hub=hub)
            hub_port = hub_srv.server_address[1]
            threading.Thread(target=hub_srv.serve_forever, daemon=True).start()
            admin_hdr = {"Authorization": "Bearer htok"}

            try:
                unused_port = _free_port()
                self._http_call(
                    hub_port,
                    "POST",
                    "/api/hub/nodes/upsert",
                    body={
                        "id": "win-agent",
                        "name": "Win Agent",
                        "mode": "remote",
                        "public_url": f"http://127.0.0.1:{unused_port}",
                        "secret": "win-agent-sec",
                    },
                    headers=admin_hdr,
                )

                _store_on, eng_on = _make_engine(
                    root / "agent_on",
                    "example.com",
                    "win-tunnel",
                    hub_url=f"http://127.0.0.1:{hub_port}",
                    node_id="win-agent",
                    hub_secret="win-agent-sec",
                )
                self.assertTrue(eng_on.is_heartbeat_enabled())
                ok_hb, err_hb = eng_on.send_heartbeat_once()
                self.assertTrue(ok_hb, err_hb)

                st_ov, ov = self._http_call(hub_port, "GET", "/api/hub/overview", headers=admin_hdr)
                self.assertEqual(st_ov, 200)
                node = next(n for n in ov["nodes"] if n["id"] == "win-agent")
                self.assertTrue(node["heartbeat_fresh"])
                self.assertTrue(node["process_online"])
                self.assertEqual(node["health"], "tunnel_down")
                self.assertEqual(node["summary"]["tunnel_name"], "win-tunnel")

                # Scheduler starts hub-heartbeat thread when enabled
                with unittest.mock.patch.object(eng_on, "_tunnel_loop"), unittest.mock.patch.object(eng_on, "_eyeball_loop"), unittest.mock.patch.object(eng_on, "_heartbeat_loop"):
                    eng_on.start_schedulers()
                    thread_names_on = [t.name for t in eng_on._threads]
                    eng_on.stop()
                self.assertEqual(set(thread_names_on), {"tunnel-sched", "eyeball-sched", "hub-heartbeat"})
            finally:
                hub.stop()
                hub_srv.shutdown()
                hub_srv.server_close()

    def test_p4_installer_windows_onboarding(self):
        self.assertEqual(installer.resolve_mgmt_host("windows", "fwqaaq.com"), "cf-opt-win.fwqaaq.com")
        self.assertEqual(installer.resolve_mgmt_host("linux", "fwqaaq.com"), "cf-opt.fwqaaq.com")
        self.assertEqual(installer.resolve_mgmt_host("darwin", "fwqaaq.com"), "cf-opt.fwqaaq.com")
        self.assertEqual(installer.resolve_mgmt_host("windows", "fwqaaq.com", "win-home"), "win-home.fwqaaq.com")

        with tempfile.TemporaryDirectory() as td:
            fake_root = Path(td)
            with unittest.mock.patch.object(installer, "ROOT_DIR", fake_root):
                env_path = installer.write_project_env(
                    os_name="windows",
                    runtime_mode="native",
                    domain="fwqaaq.com",
                    tunnel_name="win-tunnel",
                    verify_host="cf-opt-win.fwqaaq.com",
                    lan_ip="192.168.1.50",
                    port=18099,
                    dns_port=18053,
                    managed_hosts=["cf-opt-win.fwqaaq.com", "rdp.fwqaaq.com"],
                    mgmt_host="cf-opt-win.fwqaaq.com",
                    hub_url="https://cf-opt-oracle.fwqaaq.com",
                    node_id="win",
                )
            content = env_path.read_text(encoding="utf-8")
            self.assertIn("CF_OPT_PROTECTED_HOSTS=cf-opt-win.fwqaaq.com", content)
            self.assertIn("CF_OPT_HUB_URL=https://cf-opt-oracle.fwqaaq.com", content)
            self.assertIn("CF_OPT_NODE_ID=win", content)
            self.assertIn("CF_OPT_DESKTOP_MODE=0", content)

        summary = installer.format_install_summary(
            os_name="windows",
            arch="amd64",
            runtime_mode="native",
            tunnel_name="win-tunnel",
            domain="fwqaaq.com",
            mgmt_host="cf-opt-win.fwqaaq.com",
            port=18099,
            pwd="secret-pw",
            auth_file=Path("/tmp/auth.env"),
            hub_secret="a" * 64,
            cli_path=Path("cf-opt.cmd"),
            service_msg="Windows 计划任务已注册",
            hub_url="https://cf-opt-oracle.fwqaaq.com",
            node_id="win",
        )
        self.assertIn("Node URL:   https://cf-opt-win.fwqaaq.com", summary)
        self.assertIn("Secret:     " + "a" * 64, summary)
        self.assertIn("CF_OPT_HUB_URL=https://cf-opt-oracle.fwqaaq.com", summary)
        self.assertIn("CF_OPT_NODE_ID=win", summary)
        self.assertIn("POST /api/hub/heartbeat", summary)

    def test_join_hub_sh_cli_dry_run_and_validation(self):
        sh_path = SCRIPTS_DIR / "join-hub.sh"
        self.assertTrue(sh_path.exists())
        self.assertTrue(os.access(sh_path, os.X_OK), "scripts/join-hub.sh must be executable")

        syntax = subprocess.run(["sh", "-n", str(sh_path)], capture_output=True, text=True)
        self.assertEqual(syntax.returncode, 0, syntax.stderr)

        help_res = subprocess.run(["sh", str(sh_path), "--help"], capture_output=True, text=True)
        self.assertEqual(help_res.returncode, 0, help_res.stderr)
        for flag in ("--hub", "--node-id", "--name", "--domain", "--base-domain", "--dry-run"):
            self.assertIn(flag, help_res.stdout)

        # Dry-run in isolated repo copy with existing .env & auth.env (idempotency check)
        with tempfile.TemporaryDirectory() as td:
            repo_root = Path(td)
            (repo_root / "scripts").mkdir(parents=True)
            (repo_root / "optimizer" / "state").mkdir(parents=True)
            iso_sh = repo_root / "scripts" / "join-hub.sh"
            shutil.copy2(sh_path, iso_sh)
            env_file = repo_root / ".env"
            auth_file = repo_root / "optimizer" / "state" / "auth.env"
            env_file.write_text("CF_OPT_RUNTIME=native\nCF_OPT_BASE_DOMAIN=fwqaaq.com\n", encoding="utf-8")
            auth_file.write_text("CF_OPT_PASSWORD=pw\nCF_OPT_TOKEN=tk\nCF_OPT_COOKIE_SECRET=cs\nCF_OPT_HUB_SECRET=deadbeef1234\n", encoding="utf-8")

            dry_res = subprocess.run(
                [
                    "sh",
                    str(iso_sh),
                    "--hub",
                    "https://cf-opt-oracle.fwqaaq.com",
                    "--node-id",
                    "mac",
                    "--name",
                    "Mac Mini",
                    "--domain",
                    "cf-opt-mac.fwqaaq.com",
                    "--dry-run",
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(dry_res.returncode, 0, dry_res.stdout + dry_res.stderr)
            self.assertIn("curl -fsS -X POST", dry_res.stdout)
            lines = [ln.strip() for ln in dry_res.stdout.splitlines() if ln.strip()]
            summary = json.loads(lines[-1])
            self.assertTrue(summary["ok"])
            self.assertTrue(summary["dry_run"])
            self.assertEqual(summary["node_id"], "mac")
            self.assertEqual(summary["hub_url"], "https://cf-opt-oracle.fwqaaq.com")
            self.assertEqual(summary["public_url"], "https://cf-opt-mac.fwqaaq.com")
            node = summary["node"]
            self.assertEqual(node["id"], "mac")
            self.assertEqual(node["name"], "Mac Mini")
            self.assertEqual(node["mode"], "remote")
            self.assertEqual(node["public_url"], "https://cf-opt-mac.fwqaaq.com")
            self.assertEqual(node["secret"], "deadbeef1234")
            self.assertEqual(node["management_hosts"], ["cf-opt-mac.fwqaaq.com"])
            self.assertEqual(env_file.read_text(encoding="utf-8"), "CF_OPT_RUNTIME=native\nCF_OPT_BASE_DOMAIN=fwqaaq.com\n")

        # Invalid arguments return non-zero
        bad_id = subprocess.run(
            ["sh", str(sh_path), "--node-id", "bad id!", "--domain", "cf-opt-bad.fwqaaq.com", "--dry-run"],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(bad_id.returncode, 0)

        bad_hub = subprocess.run(
            ["sh", str(sh_path), "--hub", "ftp://bad.example.com", "--node-id", "n1", "--domain", "cf-opt-n1.fwqaaq.com", "--dry-run"],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(bad_hub.returncode, 0)

    def test_join_hub_ps1_contract(self):
        ps1_path = SCRIPTS_DIR / "join-hub.ps1"
        self.assertTrue(ps1_path.exists())
        ps1 = ps1_path.read_text(encoding="utf-8")
        for token in (
            "--hub",
            "--node-id",
            "--name",
            "--domain",
            "--base-domain",
            "--mode",
            "--tunnel",
            "--port",
            "--dns-port",
            "--lan-ip",
            "--proxy",
            "--no-service",
            "--dry-run",
            "--help",
            "--preserve-existing",
            "CF_OPT_HUB_SECRET",
            "ConvertTo-Json",
            "/api/hub/nodes/upsert",
        ):
            self.assertIn(token, ps1)

    def test_web_join_guide_and_import_parser(self):
        html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
        js = (WEB_DIR / "app.js").read_text(encoding="utf-8")
        css = (WEB_DIR / "styles.css").read_text(encoding="utf-8")

        for marker in (
            'id="nodeJoinGuide"',
            'id="joinCmdUnix"',
            'id="joinCmdWin"',
            'id="nodeJsonImportInput"',
            'id="btnImportNodeJson"',
            'id="nodeJsonImportStatus"',
            "copyJoinCommand('unix')",
            "copyJoinCommand('win')",
            "importNodeJsonFromInput()",
        ):
            self.assertIn(marker, html)

        for marker in (
            "function getHubOrigin()",
            "function buildJoinCommands(",
            "function renderJoinGuideCommands()",
            "function copyJoinCommand(",
            "function parseNodeImportJson(",
            "function importNodeJsonFromInput()",
        ):
            self.assertIn(marker, js)

        for marker in (
            ".join-guide",
            ".join-cmd-grid",
            ".join-import-box",
        ):
            self.assertIn(marker, css)

        # If node is available, execute parseNodeImportJson & buildJoinCommands directly
        node_bin = shutil.which("node")
        if node_bin:
            probe_js = f"""
const fs = require('fs');
const vm = require('vm');
const code = fs.readFileSync({json.dumps(str(WEB_DIR / "app.js"))}, 'utf8');
const ctx = {{
  window: {{ location: {{ origin: 'https://cf-opt-oracle.fwqaaq.com' }}, addEventListener: () => {{}} }},
  document: {{
    getElementById: () => ({{ classList: {{ add(){{}}, remove(){{}}, toggle(){{}} }}, addEventListener(){{}}, style: {{}} }}),
    querySelectorAll: () => [],
  }},
  navigator: {{}},
  fetch: async () => ({{ json: async () => ({{ authenticated: false }}) }}),
  URL,
  AbortController,
  encodeURIComponent,
  decodeURIComponent,
  setTimeout,
  clearTimeout,
}};
vm.runInNewContext(code, ctx);
const cmds = ctx.buildJoinCommands('https://cf-opt-oracle.fwqaaq.com/');
if (!cmds.unix.includes('--hub https://cf-opt-oracle.fwqaaq.com')) throw new Error('bad unix cmd');
if (!cmds.win.includes('join-hub.ps1 --hub https://cf-opt-oracle.fwqaaq.com')) throw new Error('bad win cmd');
const n1 = ctx.parseNodeImportJson('```json\\n{{"id":"win","name":"Windows PC","mode":"remote","public_url":"https://cf-opt-win.fwqaaq.com/","secret":"sec1","management_hosts":["cf-opt-win.fwqaaq.com"]}}\\n```');
if (n1.id !== 'win' || n1.public_url !== 'https://cf-opt-win.fwqaaq.com' || n1.secret !== 'sec1') throw new Error('bad n1');
const n2 = ctx.parseNodeImportJson(JSON.stringify({{ ok: true, node: {{ node_id: 'mac', public_url: 'https://cf-opt-mac.fwqaaq.com' }} }}));
if (n2.id !== 'mac' || n2.management_hosts[0] !== 'cf-opt-mac.fwqaaq.com') throw new Error('bad n2');
let threw = false;
try {{ ctx.parseNodeImportJson('{{"id":"bad id","public_url":"https://x.com"}}'); }} catch (_) {{ threw = true; }}
if (!threw) throw new Error('expected invalid id error');
console.log('NODE_OK');
"""
            res = subprocess.run([node_bin, "-e", probe_js], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("NODE_OK", res.stdout)

    def test_readme_hub_documentation(self):
        readme_path = SCRIPTS_DIR.parent / "README.md"
        readme = readme_path.read_text(encoding="utf-8")
        for marker in (
            "## 多节点统一控制台",
            "https://cf-opt-oracle.fwqaaq.com",
            "`oracle`",
            "`nas`",
            "`mi10`",
            "`screen`",
            "scripts/join-hub.sh",
            "scripts/join-hub.ps1",
            "POST /api/hub/heartbeat",
            "备用独立域名说明",
        ):
            self.assertIn(marker, readme)


if __name__ == "__main__":
    unittest.main()
