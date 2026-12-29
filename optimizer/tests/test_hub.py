import http.server
import importlib.machinery
import importlib.util
import json
import os
import socket
import stat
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
    eng = OptimizerEngine(store=store, tunnel_mgr=tmgr, routes_mgr=rmgr)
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


if __name__ == "__main__":
    unittest.main()
