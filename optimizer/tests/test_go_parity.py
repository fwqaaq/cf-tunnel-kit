import hashlib
import hmac
import http.server
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


REPO_ROOT = Path(__file__).resolve().parent.parent.parent
PY_MAIN = REPO_ROOT / "optimizer" / "app" / "main.py"
WEB_DIR = REPO_ROOT / "optimizer" / "web"

SAMPLE_PROMETHEUS_METRICS = """# HELP cloudflared_tunnel_ha_connections Number of active HA connections
cloudflared_tunnel_ha_connections 4
cloudflared_tunnel_total_requests 42
cloudflared_tunnel_request_errors 1
cloudflared_tunnel_server_locations{connection_id="0",edge_location="lax07"} 1
quic_client_smoothed_rtt{conn_index="0"} 45.2
quic_client_min_rtt{conn_index="0"} 30.1
"""

SAMPLE_CONFIG_YML = """tunnel: 11111111-1111-1111-1111-111111111111
credentials-file: /etc/cloudflared/11111111-1111-1111-1111-111111111111.json
ingress:
  - hostname: nas.example.com
    service: http://127.0.0.1:8080
  - hostname: cf-opt.example.com
    service: http://127.0.0.1:18099
  - service: http_status:404
"""

SAMPLE_STATE = {
    "settings": {
        "eyeball_interval_min": 120,
        "tunnel_interval_min": 30,
        "tunnel_improve_threshold_ms": 15.0,
        "tunnel_cooldown_min": 30,
        "tunnel_degraded_rtt_ms": 280.0,
        "eyeball_ip_version": "4",
        "cfst_speed_url": "",
        "dns_sync": {
            "enabled": False,
            "provider": "webhook",
            "webhook_url": "",
            "webhook_secret": "init-webhook-secret",
        },
    },
    "eyeball": {
        "mode": "auto",
        "active_ip": "104.16.1.1",
        "active_colo": "SJC",
        "active_rtt_ms": 40.0,
        "active_speed_mbps": 25.0,
        "active_ttfb_ms": 75.0,
        "locked_ip": "",
        "last_scan_at": None,
        "last_switch_at": None,
        "scanning": False,
        "last_error": "",
        "candidates": [],
    },
    "tunnel": {
        "mode": "auto",
        "protocol": "auto",
        "ip_version": "auto",
        "active_edges": ["198.41.200.33:7844"],
        "locked_edges": [],
        "last_scan_at": None,
        "last_switch_at": None,
        "last_rollback_at": None,
        "scanning": False,
        "last_error": "",
        "candidates": [],
        "live_metrics": {},
    },
    "history": [],
}


def _find_go_bin() -> Optional[str]:
    found = shutil.which("go")
    if found:
        return found
    candidate = Path.home() / "go-local" / "bin" / "go"
    if candidate.exists():
        return str(candidate)
    return None


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _sign_hmac(secret: str, method: str, path_with_query: str, body_bytes: bytes, ts: Optional[int] = None, nonce: Optional[str] = None, actor: str = "hub-parity") -> Dict[str, str]:
    req_ts = int(time.time()) if ts is None else ts
    req_nonce = os.urandom(8).hex() if nonce is None else nonce
    body_hash = hashlib.sha256(body_bytes).hexdigest()
    canonical = f"{req_ts}\n{req_nonce}\n{method.upper()}\n{path_with_query}\n{body_hash}"
    sig = hmac.new(secret.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()
    return {
        "X-CF-Hub-Ts": str(req_ts),
        "X-CF-Hub-Nonce": req_nonce,
        "X-CF-Hub-Sig": sig,
        "X-CF-Hub-Actor": actor,
    }


def _build_dns_query(qname: str, qtype: int, txid: int = 0x1234) -> bytes:
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in qname.rstrip(".").split(".")) + b"\x00"
    question = labels + struct.pack("!HH", qtype, 1)
    return header + question


def _parse_dns_header_and_answers(pkt: bytes) -> Tuple[int, int, int, int, List[str]]:
    txid, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", pkt[:12])
    idx = 12
    for _ in range(qdcount):
        while idx < len(pkt):
            ln = pkt[idx]
            if ln == 0:
                idx += 1
                break
            if (ln & 0xC0) == 0xC0:
                idx += 2
                break
            idx += 1 + ln
        idx += 4
    ips: List[str] = []
    for _ in range(ancount):
        if idx + 12 > len(pkt):
            break
        if (pkt[idx] & 0xC0) == 0xC0:
            idx += 2
        else:
            while idx < len(pkt) and pkt[idx] != 0:
                idx += 1 + pkt[idx]
            idx += 1
        rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", pkt[idx : idx + 10])
        idx += 10
        rdata = pkt[idx : idx + rdlen]
        idx += rdlen
        if rtype == 1 and len(rdata) == 4:
            ips.append(socket.inet_ntop(socket.AF_INET, rdata))
        elif rtype == 28 and len(rdata) == 16:
            ips.append(socket.inet_ntop(socket.AF_INET6, rdata))
    return txid, flags, qdcount, ancount, ips


class _MockRemoteNodeServer:
    """Mock remote node serving /metrics, 530 HTML errors, or header capture."""

    def __init__(self) -> None:
        self.requests: List[Dict[str, Any]] = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                if self.path == "/metrics":
                    body = SAMPLE_PROMETHEUS_METRICS.encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                outer.requests.append({
                    "method": "GET",
                    "path": self.path,
                    "headers": {k: v for k, v in self.headers.items()},
                })
                if self.path.startswith("/api/status") and "err530=1" in self.path:
                    body = b"<html><body>Error 530 Origin DNS Error</body></html>"
                    self.send_response(530)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if self.path.startswith("/api/status"):
                    body = b"<html><body>Error 530 Origin DNS Error</body></html>"
                    self.send_response(530)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                body = json.dumps({"ok": True, "echo_path": self.path}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = int(self.srv.server_address[1])
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()


class _MockUpstreamDNS:
    """Mock UDP upstream DNS returning 93.184.216.34 for A queries."""

    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.2)
        self.port = int(self.sock.getsockname()[1])
        self.queries = 0
        self._stop = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                data, addr = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            self.queries += 1
            if len(data) < 12:
                continue
            txid = data[:2]
            resp = txid + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0) + data[12:]
            resp += struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4) + socket.inet_aton("93.184.216.34")
            self.sock.sendto(resp, addr)

    def close(self) -> None:
        self._stop.set()
        self.sock.close()


class PythonGoParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        go_bin = _find_go_bin()
        if not go_bin:
            raise unittest.SkipTest("Go toolchain not found")
        cls.go_bin = go_bin
        cls.tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.tmp.name)

        # Build Go binary once
        cls.go_exe = cls.root / "cf-opt"
        build_env = os.environ.copy()
        build_env["CGO_ENABLED"] = "0"
        res = subprocess.run(
            [cls.go_bin, "build", "-o", str(cls.go_exe), "./cmd/cf-opt"],
            cwd=str(REPO_ROOT),
            env=build_env,
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            raise RuntimeError(f"go build failed:\n{res.stdout}\n{res.stderr}")

        cls.mock_remote = _MockRemoteNodeServer()
        cls.mock_dns = _MockUpstreamDNS()
        cls.hub_secret = "0123456789abcdef" * 4
        cls.password = "parity-pass-123"
        cls.token = "parity-tok-123"
        cls.cookie_secret = "parity-csec-123"

        cls.py_port = _free_tcp_port()
        cls.py_dns_port = _free_udp_port()
        cls.go_port = _free_tcp_port()
        cls.go_dns_port = _free_udp_port()

        cls.py_proc, cls.py_data, cls.py_cfg = cls._start_runtime("python", cls.py_port, cls.py_dns_port)
        cls.go_proc, cls.go_data, cls.go_cfg = cls._start_runtime("go", cls.go_port, cls.go_dns_port)

        cls.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        cls._wait_ready(cls.py_port, "python")
        cls._wait_ready(cls.go_port, "go")

    @classmethod
    def tearDownClass(cls) -> None:
        for proc in (getattr(cls, "py_proc", None), getattr(cls, "go_proc", None)):
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=3)
        if hasattr(cls, "mock_remote"):
            cls.mock_remote.close()
        if hasattr(cls, "mock_dns"):
            cls.mock_dns.close()
        if hasattr(cls, "tmp"):
            cls.tmp.cleanup()

    @classmethod
    def _start_runtime(cls, kind: str, port: int, dns_port: int) -> Tuple[subprocess.Popen, Path, Path]:
        base = cls.root / kind
        data_dir = base / "data"
        cfg_dir = base / "config"
        data_dir.mkdir(parents=True, exist_ok=True)
        cfg_dir.mkdir(parents=True, exist_ok=True)

        (cfg_dir / "config.yml").write_text(SAMPLE_CONFIG_YML, encoding="utf-8")
        (data_dir / "state.json").write_text(json.dumps(SAMPLE_STATE), encoding="utf-8")
        (data_dir / "auth.env").write_text(
            f"CF_OPT_PASSWORD={cls.password}\nCF_OPT_TOKEN={cls.token}\nCF_OPT_COOKIE_SECRET={cls.cookie_secret}\n",
            encoding="utf-8",
        )

        env = {k: v for k, v in os.environ.items() if k.lower() not in ("http_proxy", "https_proxy", "all_proxy", "no_proxy")}
        env.update({
            "CF_OPT_RUNTIME": "docker",
            "CF_OPT_PORT": str(port),
            "CF_OPT_DNS_PORT": str(dns_port),
            "CF_OPT_DATA_DIR": str(data_dir),
            "CF_OPT_CONFIG_DIR": str(cfg_dir),
            "CF_OPT_AUTH_FILE": str(data_dir / "auth.env"),
            "CF_OPT_NODES_FILE": str(data_dir / "nodes.json"),
            "CF_OPT_DOCKER_SOCKET": str(base / "missing-docker.sock"),
            "CF_OPT_CLOUDFLARED_BIN": str(base / "missing-cloudflared"),
            "CF_OPT_CLOUDFLARED_CONTAINER": "nonexistent_parity_cf_container",
            "CF_OPT_CFST_BIN": str(base / "missing-cfst"),
            "CF_OPT_METRICS_URL": f"http://127.0.0.1:{cls.mock_remote.port}/metrics",
            "CF_OPT_UPSTREAM_DNS": f"127.0.0.1:{cls.mock_dns.port}",
            "CF_OPT_BASE_DOMAIN": "example.com",
            "CF_OPT_TUNNEL_NAME": "nas-tunnel",
            "CF_OPT_VERIFY_HOST": "nas.example.com",
            "CF_OPT_PROTECTED_HOSTS": "cf-opt.example.com",
            "CF_OPT_MANAGED_HOSTS": "extra.example.com",
            "CF_OPT_LAN_IP": "192.168.1.50",
            "CF_OPT_HUB_ENABLED": "true",
            "CF_OPT_HUB_SECRET": cls.hub_secret,
            "CF_OPT_LOCAL_TOKEN_ONLY": "true",
            "CF_OPT_PASSWORD": cls.password,
            "CF_OPT_TOKEN": cls.token,
            "CF_OPT_COOKIE_SECRET": cls.cookie_secret,
            "PYTHONUNBUFFERED": "1",
        })

        if kind == "python":
            cmd = ["python3", str(PY_MAIN)]
        else:
            cmd = [str(cls.go_exe), "serve"]
        proc = subprocess.Popen(cmd, cwd=str(REPO_ROOT), env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return proc, data_dir, cfg_dir

    @classmethod
    def _wait_ready(cls, port: int, kind: str) -> None:
        deadline = time.monotonic() + 10.0
        last_err: Any = None
        while time.monotonic() < deadline:
            try:
                with cls.opener.open(f"http://127.0.0.1:{port}/healthz", timeout=1.0) as resp:
                    if resp.status == 200:
                        return
            except Exception as exc:
                last_err = exc
            time.sleep(0.1)
        raise RuntimeError(f"{kind} server failed to become ready on {port}: {last_err}")

    def _call(self, port: int, method: str, path: str, body: Any = None, headers: Optional[Dict[str, str]] = None, raw_body: Optional[bytes] = None) -> Tuple[int, Dict[str, str], bytes]:
        hdrs: Dict[str, str] = {"Connection": "close"}
        data: Optional[bytes] = None
        if raw_body is not None:
            data = raw_body
            hdrs["Content-Type"] = "application/json"
        elif body is not None:
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        if headers:
            hdrs.update(headers)
        req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers=hdrs, method=method)
        try:
            with self.opener.open(req, timeout=10.0) as resp:
                return resp.status, dict(resp.headers), resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, dict(exc.headers), exc.read()

    def _call_json(self, port: int, method: str, path: str, body: Any = None, headers: Optional[Dict[str, str]] = None, raw_body: Optional[bytes] = None) -> Tuple[int, Dict[str, str], Any]:
        st, hdrs, raw = self._call(port, method, path, body=body, headers=headers, raw_body=raw_body)
        return st, hdrs, json.loads(raw.decode("utf-8"))

    def _admin_hdr(self) -> Dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"}

    # ------------------------------------------------------------------
    # Parity test suite covering all 32 contracts
    # ------------------------------------------------------------------

    def test_01_healthz_auth_check_status_and_static_assets(self) -> None:
        # Contracts #30, #32: healthz, auth/check, status schema, static assets
        for port in (self.py_port, self.go_port):
            st_h, _, b_h = self._call_json(port, "GET", "/healthz")
            self.assertEqual(st_h, 200)
            self.assertEqual(b_h, {"ok": True})

            st_c, _, b_c = self._call_json(port, "GET", "/api/auth/check")
            self.assertEqual(st_c, 200)
            self.assertFalse(b_c["authenticated"])
            self.assertEqual(b_c["api_version"], 2)
            self.assertTrue(b_c["hub_enabled"])

            st_u, _, _ = self._call_json(port, "GET", "/api/status")
            self.assertEqual(st_u, 401)

            for path, ctype in (("/", "text/html"), ("/index.html", "text/html"), ("/styles.css", "text/css"), ("/app.js", "application/javascript")):
                st_a, hdr_a, raw_a = self._call(port, "GET", path)
                self.assertEqual(st_a, 200, path)
                self.assertIn(ctype, hdr_a.get("Content-Type", ""))
                self.assertGreater(len(raw_a), 100)

        _, _, py_st = self._call_json(self.py_port, "GET", "/api/status", headers=self._admin_hdr())
        _, _, go_st = self._call_json(self.go_port, "GET", "/api/status", headers=self._admin_hdr())

        self.assertEqual(py_st["api_version"], 2)
        self.assertEqual(go_st["api_version"], 2)
        self.assertEqual(go_st["app_version"], "2.0.0")
        for key in ("hub_enabled", "base_domain", "tunnel_name", "verify_host", "lan_ip", "runtime", "protected_hosts", "managed_hosts"):
            self.assertEqual(py_st[key], go_st[key], f"mismatch on /api/status[{key}]")

        self.assertEqual(py_st["state"]["settings"]["dns_sync"]["webhook_secret"], "***")
        self.assertEqual(go_st["state"]["settings"]["dns_sync"]["webhook_secret"], "***")
        self.assertEqual(py_st["state"]["tunnel"]["live_metrics"]["protocol_detected"], "quic")
        self.assertEqual(go_st["state"]["tunnel"]["live_metrics"]["protocol_detected"], "quic")
        self.assertEqual(py_st["state"]["tunnel"]["live_metrics"]["ha_connections"], 4)
        self.assertEqual(go_st["state"]["tunnel"]["live_metrics"]["ha_connections"], 4)
        self.assertIsInstance(go_st["state"]["history"], list)

    def test_02_auth_ratelimit_cookie_and_public_token_rejection(self) -> None:
        # Contracts #3, #6, #7: public CF header rejects Bearer token, rate limit 429, Cookie flags
        for port in (self.py_port, self.go_port):
            # Public request with CF-Connecting-IP rejects static Bearer token
            st_pub, _, _ = self._call_json(
                port,
                "GET",
                "/api/routes",
                headers={"Authorization": f"Bearer {self.token}", "CF-Connecting-IP": "198.51.100.77"},
            )
            self.assertEqual(st_pub, 401)

            # 5 failures -> 401, 6th -> 429 + Retry-After
            ip_rl = "198.51.100.88"
            for _ in range(5):
                st_bad, _, b_bad = self._call_json(port, "POST", "/api/login", body={"password": "wrong"}, headers={"CF-Connecting-IP": ip_rl})
                self.assertEqual(st_bad, 401)
                self.assertFalse(b_bad["ok"])
            st_429, hdr_429, b_429 = self._call_json(port, "POST", "/api/login", body={"password": "wrong"}, headers={"CF-Connecting-IP": ip_rl})
            self.assertEqual(st_429, 429)
            self.assertIn("Retry-After", hdr_429)
            self.assertGreater(b_429["retry_after"], 0)

            # Login from another IP: HTTP (no Secure) vs X-Forwarded-Proto: https (Secure)
            st_http, hdr_http, _ = self._call_json(port, "POST", "/api/login", body={"password": self.password}, headers={"CF-Connecting-IP": "198.51.100.89"})
            self.assertEqual(st_http, 200)
            sc_http = hdr_http.get("Set-Cookie", "")
            self.assertIn("HttpOnly", sc_http)
            self.assertIn("SameSite=Lax", sc_http)
            self.assertNotIn("Secure", sc_http)

            st_https, hdr_https, _ = self._call_json(
                port,
                "POST",
                "/api/login",
                body={"password": self.password},
                headers={"CF-Connecting-IP": "198.51.100.90", "X-Forwarded-Proto": "https"},
            )
            self.assertEqual(st_https, 200)
            sc_https = hdr_https.get("Set-Cookie", "")
            self.assertIn("Secure", sc_https)

            # Session cookie works even with CF-Connecting-IP
            cookie_kv = sc_https.split(";", 1)[0]
            st_ck, _, b_ck = self._call_json(port, "GET", "/api/auth/check", headers={"Cookie": cookie_kv, "CF-Connecting-IP": "198.51.100.90"})
            self.assertEqual(st_ck, 200)
            self.assertTrue(b_ck["authenticated"])

    def test_03_hmac_signature_replay_skew_and_hub_guard(self) -> None:
        # Contracts #1, #2, #4: HMAC canonical signature, skew, replay, hub 403
        for port in (self.py_port, self.go_port):
            # Clock skew > 60s
            skew_hdr = _sign_hmac(self.hub_secret, "GET", "/api/status", b"", ts=int(time.time()) - 120, nonce="parity-skew-1")
            st_sk, _, b_sk = self._call_json(port, "GET", "/api/status", headers=skew_hdr)
            self.assertEqual(st_sk, 401)
            self.assertEqual(b_sk["error"], "clock_skew")
            self.assertIsInstance(b_sk["server_ts"], int)

            # Valid HMAC + replay detection
            ok_hdr = _sign_hmac(self.hub_secret, "GET", "/api/status", b"", nonce="parity-ok-1")
            st_1, _, _ = self._call_json(port, "GET", "/api/status", headers=ok_hdr)
            self.assertEqual(st_1, 200)
            st_2, _, b_2 = self._call_json(port, "GET", "/api/status", headers=ok_hdr)
            self.assertEqual(st_2, 401)
            self.assertEqual(b_2["error"], "replay_detected")

            # Hub endpoints reject HMAC with 403
            hub_hmac = _sign_hmac(self.hub_secret, "GET", "/api/hub/overview", b"", nonce="parity-hub-403")
            st_hub, _, b_hub = self._call_json(port, "GET", "/api/hub/overview", headers=hub_hmac)
            self.assertEqual(st_hub, 403)
            self.assertFalse(b_hub["ok"])

    def test_04_async_ops_and_validation_and_body_limit(self) -> None:
        # Contracts #9, #10, #11, #15, #22, #23, #30: async op_id, precheck, rollback, body limit
        for port in (self.py_port, self.go_port):
            # > 256KB body -> 400
            oversized = b'{"eyeball_interval_min": 120, "pad": "' + (b"a" * (256 * 1024 + 50)) + b'"}'
            st_big, _, _ = self._call_json(port, "POST", "/api/settings", headers=self._admin_hdr(), raw_body=oversized)
            self.assertEqual(st_big, 400)

            # Invalid async precheck -> 400 synchronously
            st_bad, _, b_bad = self._call_json(
                port,
                "POST",
                "/api/tunnel/select?async=1",
                body={"mode": "invalid"},
                headers=self._admin_hdr(),
            )
            self.assertEqual(st_bad, 400)
            self.assertFalse(b_bad["ok"])

            # Protected route without confirm_protected -> 400 needs_confirm
            st_prot, _, b_prot = self._call_json(
                port,
                "POST",
                "/api/routes/upsert",
                body={"hostname": "cf-opt.example.com", "service": "http://127.0.0.1:18099", "bind_dns": False},
                headers=self._admin_hdr(),
            )
            self.assertEqual(st_prot, 400)
            self.assertTrue(b_prot.get("needs_confirm"))

            # Async routes/upsert with nonexistent container -> 202 then failed rollback (preserves result)
            upsert_path = "/api/routes/upsert?async=1"
            upsert_body = json.dumps({
                "hostname": "svc1.example.com",
                "service": "http://127.0.0.1:8081",
                "bind_dns": False,
                "verify_timeout": 1,
            }).encode("utf-8")
            hmac_hdr = _sign_hmac(self.hub_secret, "POST", upsert_path, upsert_body, nonce="parity-async-1", actor="hub-parity")
            st_202, _, b_202 = self._call_json(port, "POST", upsert_path, headers=hmac_hdr, raw_body=upsert_body)
            self.assertEqual(st_202, 202)
            self.assertTrue(b_202["async"])
            op_id = b_202["op_id"]
            self.assertRegex(op_id, r"^op_\d+_[0-9a-f]{8}$")

            op_res = None
            for _ in range(40):
                st_op, _, b_op = self._call_json(port, "GET", f"/api/ops/{op_id}", headers=self._admin_hdr())
                self.assertEqual(st_op, 200)
                if b_op["status"] != "running":
                    op_res = b_op
                    break
                time.sleep(0.1)
            self.assertIsNotNone(op_res)
            self.assertEqual(op_res["status"], "failed")
            self.assertIsInstance(op_res["result"], dict)
            self.assertTrue(op_res["result"]["rolled_back"])
            self.assertEqual(op_res["result"]["dns"], "skipped")
            self.assertEqual(op_res["result"]["hostname"], "svc1.example.com")

            # Unknown op_id -> 404
            st_404, _, _ = self._call_json(port, "GET", "/api/ops/op_nonexistent_0", headers=self._admin_hdr())
            self.assertEqual(st_404, 404)

    def test_05_hub_nodes_heartbeat_proxy_530_and_conflict_guard(self) -> None:
        # Contracts #5, #12, #13, #16, #17, #19, #20, #21: Hub CRUD, heartbeat, overview, proxy, 530, conflict guard
        for port in (self.py_port, self.go_port):
            # Invalid node id -> 400
            st_inv, _, _ = self._call_json(port, "POST", "/api/hub/nodes/upsert", body={"id": "bad id!", "mode": "local"}, headers=self._admin_hdr())
            self.assertEqual(st_inv, 400)

            # Upsert local, remote mock, and heartbeat-only remote node
            nodes = [
                {
                    "id": "local-node",
                    "name": "Local Hub",
                    "mode": "local",
                    "public_url": "https://cf-opt-local.example.com",
                    "management_hosts": ["ssh-local.example.com"],
                },
                {
                    "id": "remote-530",
                    "name": "Remote 530",
                    "mode": "remote",
                    "public_url": f"http://127.0.0.1:{self.mock_remote.port}",
                    "secret": "rem-secret-1",
                    "cf_access_client_id": "cf-id-1",
                    "cf_access_client_secret": "cf-sec-1",
                    "management_hosts": ["ssh-remote.example.com"],
                },
                {
                    "id": "win-hb",
                    "name": "Win Agent",
                    "mode": "remote",
                    "public_url": f"http://127.0.0.1:{_free_tcp_port()}",
                    "secret": "win-hb-secret",
                },
            ]
            for n in nodes:
                st_u, _, b_u = self._call_json(port, "POST", "/api/hub/nodes/upsert", body=n, headers=self._admin_hdr())
                self.assertEqual(st_u, 200, b_u)
                self.assertNotIn("secret", b_u["node"])
                self.assertNotIn("cf_access_client_secret", b_u["node"])

            # /api/hub/nodes masks secrets
            st_list, _, b_list = self._call_json(port, "GET", "/api/hub/nodes", headers=self._admin_hdr())
            self.assertEqual(st_list, 200)
            by_id = {x["id"]: x for x in b_list["nodes"]}
            self.assertTrue(by_id["remote-530"]["has_secret"])
            self.assertTrue(by_id["remote-530"]["has_cf_access"])
            self.assertNotIn("secret", by_id["remote-530"])

            # Heartbeat -> win-hb becomes tunnel_down + process_online + heartbeat_fresh
            hb_payload = json.dumps({
                "node_id": "win-hb",
                "sent_at": int(time.time()),
                "app_version": "2.0.0",
                "api_version": 2,
                "base_domain": "example.com",
                "tunnel_name": "win-tunnel",
                "platform": "Windows",
                "desktop_mode": True,
                "state": {
                    "eyeball": {"active_ip": "104.16.2.2", "active_colo": "SJC"},
                    "tunnel": {"mode": "auto", "protocol": "quic", "live_metrics": {"ha_connections": 0, "reachable": False}},
                },
            }).encode("utf-8")
            hb_hdr = _sign_hmac("win-hb-secret", "POST", "/api/hub/heartbeat", hb_payload, nonce="parity-hb-1")
            st_hb, _, b_hb = self._call_json(port, "POST", "/api/hub/heartbeat", headers=hb_hdr, raw_body=hb_payload)
            self.assertEqual(st_hb, 200, b_hb)

            # Overview reflects counts & tunnel_down
            st_ov, _, b_ov = self._call_json(port, "GET", "/api/hub/overview", headers=self._admin_hdr())
            self.assertEqual(st_ov, 200)
            ov_by_id = {x["id"]: x for x in b_ov["nodes"]}
            self.assertEqual(ov_by_id["win-hb"]["health"], "tunnel_down")
            self.assertTrue(ov_by_id["win-hb"]["process_online"])
            self.assertTrue(ov_by_id["win-hb"]["heartbeat_fresh"])
            self.assertGreaterEqual(b_ov["counts"]["total"], 3)

            # Local dispatch via /api/nodes/local-node/api/status -> 200
            st_loc, _, b_loc = self._call_json(port, "GET", "/api/nodes/local-node/api/status", headers=self._admin_hdr())
            self.assertEqual(st_loc, 200)
            self.assertTrue(b_loc["ok"])

            # Remote proxy to 530 HTML -> wrapped 530 gateway_error
            st_530, _, b_530 = self._call_json(port, "GET", "/api/nodes/remote-530/api/status", headers=self._admin_hdr())
            self.assertEqual(st_530, 530)
            self.assertTrue(b_530["gateway_error"])
            self.assertEqual(b_530["http_status"], 530)

            # Verify remote mock received CF-Access headers & browser + cf-opt-hub User-Agent
            last_req = self.mock_remote.requests[-1]
            ua = last_req["headers"].get("User-Agent", "")
            self.assertTrue(ua.startswith("Mozilla/5.0 ") and "cf-opt-hub/" in ua, f"unexpected User-Agent: {ua!r}")
            self.assertEqual(last_req["headers"].get("Cf-Access-Client-Id") or last_req["headers"].get("CF-Access-Client-Id"), "cf-id-1")

            # Blocked proxy subpath -> 403
            st_blk, _, _ = self._call_json(port, "GET", "/api/nodes/local-node/api/hub/overview", headers=self._admin_hdr())
            self.assertEqual(st_blk, 403)

            # Cross-node management domain preemption guard -> 403
            st_cnf, _, _ = self._call_json(
                port,
                "POST",
                "/api/nodes/local-node/api/routes/upsert",
                body={"hostname": "ssh-remote.example.com", "service": "http://127.0.0.1:8080"},
                headers=self._admin_hdr(),
            )
            self.assertEqual(st_cnf, 403)

            # Delete test nodes cleanly
            for nid in ("local-node", "remote-530", "win-hb"):
                st_del, _, _ = self._call_json(port, "POST", "/api/hub/nodes/delete", body={"id": nid}, headers=self._admin_hdr())
                self.assertEqual(st_del, 200)

    def test_06_dns_ipv6_suppression_and_exports_and_discovery(self) -> None:
        # Contracts #24, #25, #29: UDP DNS A/AAAA/upstream, exports, service discovery
        for dns_port in (self.py_dns_port, self.go_dns_port):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(3.0)
                # Managed domain A -> 104.16.1.1
                s.sendto(_build_dns_query("nas.example.com", 1, txid=0x1111), ("127.0.0.1", dns_port))
                pkt_a, _ = s.recvfrom(4096)
                txid_a, _, _, an_a, ips_a = _parse_dns_header_and_answers(pkt_a)
                self.assertEqual(txid_a, 0x1111)
                self.assertEqual(an_a, 1)
                self.assertEqual(ips_a, ["104.16.1.1"])

                # Managed domain AAAA -> ANCOUNT=0 (IPv6 suppression)
                s.sendto(_build_dns_query("nas.example.com", 28, txid=0x2222), ("127.0.0.1", dns_port))
                pkt_aaaa, _ = s.recvfrom(4096)
                txid_4a, _, _, an_4a, ips_4a = _parse_dns_header_and_answers(pkt_aaaa)
                self.assertEqual(txid_4a, 0x2222)
                self.assertEqual(an_4a, 0)
                self.assertEqual(ips_4a, [])

                # Unmanaged domain -> Go honors CF_OPT_UPSTREAM_DNS (mock DNS 93.184.216.34);
                # Python main.py ignores CF_OPT_UPSTREAM_DNS and forwards to system/public upstream.
                s.sendto(_build_dns_query("unrelated.org", 1, txid=0x3333), ("127.0.0.1", dns_port))
                pkt_up, _ = s.recvfrom(4096)
                txid_up, _, _, an_up, ips_up = _parse_dns_header_and_answers(pkt_up)
                self.assertEqual(txid_up, 0x3333)
                self.assertGreaterEqual(an_up, 1)
                self.assertNotIn("104.16.1.1", ips_up)
                if dns_port == self.go_dns_port:
                    self.assertEqual(ips_up, ["93.184.216.34"])

        # Export endpoints match across Python and Go
        for fmt in ("hosts", "clash", "surge"):
            st_py, _, raw_py = self._call(self.py_port, "GET", f"/api/export/{fmt}", headers=self._admin_hdr())
            st_go, _, raw_go = self._call(self.go_port, "GET", f"/api/export/{fmt}", headers=self._admin_hdr())
            self.assertEqual(st_py, 200)
            self.assertEqual(st_go, 200)
            txt_py = raw_py.decode("utf-8").replace(f":{self.py_dns_port}", ":<DNS_PORT>")
            txt_go = raw_go.decode("utf-8").replace(f":{self.go_dns_port}", ":<DNS_PORT>")
            self.assertEqual(txt_py, txt_go, f"export {fmt} mismatch")
            self.assertIn("nas.example.com", txt_go)
            self.assertIn("extra.example.com", txt_go)

        # Service discovery DTO shape parity
        st_dpy, _, b_dpy = self._call_json(self.py_port, "GET", "/api/services/discover", headers=self._admin_hdr())
        st_dgo, _, b_dgo = self._call_json(self.go_port, "GET", "/api/services/discover", headers=self._admin_hdr())
        self.assertEqual(st_dpy, 200)
        self.assertEqual(st_dgo, 200)
        self.assertEqual(set(b_dpy.keys()), set(b_dgo.keys()))
        self.assertIsInstance(b_dgo["services"], list)

    def test_07_cli_version_and_help(self) -> None:
        res = subprocess.run([str(self.go_exe), "version"], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0)
        self.assertIn("2.0.0", res.stdout)


if __name__ == "__main__":
    unittest.main()
