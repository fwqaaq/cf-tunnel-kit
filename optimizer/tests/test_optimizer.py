import hashlib
import hmac
import json
import os
import socket
import struct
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
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

from unittest import mock

import config
from config import AuthManager, StateStore, ensure_hub_secret, resolve_docker_socket
from dns_server import PreferredDNSServer, build_dns_response, parse_dns_question
from engine import OperationTracker, OptimizerEngine
from routes_mgr import (
    RoutesManager,
    build_remote_ingress_payload,
    normalize_hostname,
    parse_argo_cert_token,
    parse_config_yml,
    render_config_yml,
    validate_service_url,
)
from runtime_ctrl import NativeProcessController, build_cloudflared_args
from service_discovery import (
    discover_services,
    parse_lsof_output,
    parse_netstat_output,
    parse_proc_net_tcp,
    parse_tasklist_csv,
)
from tunnel_mgr import TunnelManager, render_edge_env
from tunnel_scanner import parse_prometheus_metrics, select_best_edges, should_auto_switch
from web import create_server

SCRIPTS_DIR = Path(__file__).resolve().parent.parent.parent / "scripts"
if not SCRIPTS_DIR.exists():
    SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
import install as installer  # noqa: E402


def _make_dns_query(domain: str, qtype: int = 1, txid: int = 0x1234) -> bytes:
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
    return header + qname + struct.pack("!HH", qtype, 1)


class FakeDocker:
    def __init__(self, fail=False):
        self.restarts = 0
        self.fail = fail

    def restart_container(self, name, stop_timeout=5):
        self.restarts += 1
        if self.fail:
            return False, "mock restart error"
        return True, "restarted"


class OptimizerUnitTests(unittest.TestCase):
    def test_render_edge_env_validation(self):
        out = render_edge_env("http2", "4", ["198.41.200.33:7844", "2606:4700:a8::1"])
        self.assertIn("CF_PROTOCOL=http2", out)
        self.assertIn("CF_EDGE_IP_VERSION=4", out)
        self.assertIn("CF_EDGES=198.41.200.33:7844,[2606:4700:a8::1]:7844", out)

        with self.assertRaises(ValueError):
            render_edge_env("badproto", "auto", [])
        with self.assertRaises(ValueError):
            render_edge_env("auto", "auto", ["198.41.200.33:7844; rm -rf /"])

    def test_prometheus_parser(self):
        sample = """
cloudflared_tunnel_ha_connections 4
cloudflared_tunnel_total_requests 42
cloudflared_tunnel_request_errors 1
cloudflared_tunnel_server_locations{connection_id="0",edge_location="lax07"} 1
cloudflared_tunnel_server_locations{connection_id="1",edge_location="lax13"} 1
quic_client_smoothed_rtt{conn_index="0"} 180
quic_client_smoothed_rtt{conn_index="1"} 200
"""
        m = parse_prometheus_metrics(sample)
        self.assertTrue(m["reachable"])
        self.assertEqual(m["ha_connections"], 4)
        self.assertEqual(m["avg_smoothed_rtt_ms"], 190.0)
        self.assertEqual(m["protocol_detected"], "quic")
        self.assertEqual(len(m["locations"]), 2)

    def test_hysteresis_and_cooldown(self):
        cands = [
            {"region": "region1", "family": "v4", "endpoint": "198.41.192.1:7844", "avg_ms": 170.0, "jitter_ms": 1.0, "loss_pct": 0.0, "ok": True},
            {"region": "region2", "family": "v4", "endpoint": "198.41.200.1:7844", "avg_ms": 172.0, "jitter_ms": 1.0, "loss_pct": 0.0, "ok": True},
            {"region": "region1", "family": "v4", "endpoint": "198.41.192.2:7844", "avg_ms": 180.0, "jitter_ms": 1.0, "loss_pct": 0.0, "ok": True},
            {"region": "region2", "family": "v4", "endpoint": "198.41.200.2:7844", "avg_ms": 200.0, "jitter_ms": 1.0, "loss_pct": 0.0, "ok": True},
        ]
        best = select_best_edges(cands, "4", count=2)
        settings = {"tunnel_improve_threshold_ms": 15.0, "tunnel_cooldown_min": 30, "tunnel_degraded_rtt_ms": 280.0}
        live_ok = {"reachable": True, "ha_connections": 4, "avg_smoothed_rtt_ms": 185.0}

        ok, _ = should_auto_switch({"mode": "manual", "active_edges": ["198.41.200.2:7844"]}, settings, cands, best, live_ok, now_ts=10000)
        self.assertFalse(ok)

        ok, _ = should_auto_switch({"mode": "auto", "active_edges": ["198.41.200.2:7844"], "last_switch_at": 9500}, settings, cands, best, live_ok, now_ts=10000)
        self.assertFalse(ok)

        ok, _ = should_auto_switch({"mode": "auto", "active_edges": ["198.41.200.2:7844"], "last_switch_at": 5000}, settings, cands, best, live_ok, now_ts=10000)
        self.assertTrue(ok)

        ok, _ = should_auto_switch({"mode": "auto", "active_edges": ["198.41.192.2:7844"], "last_switch_at": 5000}, settings, cands, best, live_ok, now_ts=10000)
        self.assertFalse(ok)

        ok, _ = should_auto_switch({"mode": "auto", "active_edges": ["198.41.192.2:7844"], "last_switch_at": 9990}, settings, cands, best, {"reachable": True, "ha_connections": 1}, now_ts=10000)
        self.assertTrue(ok)

    def test_tunnel_manager_success_and_rollback(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            store = StateStore(p / "state.json")
            fake_docker = FakeDocker()
            mgr = TunnelManager(
                config_dir=p,
                verify_host="nas.example.com",
                docker_client=fake_docker,
                metrics_reader=lambda _url: {"reachable": True, "ha_connections": 4, "avg_smoothed_rtt_ms": 178.0},
                http_prober=lambda _h, _ip: (True, 200),
            )
            res = mgr.apply(store, "manual", "http2", "4", ["198.41.200.33:7844"], "test", verify_timeout=2)
            self.assertTrue(res["ok"])
            self.assertFalse(res["rolled_back"])
            self.assertIn("CF_EDGES=198.41.200.33:7844", (p / "edge.env").read_text())

            mgr_fail = TunnelManager(
                config_dir=p,
                verify_host="nas.example.com",
                docker_client=fake_docker,
                metrics_reader=lambda _url: {"reachable": True, "ha_connections": 0},
                http_prober=lambda _h, _ip: (False, 0),
            )
            res2 = mgr_fail.apply(store, "manual", "quic", "4", ["198.51.100.1:7844"], "bad edge", verify_timeout=2)
            self.assertFalse(res2["ok"])
            self.assertTrue(res2["rolled_back"])
            self.assertIn("CF_EDGES=198.41.200.33:7844", (p / "edge.env").read_text())
            self.assertIn("CF_PROTOCOL=http2", (p / "edge.env").read_text())

    def test_dns_packet_encoding_and_ipv6_suppression(self):
        q_a = _make_dns_query("nas.example.com", qtype=1)
        parsed = parse_dns_question(q_a)
        self.assertIsNotNone(parsed)
        _, _, qname, qtype, _, qend = parsed
        self.assertEqual(qname, "nas.example.com")
        self.assertEqual(qtype, 1)

        resp_a = build_dns_response(q_a, qend, 1, "162.159.135.42", ttl=60)
        txid, _, _, an, _, _ = struct.unpack("!HHHHHH", resp_a[:12])
        self.assertEqual(txid, 0x1234)
        self.assertEqual(an, 1)
        self.assertEqual(resp_a[-4:], socket.inet_pton(socket.AF_INET, "162.159.135.42"))

        q_aaaa = _make_dns_query("nas.example.com", qtype=28)
        _, _, _, _, _, qend6 = parse_dns_question(q_aaaa)
        resp_aaaa = build_dns_response(q_aaaa, qend6, 28, "162.159.135.42", ttl=60)
        _, _, _, an6, _, _ = struct.unpack("!HHHHHH", resp_aaaa[:12])
        self.assertEqual(an6, 0)

    def test_auth_manager(self):
        auth = AuthManager(password="s3cr3t!", token="tok_abc", cookie_secret="sec")
        self.assertTrue(auth.verify_password("s3cr3t!"))
        self.assertFalse(auth.verify_password("wrong"))
        self.assertTrue(auth.verify_bearer("Bearer tok_abc"))
        self.assertFalse(auth.verify_bearer("Bearer bad"))

        cval = auth.issue_session_value(now_ts=1000)
        self.assertTrue(auth.verify_session_cookie(f"cf_opt_session={cval}", now_ts=1500))
        self.assertFalse(auth.verify_session_cookie(f"cf_opt_session={cval}", now_ts=1000 + auth.TTL_SECONDS + 10))
        self.assertFalse(auth.verify_session_cookie(f"cf_opt_session={cval}tamper", now_ts=1500))

    def test_routes_yml_parse_render_and_validation(self):
        h, warn = normalize_hostname("sub2api", "example.com")
        self.assertEqual(h, "sub2api.example.com")
        self.assertEqual(warn, "")

        h2, warn2 = normalize_hostname("a.b.example.com", "example.com")
        self.assertEqual(h2, "a.b.example.com")
        self.assertIn("Universal SSL", warn2)

        with self.assertRaises(ValueError):
            normalize_hostname("example.com", "example.com")
        with self.assertRaises(ValueError):
            normalize_hostname("evil.other.org", "example.com")
        with self.assertRaises(ValueError):
            validate_service_url("http://127.0.0.1:8080\n  - service: bad")
        with self.assertRaises(ValueError):
            validate_service_url("ftp://127.0.0.1:21")

        self.assertEqual(validate_service_url("https://127.0.0.1:5667"), "https://127.0.0.1:5667")

        sample_yml = """tunnel: 00000000-0000-0000-0000-000000000000
credentials-file: /etc/cloudflared/00000000-0000-0000-0000-000000000000.json

ingress:
  - hostname: nas.example.com
    service: http://127.0.0.1:5666
  - hostname: tls.example.com
    service: https://127.0.0.1:5667
    originRequest:
      noTLSVerify: true
      httpHostHeader: nas.local
  - service: http_status:404
"""
        parsed = parse_config_yml(sample_yml)
        self.assertEqual(parsed["tunnel"], "00000000-0000-0000-0000-000000000000")
        self.assertEqual(len(parsed["routes"]), 2)
        self.assertTrue(parsed["routes"][1]["no_tls_verify"])
        self.assertEqual(parsed["routes"][1]["http_host_header"], "nas.local")

        rerendered = render_config_yml(parsed)
        reparsed = parse_config_yml(rerendered)
        self.assertEqual(reparsed["routes"], parsed["routes"])
        self.assertIn("- service: http_status:404", rerendered)

    def test_routes_manager_upsert_protected_and_rollback(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            (p / "config.yml").write_text(
                "tunnel: tid-1\ncredentials-file: /etc/cloudflared/tid-1.json\n\ningress:\n"
                "  - hostname: nas.example.com\n    service: http://127.0.0.1:5666\n"
                "  - hostname: cf-opt.example.com\n    service: http://127.0.0.1:18099\n"
                "  - service: http_status:404\n",
                encoding="utf-8",
            )
            store = StateStore(p / "state.json")
            fake_docker = FakeDocker()
            dns_calls = []

            mgr = RoutesManager(
                config_dir=p,
                base_domain="example.com",
                docker_client=fake_docker,
                metrics_reader=lambda _u: {"reachable": True, "ha_connections": 4},
                validator=lambda _b, _y: (True, "OK"),
                dns_router=lambda _b, _c, _t, h, ov: (dns_calls.append((h, ov)) or (True, "Added CNAME")),
            )

            res_prot = mgr.delete_route(store, "cf-opt.example.com", confirm_protected=False)
            self.assertFalse(res_prot["ok"])
            self.assertTrue(res_prot.get("needs_confirm"))

            res_add = mgr.upsert_route(store, "sub2api", "http://127.0.0.1:18080", bind_dns=True, verify_timeout=2)
            self.assertTrue(res_add["ok"])
            self.assertEqual(dns_calls, [("sub2api.example.com", False)])
            self.assertIn("sub2api.example.com", mgr.get_hostnames())

            mgr_fail = RoutesManager(
                config_dir=p,
                base_domain="example.com",
                docker_client=fake_docker,
                metrics_reader=lambda _u: {"reachable": True, "ha_connections": 0},
                validator=lambda _b, _y: (True, "OK"),
                dns_router=lambda _b, _c, _t, h, ov: (True, "OK"),
            )
            res_rb = mgr_fail.delete_route(store, "sub2api.example.com", verify_timeout=2)
            self.assertFalse(res_rb["ok"])
            self.assertTrue(res_rb["rolled_back"])
            self.assertIn("sub2api.example.com", mgr.get_hostnames())

    def test_service_discovery_and_dynamic_dns_hosts(self):
        proc_sample = (
            "  sl  local_address rem_address   st\n"
            "   0: 00000000:1622 00000000:0000 0A\n"
            "   1: 00000000:0016 00000000:0000 0A\n"
            "   2: 00000000:1FBB 00000000:0000 0A\n"
        )
        ports = parse_proc_net_tcp(proc_sample)
        self.assertEqual(ports, {5666, 22, 8123})

        containers = [
            {
                "Names": ["/sub2api"],
                "Image": "weishaw/sub2api:latest",
                "Status": "Up 6 days",
                "HostConfig": {"NetworkMode": "bridge"},
                "Ports": [{"PublicPort": 18080, "PrivatePort": 8080, "Type": "tcp"}],
            },
            {
                "Names": ["/crowdsec_web_ui"],
                "Image": "ghcr.io/theduffman85/crowdsec-web-ui:latest",
                "Status": "Up 6 days",
                "HostConfig": {"NetworkMode": "bridge"},
                "Ports": [{"PublicPort": 7480, "PrivatePort": 3000, "Type": "tcp"}],
            },
            {
                "Names": ["/homeassistant"],
                "Image": "ghcr.nju.edu.cn/hasscc/hacn:stable",
                "Status": "Up 6 days",
                "HostConfig": {"NetworkMode": "host"},
                "Ports": [],
            },
        ]
        routes = [{"hostname": "nas.example.com", "service": "http://127.0.0.1:5666"}]
        svcs = discover_services(routes=routes, containers_override=containers, host_ports_override=ports)
        by_port = {s["port"]: s for s in svcs}
        self.assertEqual(by_port[18080]["category"], "recommended")
        self.assertEqual(by_port[7480]["category"], "sensitive")
        self.assertEqual(by_port[8123]["name"], "homeassistant")
        self.assertEqual(by_port[5666]["exposed_hostnames"], ["nas.example.com"])

        dynamic_hosts = ["nas.example.com"]
        dns_srv = PreferredDNSServer(port=0, managed_hosts=lambda: dynamic_hosts, get_active_ip=lambda: "104.17.145.203")
        dynamic_hosts.append("sub2api.example.com")
        q = _make_dns_query("sub2api.example.com", qtype=1)
        resp = dns_srv.handle_packet(q)
        self.assertIsNotNone(resp)
        self.assertEqual(resp[-4:], socket.inet_pton(socket.AF_INET, "104.17.145.203"))

    def test_web_static_assets_and_auth(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            store = StateStore(p / "state.json")
            auth = AuthManager(password="pw", token="tok123", cookie_secret="sec")
            tmgr = TunnelManager(config_dir=p, docker_client=FakeDocker())
            rmgr = RoutesManager(config_dir=p, base_domain="example.com", docker_client=FakeDocker())
            eng = OptimizerEngine(store=store, tunnel_mgr=tmgr, routes_mgr=rmgr)
            srv = create_server(0, auth, store, eng, web_dir=WEB_DIR)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            try:
                for path, expected_ct in (
                    ("/", "text/html"),
                    ("/styles.css", "text/css"),
                    ("/app.js", "application/javascript"),
                    ("/healthz", "application/json"),
                ):
                    req_s = urllib.request.Request(
                        f"http://127.0.0.1:{port}{path}",
                        headers={"Connection": "close"},
                    )
                    with opener.open(req_s, timeout=3) as resp:
                        self.assertEqual(resp.status, 200)
                        self.assertIn(expected_ct, resp.headers.get("Content-Type", ""))

                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/routes",
                    headers={"Authorization": "Bearer tok123", "Connection": "close"},
                )
                with opener.open(req, timeout=3) as resp:
                    self.assertEqual(resp.status, 200)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_macos_lsof_and_windows_netstat_discovery(self):
        lsof_sample = (
            "COMMAND   PID   USER   FD   TYPE DEVICE SIZE/OFF NODE NAME\n"
            "ollama   1234  user   10u  IPv4 0xabc       0t0  TCP 127.0.0.1:11434 (LISTEN)\n"
            "node     5678  user   12u  IPv6 0xdef       0t0  TCP *:3000 (LISTEN)\n"
        )
        lsof_ports = parse_lsof_output(lsof_sample)
        self.assertEqual(lsof_ports, {11434: "ollama", 3000: "node"})

        tasklist_sample = '"python.exe","4200","Console","1","25,000 K"\r\n"ollama.exe","8812","Console","1","100,000 K"\r\n'
        pids = parse_tasklist_csv(tasklist_sample)
        self.assertEqual(pids, {4200: "python.exe", 8812: "ollama.exe"})

        netstat_sample = (
            "\r\nActive Connections\r\n\r\n"
            "  Proto  Local Address          Foreign Address        State           PID\r\n"
            "  TCP    0.0.0.0:3389           0.0.0.0:0              LISTENING       4200\r\n"
            "  TCP    127.0.0.1:11434        0.0.0.0:0              LISTENING       8812\r\n"
            "  TCP    [::]:8080              [::]:0                 LISTENING       4200\r\n"
        )
        win_ports = parse_netstat_output(netstat_sample, pid_names=pids)
        self.assertEqual(win_ports[3389], "python.exe")
        self.assertEqual(win_ports[11434], "ollama.exe")
        self.assertEqual(win_ports[8080], "python.exe")

        svcs = discover_services(
            routes=[],
            containers_override=[],
            host_ports_override=win_ports,
            desktop_mode=True,
        )
        by_port = {s["port"]: s for s in svcs}
        self.assertEqual(by_port[3389]["scheme"], "rdp")
        self.assertEqual(by_port[3389]["service"], "rdp://host.docker.internal:3389")
        self.assertEqual(by_port[11434]["service"], "http://host.docker.internal:11434")
        self.assertEqual(by_port[11434]["category"], "recommended")

    def test_native_process_controller_and_args(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            cfg_dir = p / "config"
            data_dir = p / "state"
            cfg_dir.mkdir()
            (cfg_dir / "config.yml").write_text("tunnel: t1\ningress:\n  - service: http_status:404\n", encoding="utf-8")
            (cfg_dir / "edge.env").write_text(
                "CF_PROTOCOL=http2\nCF_EDGE_IP_VERSION=4\nCF_EDGES=198.41.200.33:7844,[2606:4700:a8::1]:7844\n",
                encoding="utf-8",
            )
            args = build_cloudflared_args(cfg_dir, "http://127.0.0.1:20241/metrics")
            self.assertIn("--protocol", args)
            self.assertIn("http2", args)
            self.assertIn("--edge-ip-version", args)
            self.assertIn("4", args)
            self.assertIn("198.41.200.33:7844", args)
            self.assertIn("[2606:4700:a8::1]:7844", args)
            self.assertEqual(args[-1], "run")

            ctrl = NativeProcessController(
                cloudflared_bin=sys.executable,
                config_dir=cfg_dir,
                data_dir=data_dir,
                extra_args=["-c", "import time; time.sleep(30)"],
            )
            try:
                ok, _ = ctrl.start()
                self.assertTrue(ok)
                self.assertTrue(ctrl.is_running())
                old_pid = ctrl._proc.pid
                ok2, _ = ctrl.restart_container()
                self.assertTrue(ok2)
                self.assertTrue(ctrl.is_running())
                self.assertNotEqual(ctrl._proc.pid, old_pid)
            finally:
                ctrl.stop()
                self.assertFalse(ctrl.is_running())

    def test_installer_platform_matrix(self):
        combos = [
            ("Linux", "x86_64", "linux", "amd64", "cloudflared-linux-amd64", "cfst_linux_amd64.tar.gz"),
            ("Linux", "aarch64", "linux", "arm64", "cloudflared-linux-arm64", "cfst_linux_arm64.tar.gz"),
            ("Darwin", "arm64", "darwin", "arm64", "cloudflared-darwin-arm64.tgz", "cfst_darwin_arm64.zip"),
            ("Darwin", "x86_64", "darwin", "amd64", "cloudflared-darwin-amd64.tgz", "cfst_darwin_amd64.zip"),
            ("Windows", "AMD64", "windows", "amd64", "cloudflared-windows-amd64.exe", "cfst_windows_amd64.zip"),
            ("Windows", "ARM64", "windows", "arm64", "cloudflared-windows-amd64.exe", "cfst_windows_arm64.zip"),
        ]
        for sys_s, mach_s, exp_os, exp_arch, exp_cfd, exp_cfst in combos:
            os_n, arch_n = installer.detect_platform(sys_s, mach_s)
            self.assertEqual((os_n, arch_n), (exp_os, exp_arch))
            assets = installer.resolve_release_assets(os_n, arch_n)
            self.assertTrue(assets["cloudflared_url"].endswith(exp_cfd))
            self.assertEqual(assets["cfst_asset"], exp_cfst)

    def test_resolve_docker_socket_without_home(self):
        with mock.patch("config.env_str", return_value=""), mock.patch("config.Path.home", side_effect=RuntimeError("no home")):
            sock = resolve_docker_socket()
            self.assertEqual(sock, "/var/run/docker.sock")

    def test_docker_client_restart_kill_fallback(self):
        from docker_api import DockerClient

        cli = DockerClient("/nonexistent.sock")
        calls = []

        def fake_ok(method, path, timeout=20.0):
            calls.append((method, path))
            return 204, ""

        with mock.patch.object(cli, "_request", side_effect=fake_ok):
            ok, _ = cli.restart_container("cloudflared", stop_timeout=5)
            self.assertTrue(ok)
            self.assertEqual(calls, [("POST", "/containers/cloudflared/stop?t=5"), ("POST", "/containers/cloudflared/start")])

        calls.clear()

        def fake_timeout(method, path, timeout=20.0):
            calls.append((method, path))
            if "/stop" in path:
                raise TimeoutError("stop stalled")
            return 204, ""

        with mock.patch.object(cli, "_request", side_effect=fake_timeout):
            ok, _ = cli.restart_container("cloudflared", stop_timeout=5)
            self.assertTrue(ok)
            self.assertEqual(
                calls,
                [
                    ("POST", "/containers/cloudflared/stop?t=5"),
                    ("POST", "/containers/cloudflared/kill"),
                    ("POST", "/containers/cloudflared/start"),
                ],
            )

    def test_remote_managed_tunnel_config_sync(self):
        import base64
        import json

        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            tok_raw = base64.b64encode(
                json.dumps({"accountID": "acc123", "apiToken": "tok456", "zoneID": "z789"}).encode("utf-8")
            ).decode("ascii")
            cert_path = p / "cert.pem"
            cert_path.write_text(
                f"-----BEGIN ARGO TUNNEL TOKEN-----\n{tok_raw}\n-----END ARGO TUNNEL TOKEN-----\n",
                encoding="utf-8",
            )
            parsed_tok = parse_argo_cert_token(cert_path)
            self.assertEqual(parsed_tok["account_id"], "acc123")
            self.assertEqual(parsed_tok["api_token"], "tok456")

            sample_parsed = {
                "routes": [
                    {"hostname": "app.example.com", "service": "https://127.0.0.1:8443", "no_tls_verify": True, "http_host_header": "app.local"}
                ]
            }
            payload = build_remote_ingress_payload(sample_parsed, {"warp-routing": {"enabled": True}})
            self.assertTrue(payload["config"]["warp-routing"]["enabled"])
            self.assertEqual(payload["config"]["ingress"][0]["originRequest"], {"noTLSVerify": True, "httpHostHeader": "app.local"})
            self.assertEqual(payload["config"]["ingress"][-1], {"service": "http_status:404"})

            (p / "config.yml").write_text(
                "tunnel: 11111111-1111-1111-1111-111111111111\n"
                "credentials-file: /etc/cloudflared/11111111-1111-1111-1111-111111111111.json\n\n"
                "ingress:\n  - hostname: cf-opt.example.com\n    service: http://127.0.0.1:18099\n  - service: http_status:404\n",
                encoding="utf-8",
            )
            store = StateStore(p / "state.json")
            fake_docker = FakeDocker()
            sync_calls = []

            mgr_sync_fail = RoutesManager(
                config_dir=p,
                base_domain="example.com",
                docker_client=fake_docker,
                metrics_reader=lambda _u: {"reachable": True, "ha_connections": 4},
                validator=lambda _b, _y: (True, "OK"),
                dns_router=lambda _b, _c, _t, h, ov: (True, "OK"),
                remote_syncer=lambda _c, cfg: (sync_calls.append(len(cfg.get("routes") or [])) or (False, "api err")),
            )
            res_fail = mgr_sync_fail.upsert_route(store, "web", "http://127.0.0.1:8080", bind_dns=False, verify_timeout=2)
            self.assertFalse(res_fail["ok"])
            self.assertTrue(res_fail["rolled_back"])
            self.assertNotIn("web.example.com", mgr_sync_fail.get_hostnames())

            sync_calls.clear()
            mgr_sync_ok = RoutesManager(
                config_dir=p,
                base_domain="example.com",
                docker_client=fake_docker,
                metrics_reader=lambda _u: {"reachable": True, "ha_connections": 4},
                validator=lambda _b, _y: (True, "OK"),
                dns_router=lambda _b, _c, _t, h, ov: (True, "OK"),
                remote_syncer=lambda _c, cfg: (sync_calls.append(len(cfg.get("routes") or [])) or (True, "synced")),
            )
            res_ok = mgr_sync_ok.upsert_route(store, "web", "http://127.0.0.1:8080", bind_dns=False, verify_timeout=2)
            self.assertTrue(res_ok["ok"])
            self.assertEqual(sync_calls, [2])
            self.assertIn("web.example.com", mgr_sync_ok.get_hostnames())

    def test_p1_hub_hmac_signature_nonce_and_ensure_secret(self):
        hub_secret = "0123456789abcdef" * 4
        auth = AuthManager(
            password="pw",
            token="tok_local",
            cookie_secret="csec",
            hub_secret=hub_secret,
            local_token_only=True,
        )

        def sign_headers(method: str, path_q: str, body: bytes, ts: int, nonce: str, secret: str = hub_secret):
            body_hash = hashlib.sha256(body).hexdigest()
            canonical = f"{ts}\n{nonce}\n{method.upper()}\n{path_q}\n{body_hash}"
            sig = hmac.new(secret.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()
            return {
                "X-CF-Hub-Ts": str(ts),
                "X-CF-Hub-Nonce": nonce,
                "X-CF-Hub-Sig": sig,
                "X-CF-Hub-Actor": "hub-oracle",
            }

        now_ts = 1700000000
        body = b'{"mode":"auto"}'
        hdrs = sign_headers("POST", "/api/tunnel/select?async=1", body, now_ts, "nonce-1")
        ok, err = auth.verify_hub_signature(hdrs, "POST", "/api/tunnel/select?async=1", body, now_ts=now_ts + 5)
        self.assertTrue(ok)
        self.assertEqual(err, "ok")

        # Replay with same nonce must fail
        ok2, err2 = auth.verify_hub_signature(hdrs, "POST", "/api/tunnel/select?async=1", body, now_ts=now_ts + 6)
        self.assertFalse(ok2)
        self.assertEqual(err2, "replay_detected")

        # Body tamper must fail
        hdrs_tamper = sign_headers("POST", "/api/tunnel/select?async=1", body, now_ts, "nonce-2")
        ok3, err3 = auth.verify_hub_signature(hdrs_tamper, "POST", "/api/tunnel/select?async=1", b'{"mode":"manual"}', now_ts=now_ts)
        self.assertFalse(ok3)
        self.assertEqual(err3, "unauthorized")

        # Clock skew > 60s must fail
        hdrs_skew = sign_headers("GET", "/api/status", b"", now_ts - 120, "nonce-3")
        ok4, err4 = auth.verify_hub_signature(hdrs_skew, "GET", "/api/status", b"", now_ts=now_ts)
        self.assertFalse(ok4)
        self.assertEqual(err4, "clock_skew")

        # Bearer allowed locally, rejected when CF-Connecting-IP or CF-Ray is present
        self.assertTrue(auth.verify_bearer("Bearer tok_local", headers={"Host": "127.0.0.1:18099"}))
        self.assertFalse(
            auth.verify_bearer(
                "Bearer tok_local",
                headers={"CF-Connecting-IP": "203.0.113.10"},
            )
        )
        self.assertFalse(
            auth.verify_bearer(
                "Bearer tok_local",
                headers={"CF-Ray": "8f1234567890abcd-SJC"},
            )
        )

        # ensure_hub_secret preserves existing lines and creates 64-hex CF_OPT_HUB_SECRET
        with tempfile.TemporaryDirectory() as td:
            auth_env = Path(td) / "auth.env"
            auth_env.write_text(
                "CF_OPT_PASSWORD=pass123\nCF_OPT_TOKEN=tok123\nCF_OPT_COOKIE_SECRET=csec123\n",
                encoding="utf-8",
            )
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("CF_OPT_HUB_SECRET", None)
                gen1 = ensure_hub_secret(auth_env)
                self.assertEqual(len(gen1), 64)
                content = auth_env.read_text(encoding="utf-8")
                self.assertIn("CF_OPT_PASSWORD=pass123", content)
                self.assertIn("CF_OPT_TOKEN=tok123", content)
                self.assertIn(f"CF_OPT_HUB_SECRET={gen1}", content)

                # Calling again reuses the existing secret
                os.environ.pop("CF_OPT_HUB_SECRET", None)
                gen2 = ensure_hub_secret(auth_env)
                self.assertEqual(gen1, gen2)

    def test_p1_operation_tracker(self):
        tracker = OperationTracker(max_size=3, ttl_sec=60)
        op1 = tracker.submit("tunnel/select", lambda: {"ok": True, "mode": "auto"}, delay_sec=0.01, actor="hub-oracle")
        op2 = tracker.submit("routes/upsert", lambda: {"ok": False, "error": "boom"}, delay_sec=0.01)

        deadline = time.monotonic() + 3.0
        res1 = None
        res2 = None
        while time.monotonic() < deadline:
            res1 = tracker.get(op1)
            res2 = tracker.get(op2)
            if res1 and res1["status"] != "running" and res2 and res2["status"] != "running":
                break
            time.sleep(0.02)

        self.assertIsNotNone(res1)
        self.assertEqual(res1["status"], "done")
        self.assertEqual(res1["actor"], "hub-oracle")
        self.assertTrue(res1["result"]["ok"])

        self.assertIsNotNone(res2)
        self.assertEqual(res2["status"], "failed")
        self.assertEqual(res2["error"], "boom")

        # Max size pruning keeps most recent 3
        op3 = tracker.submit("op3", lambda: {"ok": True}, delay_sec=0.0)
        op4 = tracker.submit("op4", lambda: {"ok": True}, delay_sec=0.0)
        time.sleep(0.05)
        present = [op_id for op_id in (op1, op2, op3, op4) if tracker.get(op_id) is not None]
        self.assertEqual(len(present), 3)

    def test_p1_web_auth_ratelimit_hmac_versions_and_async_ops(self):
        hub_secret = "abcdef0123456789" * 4
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            (p / "config.yml").write_text(
                "tunnel: 11111111-1111-1111-1111-111111111111\n"
                "credentials-file: /etc/cloudflared/11111111-1111-1111-1111-111111111111.json\n\n"
                "ingress:\n"
                "  - hostname: cf-opt.example.com\n"
                "    service: http://127.0.0.1:18099\n"
                "  - service: http_status:404\n",
                encoding="utf-8",
            )
            store = StateStore(p / "state.json")
            auth = AuthManager(
                password="pw",
                token="tok123",
                cookie_secret="sec",
                hub_secret=hub_secret,
                local_token_only=True,
            )
            fake_docker = FakeDocker()
            tmgr = TunnelManager(
                config_dir=p,
                verify_host="nas.example.com",
                docker_client=fake_docker,
                metrics_reader=lambda _u: {"reachable": True, "ha_connections": 4, "avg_smoothed_rtt_ms": 150.0},
                http_prober=lambda _h, _ip: (True, 200),
            )
            rmgr = RoutesManager(
                config_dir=p,
                base_domain="example.com",
                docker_client=fake_docker,
                metrics_reader=lambda _u: {"reachable": True, "ha_connections": 4},
                validator=lambda _b, _y: (True, "OK"),
                dns_router=lambda _b, _c, _t, h, ov: (True, "OK"),
            )
            eng = OptimizerEngine(store=store, tunnel_mgr=tmgr, routes_mgr=rmgr)
            srv = create_server(0, auth, store, eng, web_dir=WEB_DIR)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

            def http_call(method: str, path_q: str, body_obj=None, headers=None):
                data = json.dumps(body_obj).encode("utf-8") if body_obj is not None else None
                hdrs = {"Connection": "close"}
                if data is not None:
                    hdrs["Content-Type"] = "application/json"
                if headers:
                    hdrs.update(headers)
                req = urllib.request.Request(f"http://127.0.0.1:{port}{path_q}", data=data, headers=hdrs, method=method)
                try:
                    with opener.open(req, timeout=5) as resp:
                        return resp.status, dict(resp.headers), json.loads(resp.read().decode("utf-8"))
                except urllib.error.HTTPError as exc:
                    return exc.code, dict(exc.headers), json.loads(exc.read().decode("utf-8"))

            def hub_call(method: str, path_q: str, body_obj=None, ts_offset: int = 0, nonce: str | None = None, actor: str = "hub-oracle"):
                raw = json.dumps(body_obj).encode("utf-8") if body_obj is not None else b""
                ts = int(time.time()) + ts_offset
                nc = nonce or f"n-{time.time_ns()}"
                bhash = hashlib.sha256(raw).hexdigest()
                canon = f"{ts}\n{nc}\n{method.upper()}\n{path_q}\n{bhash}"
                sig = hmac.new(hub_secret.encode("utf-8"), canon.encode("utf-8"), hashlib.sha256).hexdigest()
                hdrs = {
                    "Connection": "close",
                    "X-CF-Hub-Ts": str(ts),
                    "X-CF-Hub-Nonce": nc,
                    "X-CF-Hub-Sig": sig,
                    "X-CF-Hub-Actor": actor,
                }
                if body_obj is not None:
                    hdrs["Content-Type"] = "application/json"
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}{path_q}",
                    data=raw if body_obj is not None else None,
                    headers=hdrs,
                    method=method,
                )
                try:
                    with opener.open(req, timeout=5) as resp:
                        return resp.status, json.loads(resp.read().decode("utf-8"))
                except urllib.error.HTTPError as exc:
                    return exc.code, json.loads(exc.read().decode("utf-8"))

            try:
                # 1. /api/auth/check and /api/status return version fields
                st_chk, _, chk_body = http_call("GET", "/api/auth/check")
                self.assertEqual(st_chk, 200)
                self.assertFalse(chk_body["authenticated"])
                self.assertEqual(chk_body["app_version"], config.APP_VERSION)
                self.assertEqual(chk_body["api_version"], 2)
                self.assertFalse(chk_body["hub_enabled"])

                st_stat, _, stat_body = http_call(
                    "GET",
                    "/api/status",
                    headers={"Authorization": "Bearer tok123"},
                )
                self.assertEqual(st_stat, 200)
                self.assertEqual(stat_body["app_version"], config.APP_VERSION)
                self.assertEqual(stat_body["api_version"], 2)
                self.assertIn("cf-opt.example.com", stat_body["protected_hosts"])

                # 2. Public CF-Connecting-IP rejects static Bearer token
                st_pub, _, _ = http_call(
                    "GET",
                    "/api/routes",
                    headers={
                        "Authorization": "Bearer tok123",
                        "CF-Connecting-IP": "198.51.100.77",
                    },
                )
                self.assertEqual(st_pub, 401)

                # 3. Login rate limit: 5 failures -> 6th gets 429
                for _ in range(5):
                    st_bad, _, _ = http_call(
                        "POST",
                        "/api/login",
                        {"password": "wrong"},
                        headers={"CF-Connecting-IP": "198.51.100.55"},
                    )
                    self.assertEqual(st_bad, 401)

                st_429, hdr_429, body_429 = http_call(
                    "POST",
                    "/api/login",
                    {"password": "pw"},
                    headers={"CF-Connecting-IP": "198.51.100.55"},
                )
                self.assertEqual(st_429, 429)
                self.assertIn("Retry-After", hdr_429)
                self.assertGreater(body_429["retry_after"], 0)

                # Another IP can still login; X-Forwarded-Proto: https adds Secure
                st_ok_https, hdr_https, _ = http_call(
                    "POST",
                    "/api/login",
                    {"password": "pw"},
                    headers={
                        "CF-Connecting-IP": "198.51.100.56",
                        "X-Forwarded-Proto": "https",
                    },
                )
                self.assertEqual(st_ok_https, 200)
                self.assertIn("Secure", hdr_https.get("Set-Cookie", ""))

                # Plain HTTP login does not include Secure
                st_ok_http, hdr_http, _ = http_call(
                    "POST",
                    "/api/login",
                    {"password": "pw"},
                    headers={"CF-Connecting-IP": "198.51.100.57"},
                )
                self.assertEqual(st_ok_http, 200)
                self.assertNotIn("Secure", hdr_http.get("Set-Cookie", ""))

                # 4. Hub HMAC auth: clock skew, replay, and valid async ops
                st_skew, skew_body = hub_call("GET", "/api/status", ts_offset=-120)
                self.assertEqual(st_skew, 401)
                self.assertEqual(skew_body["error"], "clock_skew")
                self.assertIn("server_ts", skew_body)

                st_rep1, _ = hub_call("GET", "/api/status", nonce="fixed-nonce-1")
                self.assertEqual(st_rep1, 200)
                st_rep2, rep_body = hub_call("GET", "/api/status", nonce="fixed-nonce-1")
                self.assertEqual(st_rep2, 401)
                self.assertEqual(rep_body["error"], "replay_detected")

                # 5. Async tunnel/select: invalid params -> 400 sync; valid -> 202 + op_id -> poll /api/ops/<op_id>
                st_tbad, _ = hub_call("POST", "/api/tunnel/select?async=1", {"mode": "invalid"})
                self.assertEqual(st_tbad, 400)

                st_tok, tok_body = hub_call(
                    "POST",
                    "/api/tunnel/select?async=1",
                    {"mode": "manual", "protocol": "http2", "ip_version": "4", "edges": ["198.41.200.33:7844"], "verify_timeout": 1},
                )
                self.assertEqual(st_tok, 202)
                self.assertTrue(tok_body["async"])
                op_id_t = tok_body["op_id"]

                op_res_t = None
                for _ in range(40):
                    st_op, op_res_t = hub_call("GET", f"/api/ops/{op_id_t}")
                    self.assertEqual(st_op, 200)
                    if op_res_t["status"] != "running":
                        break
                    time.sleep(0.05)
                self.assertEqual(op_res_t["status"], "done")
                self.assertTrue(op_res_t["result"]["ok"])

                # 6. Async routes/upsert & routes/delete + actor audit trail
                st_u, u_body = hub_call(
                    "POST",
                    "/api/routes/upsert?async=1",
                    {"hostname": "api", "service": "http://127.0.0.1:8080", "bind_dns": False, "verify_timeout": 1},
                )
                self.assertEqual(st_u, 202)
                op_id_u = u_body["op_id"]
                op_res_u = None
                for _ in range(40):
                    _, op_res_u = hub_call("GET", f"/api/ops/{op_id_u}")
                    if op_res_u["status"] != "running":
                        break
                    time.sleep(0.05)
                self.assertEqual(op_res_u["status"], "done")
                self.assertTrue(op_res_u["result"]["ok"])
                self.assertIn("api.example.com", rmgr.get_hostnames())

                # Verify actor prefix in store history
                hist = store.snapshot().get("history", [])
                self.assertTrue(any(h.get("actor") == "hub-oracle" and "[hub-oracle]" in h.get("detail", "") for h in hist))

                st_d, d_body = hub_call(
                    "POST",
                    "/api/routes/delete?async=1",
                    {"hostname": "api.example.com", "verify_timeout": 1},
                )
                self.assertEqual(st_d, 202)
                op_id_d = d_body["op_id"]
                op_res_d = None
                for _ in range(40):
                    _, op_res_d = hub_call("GET", f"/api/ops/{op_id_d}")
                    if op_res_d["status"] != "running":
                        break
                    time.sleep(0.05)
                self.assertEqual(op_res_d["status"], "done")
                self.assertTrue(op_res_d["result"]["ok"])
                self.assertNotIn("api.example.com", rmgr.get_hostnames())

                # 404 on unknown op_id
                st_404, _ = hub_call("GET", "/api/ops/nonexistent_op_id")
                self.assertEqual(st_404, 404)
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
