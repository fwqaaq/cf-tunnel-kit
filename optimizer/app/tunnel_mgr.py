import ipaddress
import os
import re
import subprocess
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import config
from docker_api import DockerClient
from runtime_ctrl import DockerController
from tunnel_scanner import read_cloudflared_metrics

VALID_PROTOCOLS = {"auto", "quic", "http2"}
VALID_IP_VERSIONS = {"auto", "4", "6"}
EDGE_V4_RE = re.compile(r"^([0-9]{1,3}(?:\.[0-9]{1,3}){3}):([0-9]{1,5})$")
EDGE_V6_RE = re.compile(r"^\[([0-9a-fA-F:]+)\]:([0-9]{1,5})$")


def validate_edge_endpoint(endpoint: str) -> str:
    ep = endpoint.strip()
    m4 = EDGE_V4_RE.match(ep)
    if m4:
        ip_s, port_s = m4.group(1), m4.group(2)
        ipaddress.IPv4Address(ip_s)
        port = int(port_s)
        if not (1 <= port <= 65535):
            raise ValueError(f"invalid port in {ep}")
        return f"{ip_s}:{port}"
    m6 = EDGE_V6_RE.match(ep)
    if m6:
        ip_s, port_s = m6.group(1), m6.group(2)
        ipaddress.IPv6Address(ip_s)
        port = int(port_s)
        if not (1 <= port <= 65535):
            raise ValueError(f"invalid port in {ep}")
        return f"[{ip_s}]:{port}"
    try:
        addr = ipaddress.ip_address(ep)
        if isinstance(addr, ipaddress.IPv6Address):
            return f"[{addr}]:7844"
        return f"{addr}:7844"
    except ValueError as exc:
        raise ValueError(f"invalid edge endpoint: {endpoint}") from exc


def render_edge_env(
    protocol: str = "auto",
    ip_version: str = "auto",
    edges: Optional[List[str]] = None,
) -> str:
    proto = (protocol or "auto").strip().lower()
    if proto not in VALID_PROTOCOLS:
        raise ValueError(f"invalid protocol: {protocol}")
    ipv = (ip_version or "auto").strip().lower()
    if ipv not in VALID_IP_VERSIONS:
        raise ValueError(f"invalid ip_version: {ip_version}")
    validated_edges = [validate_edge_endpoint(e) for e in (edges or []) if e.strip()]
    return (
        f"CF_PROTOCOL={proto}\n"
        f"CF_EDGE_IP_VERSION={ipv}\n"
        f"CF_EDGES={','.join(validated_edges)}\n"
    )


def _atomic_write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".env.tmp")
    tmp.write_text(content, encoding="utf-8")
    os.replace(tmp, path)


def _probe_public_http(host: str, eyeball_ip: str = "") -> Tuple[bool, int]:
    env = {
        k: v
        for k, v in os.environ.items()
        if k.lower() not in {"http_proxy", "https_proxy", "all_proxy"}
    }
    ips_to_try = []
    if eyeball_ip:
        ips_to_try.append(eyeball_ip)
    for fallback in ("162.159.135.42", "108.162.198.1", "172.64.52.164"):
        if fallback not in ips_to_try:
            ips_to_try.append(fallback)

    for ip in ips_to_try:
        is_v6 = ":" in ip
        resolve_val = f"{host}:443:[{ip}]" if is_v6 else f"{host}:443:{ip}"
        cmd = [
            config.CURL_BIN,
            "-6" if is_v6 else "-4",
            "-sS",
            "-o",
            os.devnull,
            "-w",
            "%{http_code}",
            "--max-time",
            "5",
            "--resolve",
            resolve_val,
            f"https://{host}/",
        ]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=7, env=env)
            code = int(res.stdout.strip() or "0")
            if code == 200:
                return True, code
        except Exception:
            continue
    return False, 0


class TunnelManager:
    def __init__(
        self,
        config_dir: Path,
        container_name: str = "cloudflared",
        metrics_url: str = "http://127.0.0.1:20241/metrics",
        verify_host: str = "nas.example.com",
        docker_client: Optional[Any] = None,
        controller: Optional[Any] = None,
        metrics_reader: Optional[Callable[[str], Dict[str, Any]]] = None,
        http_prober: Optional[Callable[[str, str], Tuple[bool, int]]] = None,
    ):
        self.config_dir = config_dir
        self.edge_env_path = config_dir / "edge.env"
        self.edge_bak_path = config_dir / "edge.env.bak"
        self.container_name = container_name
        self.metrics_url = metrics_url
        self.verify_host = verify_host
        self.docker = controller or docker_client or DockerController(container_name=container_name)
        self.read_metrics = metrics_reader or read_cloudflared_metrics
        self.probe_http = http_prober or _probe_public_http

    def apply(
        self,
        store,
        mode: str,
        protocol: str,
        ip_version: str,
        edges: List[str],
        reason: str,
        verify_timeout: int = 15,
        skip_http_check: bool = False,
        actor: str = "",
    ) -> Dict[str, Any]:
        if mode not in {"auto", "manual", "cf-default"}:
            return {"ok": False, "rolled_back": False, "error": f"invalid mode: {mode}"}

        try:
            effective_edges = (
                []
                if mode == "cf-default"
                else [validate_edge_endpoint(e) for e in edges if e.strip()]
            )
            new_content = render_edge_env(protocol, ip_version, effective_edges)
        except ValueError as exc:
            return {"ok": False, "rolled_back": False, "error": str(exc)}

        had_prev = self.edge_env_path.exists()
        prev_content = (
            self.edge_env_path.read_text(encoding="utf-8")
            if had_prev
            else render_edge_env("auto", "auto", [])
        )
        _atomic_write(self.edge_bak_path, prev_content)
        _atomic_write(self.edge_env_path, new_content)

        ok_restart, msg = self.docker.restart_container(self.container_name)
        if not ok_restart:
            self._rollback(prev_content)
            store.add_history("tunnel", "rollback", f"restart failed ({msg}), restored backup", ok=False, actor=actor)
            return {"ok": False, "rolled_back": True, "error": msg}

        deadline = time.monotonic() + verify_timeout
        last_metrics: Dict[str, Any] = {}
        connected = False
        while time.monotonic() < deadline:
            time.sleep(1.0)
            last_metrics = self.read_metrics(self.metrics_url)
            if last_metrics.get("reachable") and last_metrics.get("ha_connections", 0) >= 2:
                connected = True
                break

        http_ok = True
        http_code = 200
        if connected and not skip_http_check:
            snap = store.snapshot()
            eyeball_ip = snap.get("eyeball", {}).get("active_ip", "")
            http_ok, http_code = self.probe_http(self.verify_host, eyeball_ip)

        if not connected or not http_ok:
            err = (
                f"ha_connections={last_metrics.get('ha_connections', 0)} (<2) after {verify_timeout}s"
                if not connected
                else f"HTTPS verify failed (code={http_code}) on {self.verify_host}"
            )
            self._rollback(prev_content)
            now_ts = int(time.time())
            store.update(lambda s: s["tunnel"].update({"last_rollback_at": now_ts, "last_error": err}))
            store.add_history(
                "tunnel",
                "rollback",
                f"切换失败（{err}），已自动回滚至上一次健康配置",
                ok=False,
                actor=actor,
            )
            return {
                "ok": False,
                "rolled_back": True,
                "error": err,
                "metrics": last_metrics,
            }

        now_ts = int(time.time())

        def _commit(s: Dict[str, Any]) -> None:
            t = s["tunnel"]
            t["mode"] = mode
            t["protocol"] = protocol
            t["ip_version"] = ip_version
            t["active_edges"] = effective_edges
            t["locked_edges"] = effective_edges if mode == "manual" else []
            t["last_switch_at"] = now_ts
            t["last_error"] = ""
            t["live_metrics"] = last_metrics

        store.update(_commit)
        edge_desc = ", ".join(effective_edges) if effective_edges else "Cloudflare 默认自动发现"
        store.add_history(
            "tunnel",
            "switch",
            f"[{mode}] proto={protocol} ip={ip_version} edges=[{edge_desc}] ({reason})",
            ok=True,
            actor=actor,
        )
        return {
            "ok": True,
            "rolled_back": False,
            "active_edges": effective_edges,
            "protocol": protocol,
            "ip_version": ip_version,
            "metrics": last_metrics,
        }

    def _rollback(self, prev_content: str) -> None:
        _atomic_write(self.edge_env_path, prev_content)
        self.docker.restart_container(self.container_name)
