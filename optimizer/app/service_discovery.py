import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urlparse

import config

SENSITIVE_KEYWORDS = (
    "wazuh",
    "crowdsec",
    "opengauss",
    "postgres",
    "redis",
    "mysql",
    "mariadb",
    "mongo",
    "chromium",
    "camofox",
    "openviking",
    "cloudflared",
    "cf-optimizer",
    "sshd",
    "rabbitmq",
)

RECOMMENDED_KEYWORDS = (
    "bdownloader",
    "sub2api",
    "catan",
    "photocaption",
    "astrbot",
    "sillytavern",
    "searxng",
    "homebox",
    "homeassistant",
    "t3fap",
    "dsh-remote",
    "alist",
    "openlist",
    "jellyfin",
    "emby",
    "plex",
    "immich",
    "memos",
    "navidrome",
    "qbittorrent",
    "gitea",
    "openwebui",
    "lobechat",
    "new-api",
    "one-api",
    "ollama",
    "code-server",
)

HOST_NET_CONTAINER_PORTS = {
    "homeassistant": (8123, "http", "Home Assistant 智能家居", "ha"),
}

KNOWN_HOST_PORTS = {
    5666: ("飞牛 fnOS Web 面板 (HTTP)", "http", "recommended", "nas"),
    5667: ("飞牛 fnOS Web 面板 (HTTPS)", "https", "recommended", "nas-https"),
    22: ("本机 SSH 远程登录", "ssh", "sensitive", "ssh"),
    3389: ("Windows 远程桌面 (RDP)", "rdp", "sensitive", "rdp"),
    18099: ("CF Optimizer 优选控制面板", "http", "sensitive", "cf-opt"),
    80: ("宿主机 HTTP (Nginx/Web)", "http", "other", "web"),
    443: ("宿主机 HTTPS (Nginx/Web)", "https", "other", "web-tls"),
    8123: ("Home Assistant", "http", "recommended", "ha"),
    11434: ("Ollama 本地大模型 API", "http", "recommended", "ollama"),
    3000: ("本地 Web / Dev 服务 (:3000)", "http", "recommended", "web-3000"),
    5173: ("Vite 前端开发服务 (:5173)", "http", "recommended", "vite"),
    8080: ("本地 Web / API 服务 (:8080)", "http", "recommended", "app-8080"),
    8888: ("本地 Web 服务 (:8888)", "http", "recommended", "app-8888"),
}

NOISY_SYSTEM_PORTS = {21, 53, 111, 135, 139, 445, 2049, 5353, 20241, 18053, 5900, 7000}
HTTPS_HINT_PORTS = {443, 5667, 8443, 9443}


def _slugify(name: str) -> str:
    s = re.sub(r"[^a-z0-9-]+", "-", name.lower()).strip("-")
    s = re.sub(r"-{2,}", "-", s)
    return s[:32] or "app"


def parse_proc_net_tcp(content: str) -> Set[int]:
    ports: Set[int] = set()
    lines = content.splitlines()
    for line in lines[1:]:
        parts = line.split()
        if len(parts) < 4:
            continue
        if parts[3].upper() != "0A":
            continue
        local_addr = parts[1]
        if ":" not in local_addr:
            continue
        try:
            port = int(local_addr.rsplit(":", 1)[1], 16)
            if 1 <= port <= 65535:
                ports.add(port)
        except ValueError:
            continue
    return ports


def parse_lsof_output(content: str) -> Dict[int, str]:
    """Parse macOS `lsof -nP -iTCP -sTCP:LISTEN` output into {port: proc_name}."""
    result: Dict[int, str] = {}
    lines = content.splitlines()
    port_re = re.compile(r":(\d+)(?:\s+\(LISTEN\))?$")
    for line in lines[1:]:
        parts = line.split()
        if len(parts) < 9:
            continue
        cmd = parts[0].replace("\\x20", " ").strip()
        # Look for TCP column like *:8080 or 127.0.0.1:18099 followed by (LISTEN)
        text_tail = " ".join(parts[8:])
        m = re.search(r"[^\s]+:(\d+)\s+\(LISTEN\)", text_tail)
        if not m:
            m = port_re.search(parts[-1])
        if not m:
            continue
        try:
            port = int(m.group(1))
            if 1 <= port <= 65535 and port not in result:
                result[port] = cmd
        except ValueError:
            continue
    return result


def parse_tasklist_csv(content: str) -> Dict[int, str]:
    """Parse `tasklist /FO CSV /NH` into {pid: image_name}."""
    pids: Dict[int, str] = {}
    for line in content.splitlines():
        line = line.strip()
        if not line or not line.startswith('"'):
            continue
        cols = [c.strip('"') for c in line.split('","')]
        if len(cols) >= 2:
            try:
                pids[int(cols[1])] = cols[0]
            except ValueError:
                continue
    return pids


def parse_netstat_output(
    content: str, pid_names: Optional[Dict[int, str]] = None
) -> Dict[int, str]:
    """Parse Windows `netstat -ano -p tcp` output into {port: proc_name}."""
    result: Dict[int, str] = {}
    for raw in content.splitlines():
        line = raw.strip()
        if not line.upper().startswith("TCP"):
            continue
        parts = line.split()
        if len(parts) < 5:
            continue
        local_addr, state, pid_s = parts[1], parts[3].upper(), parts[4]
        if state not in ("LISTENING", "LISTEN"):
            continue
        if ":" not in local_addr:
            continue
        try:
            port = int(local_addr.rsplit(":", 1)[1])
            pid = int(pid_s)
        except ValueError:
            continue
        if 1 <= port <= 65535 and port not in result:
            proc = (pid_names or {}).get(pid, "")
            result[port] = proc
    return result


def read_host_listening_ports(platform_name: Optional[str] = None) -> Dict[int, str]:
    plat = (platform_name or sys.platform).lower()
    ports: Dict[int, str] = {}

    if plat.startswith("linux"):
        for path in (Path("/proc/net/tcp"), Path("/proc/net/tcp6")):
            try:
                if path.exists():
                    for p in parse_proc_net_tcp(path.read_text(encoding="utf-8", errors="ignore")):
                        ports.setdefault(p, "")
            except Exception:
                continue
        return ports

    if plat == "darwin":
        lsof_bin = shutil.which("lsof") or "/usr/sbin/lsof"
        if Path(lsof_bin).exists():
            try:
                res = subprocess.run(
                    [lsof_bin, "-nP", "-iTCP", "-sTCP:LISTEN"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                return parse_lsof_output(res.stdout)
            except Exception:
                return {}
        return {}

    if plat.startswith("win") or os.name == "nt":
        try:
            pid_names: Dict[int, str] = {}
            try:
                tl = subprocess.run(
                    ["tasklist", "/FO", "CSV", "/NH"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                if tl.returncode == 0:
                    pid_names = parse_tasklist_csv(tl.stdout)
            except Exception:
                pass
            ns = subprocess.run(
                ["netstat", "-ano", "-p", "tcp"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if ns.returncode == 0:
                return parse_netstat_output(ns.stdout, pid_names=pid_names)
        except Exception:
            return {}

    return ports


def _classify_container(name: str, image: str, port: int) -> str:
    hay = f"{name} {image}".lower()
    if any(k in hay for k in SENSITIVE_KEYWORDS):
        return "sensitive"
    if any(k in hay for k in RECOMMENDED_KEYWORDS):
        return "recommended"
    if port in (80, 443, 3000, 3001, 5000, 5173, 8000, 8080, 8088, 8090, 8888, 9000, 11434):
        return "recommended"
    return "other"


def _extract_route_port_map(routes: List[Dict[str, Any]]) -> Dict[int, List[str]]:
    by_port: Dict[int, List[str]] = {}
    for r in routes:
        parsed = urlparse(r.get("service", ""))
        host = (parsed.hostname or "").lower()
        if host not in ("127.0.0.1", "localhost", "::1", "host.docker.internal"):
            continue
        port = parsed.port
        if port is None:
            port = 443 if parsed.scheme == "https" else (80 if parsed.scheme == "http" else None)
        if port:
            by_port.setdefault(port, []).append(r["hostname"])
    return by_port


def discover_services(
    docker_client: Optional[Any] = None,
    routes: Optional[List[Dict[str, Any]]] = None,
    containers_override: Optional[List[Dict[str, Any]]] = None,
    host_ports_override: Optional[Any] = None,
    desktop_mode: Optional[bool] = None,
) -> List[Dict[str, Any]]:
    exposed_by_port = _extract_route_port_map(routes or [])
    if host_ports_override is None:
        host_port_map = read_host_listening_ports()
    elif isinstance(host_ports_override, dict):
        host_port_map = {int(k): str(v or "") for k, v in host_ports_override.items()}
    else:
        host_port_map = {int(k): "" for k in host_ports_override}

    use_desktop = config.DESKTOP_MODE if desktop_mode is None else desktop_mode
    target_host = "host.docker.internal" if use_desktop else "127.0.0.1"

    if containers_override is not None:
        containers = containers_override
    else:
        try:
            containers = docker_client.list_containers() if docker_client else []
        except Exception:
            containers = []

    items: List[Dict[str, Any]] = []
    claimed_ports: Set[int] = set()

    for c in containers:
        raw_name = ((c.get("Names") or [""])[0]).lstrip("/")
        image = c.get("Image") or ""
        status = c.get("Status") or c.get("State") or ""
        net_mode = (c.get("HostConfig") or {}).get("NetworkMode") or ""

        tcp_ports: Dict[int, int] = {}
        for p in c.get("Ports") or []:
            if (p.get("Type") or "tcp").lower() != "tcp":
                continue
            pub = p.get("PublicPort")
            priv = p.get("PrivatePort")
            if pub:
                tcp_ports[int(pub)] = int(priv or pub)

        if not tcp_ports and net_mode == "host":
            for key, (hport, scheme, desc, slug) in HOST_NET_CONTAINER_PORTS.items():
                if key in raw_name.lower() or key in image.lower():
                    if not host_port_map or hport in host_port_map:
                        claimed_ports.add(hport)
                        items.append(
                            {
                                "id": f"docker:{raw_name}:{hport}",
                                "name": raw_name,
                                "description": desc,
                                "source": "docker",
                                "image": image,
                                "status": status,
                                "port": hport,
                                "scheme": scheme,
                                "service": f"{scheme}://{target_host}:{hport}",
                                "suggested_slug": slug,
                                "category": "recommended",
                                "exposed_hostnames": exposed_by_port.get(hport, []),
                            }
                        )
            continue

        multi = len(tcp_ports) > 1
        for pub_port, priv_port in sorted(tcp_ports.items()):
            claimed_ports.add(pub_port)
            scheme = "https" if pub_port in HTTPS_HINT_PORTS else "http"
            cat = _classify_container(raw_name, image, pub_port)
            slug = _slugify(f"{raw_name}-{pub_port}" if multi else raw_name)
            items.append(
                {
                    "id": f"docker:{raw_name}:{pub_port}",
                    "name": f"{raw_name} (:{pub_port})" if multi else raw_name,
                    "description": f"Docker 容器 · 内部端口 {priv_port}",
                    "source": "docker",
                    "image": image,
                    "status": status,
                    "port": pub_port,
                    "scheme": scheme,
                    "service": f"{scheme}://{target_host}:{pub_port}",
                    "suggested_slug": slug,
                    "category": cat,
                    "exposed_hostnames": exposed_by_port.get(pub_port, []),
                }
            )

    for port in sorted(host_port_map):
        if port in claimed_ports or port in NOISY_SYSTEM_PORTS:
            continue
        proc_name = host_port_map[port]
        if port in KNOWN_HOST_PORTS:
            label, scheme, cat, slug = KNOWN_HOST_PORTS[port]
            if proc_name and port not in (22, 3389, 5666, 5667, 18099):
                label = f"{proc_name} (:{port})"
            items.append(
                {
                    "id": f"host:{port}",
                    "name": label,
                    "description": f"宿主机监听端口 :{port}" + (f" · 进程 {proc_name}" if proc_name else ""),
                    "source": "host",
                    "image": proc_name or "host-service",
                    "status": "LISTEN",
                    "port": port,
                    "scheme": scheme,
                    "service": f"{scheme}://{target_host}:{port}",
                    "suggested_slug": _slugify(proc_name) if (proc_name and port not in KNOWN_HOST_PORTS) else slug,
                    "category": cat,
                    "exposed_hostnames": exposed_by_port.get(port, []),
                }
            )
        elif port < 30000:
            scheme = "https" if port in HTTPS_HINT_PORTS else "http"
            cat = _classify_container(proc_name, proc_name, port) if proc_name else "other"
            name = f"{proc_name} (:{port})" if proc_name else f"宿主机端口 :{port}"
            slug = _slugify(f"{proc_name}-{port}" if proc_name else f"svc-{port}")
            items.append(
                {
                    "id": f"host:{port}",
                    "name": name,
                    "description": f"宿主机 TCP 监听端口" + (f" · 进程 {proc_name}" if proc_name else ""),
                    "source": "host",
                    "image": proc_name or "host-port",
                    "status": "LISTEN",
                    "port": port,
                    "scheme": scheme,
                    "service": f"{scheme}://{target_host}:{port}",
                    "suggested_slug": slug,
                    "category": cat,
                    "exposed_hostnames": exposed_by_port.get(port, []),
                }
            )

    order = {"recommended": 0, "other": 1, "sensitive": 2}
    items.sort(key=lambda x: (order.get(x["category"], 9), not bool(x["exposed_hostnames"]), x["port"]))
    return items
