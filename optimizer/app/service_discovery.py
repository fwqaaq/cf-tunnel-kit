import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urlparse

from docker_api import DockerClient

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
)

HOST_NET_CONTAINER_PORTS = {
    "homeassistant": (8123, "http", "Home Assistant 智能家居", "ha"),
}

KNOWN_HOST_PORTS = {
    5666: ("飞牛 fnOS Web 面板 (HTTP)", "http", "recommended", "nas"),
    5667: ("飞牛 fnOS Web 面板 (HTTPS)", "https", "recommended", "nas-https"),
    22: ("NAS SSH 远程登录", "ssh", "sensitive", "ssh"),
    18099: ("CF Optimizer 优选控制面板", "http", "sensitive", "cf-opt"),
    80: ("宿主机 HTTP (Nginx)", "http", "other", "web"),
    443: ("宿主机 HTTPS (Nginx)", "https", "other", "web-tls"),
    8123: ("Home Assistant", "http", "recommended", "ha"),
}

NOISY_SYSTEM_PORTS = {21, 53, 111, 139, 445, 2049, 5353, 20241, 18053}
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


def read_host_listening_ports() -> Set[int]:
    ports: Set[int] = set()
    for path in (Path("/proc/net/tcp"), Path("/proc/net/tcp6")):
        try:
            if path.exists():
                ports |= parse_proc_net_tcp(path.read_text(encoding="utf-8", errors="ignore"))
        except Exception:
            continue
    return ports


def _classify_container(name: str, image: str, port: int) -> str:
    hay = f"{name} {image}".lower()
    if any(k in hay for k in SENSITIVE_KEYWORDS):
        return "sensitive"
    if any(k in hay for k in RECOMMENDED_KEYWORDS):
        return "recommended"
    if port in (80, 443, 3000, 3001, 5000, 8000, 8080, 8088, 8090, 8888, 9000):
        return "recommended"
    return "other"


def _extract_route_port_map(routes: List[Dict[str, Any]]) -> Dict[int, List[str]]:
    by_port: Dict[int, List[str]] = {}
    for r in routes:
        parsed = urlparse(r.get("service", ""))
        host = (parsed.hostname or "").lower()
        if host not in ("127.0.0.1", "localhost", "::1"):
            continue
        port = parsed.port
        if port is None:
            port = 443 if parsed.scheme == "https" else (80 if parsed.scheme == "http" else None)
        if port:
            by_port.setdefault(port, []).append(r["hostname"])
    return by_port


def discover_services(
    docker_client: Optional[DockerClient] = None,
    routes: Optional[List[Dict[str, Any]]] = None,
    containers_override: Optional[List[Dict[str, Any]]] = None,
    host_ports_override: Optional[Set[int]] = None,
) -> List[Dict[str, Any]]:
    exposed_by_port = _extract_route_port_map(routes or [])
    host_ports = host_ports_override if host_ports_override is not None else read_host_listening_ports()

    if containers_override is not None:
        containers = containers_override
    else:
        try:
            dc = docker_client or DockerClient()
            containers = dc.list_containers()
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
                    if not host_ports or hport in host_ports:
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
                                "service": f"{scheme}://127.0.0.1:{hport}",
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
                    "service": f"{scheme}://127.0.0.1:{pub_port}",
                    "suggested_slug": slug,
                    "category": cat,
                    "exposed_hostnames": exposed_by_port.get(pub_port, []),
                }
            )

    for port in sorted(host_ports):
        if port in claimed_ports or port in NOISY_SYSTEM_PORTS:
            continue
        if port in KNOWN_HOST_PORTS:
            label, scheme, cat, slug = KNOWN_HOST_PORTS[port]
            items.append(
                {
                    "id": f"host:{port}",
                    "name": label,
                    "description": f"NAS 宿主机原生监听端口 :{port}",
                    "source": "host",
                    "image": "host-service",
                    "status": "LISTEN",
                    "port": port,
                    "scheme": scheme,
                    "service": f"{scheme}://127.0.0.1:{port}",
                    "suggested_slug": slug,
                    "category": cat,
                    "exposed_hostnames": exposed_by_port.get(port, []),
                }
            )
        elif port < 30000:
            scheme = "https" if port in HTTPS_HINT_PORTS else "http"
            items.append(
                {
                    "id": f"host:{port}",
                    "name": f"宿主机端口 :{port}",
                    "description": "未命名宿主机 TCP 监听端口",
                    "source": "host",
                    "image": "host-port",
                    "status": "LISTEN",
                    "port": port,
                    "scheme": scheme,
                    "service": f"{scheme}://127.0.0.1:{port}",
                    "suggested_slug": f"svc-{port}",
                    "category": "other",
                    "exposed_hostnames": exposed_by_port.get(port, []),
                }
            )

    order = {"recommended": 0, "other": 1, "sensitive": 2}
    items.sort(key=lambda x: (order.get(x["category"], 9), not bool(x["exposed_hostnames"]), x["port"]))
    return items
