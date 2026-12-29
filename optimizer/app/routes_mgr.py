import base64
import ipaddress
import json
import os
import re
import socket
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

import config
from docker_api import DockerClient
from eyeball_scanner import clean_direct_env
from runtime_ctrl import DockerController
from tunnel_scanner import read_cloudflared_metrics

ALLOWED_SCHEMES = {"http", "https", "ssh", "tcp", "rdp"}
LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
HOST_HEADER_RE = re.compile(r"^[a-zA-Z0-9.-]+(?::[0-9]{1,5})?$")


def normalize_hostname(raw: str, base_domain: str = "example.com") -> Tuple[str, str]:
    """Normalize & validate a tunnel hostname under base_domain. Returns (hostname, warning)."""
    bd = base_domain.strip().lower().strip(".")
    val = (raw or "").strip().lower()
    for prefix in ("https://", "http://"):
        if val.startswith(prefix):
            val = val[len(prefix) :]
    val = val.split("/", 1)[0].split(":", 1)[0].strip().rstrip(".")
    if not val:
        raise ValueError("域名不能为空")
    if "." not in val:
        val = f"{val}.{bd}"
    if val == bd:
        raise ValueError(f"请填写子域名（如 app.{bd}），不要直接覆盖根域名 {bd}")
    if not val.endswith(f".{bd}"):
        raise ValueError(f"域名必须属于托管主域 *.{bd}（例如 app.{bd}）")

    labels = val.split(".")
    if len(val) > 253 or any(not LABEL_RE.match(lbl) for lbl in labels):
        raise ValueError(f"非法域名格式: {val}")

    sub = val[: -(len(bd) + 1)]
    warning = ""
    if "." in sub:
        warning = (
            f"注意：{val} 是多级子域名，Cloudflare 免费 Universal SSL 默认仅覆盖一级子域 *.{bd}，"
            f"浏览器可能出现 HTTPS 证书不匹配，建议使用单级子域（如 foo-bar.{bd}）。"
        )
    return val, warning


def validate_service_url(raw: str) -> str:
    val = (raw or "").strip()
    if not val:
        raise ValueError("目标服务地址不能为空")
    if any(ch in val for ch in ("\r", "\n", "\t", " ", "'", '"')):
        raise ValueError("目标服务地址不能包含空白或引号")
    parsed = urlparse(val)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        raise ValueError(
            f"不支持的协议 '{scheme}'，仅支持: {', '.join(sorted(ALLOWED_SCHEMES))}"
        )
    host = parsed.hostname
    if not host:
        raise ValueError(f"目标服务缺少主机地址: {val}")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if any(not LABEL_RE.match(lbl) for lbl in host.lower().split(".")):
            raise ValueError(f"非法目标主机名: {host}")

    port = parsed.port
    if port is None:
        if scheme in ("ssh", "tcp", "rdp"):
            raise ValueError(f"{scheme}:// 必须明确指定端口号（如 {scheme}://127.0.0.1:22）")
    elif not (1 <= port <= 65535):
        raise ValueError(f"端口号超出范围: {port}")

    host_fmt = f"[{host}]" if ":" in host else host
    if port is not None:
        return f"{scheme}://{host_fmt}:{port}"
    return f"{scheme}://{host_fmt}"


def _strip_yaml_quotes(s: str) -> str:
    v = s.strip()
    if len(v) >= 2 and ((v[0] == '"' and v[-1] == '"') or (v[0] == "'" and v[-1] == "'")):
        return v[1:-1]
    return v


def parse_config_yml(text: str) -> Dict[str, Any]:
    tunnel = ""
    credentials_file = ""
    extra_top: List[str] = []
    routes: List[Dict[str, Any]] = []

    in_ingress = False
    cur: Optional[Dict[str, Any]] = None
    in_origin_req = False

    def _flush() -> None:
        nonlocal cur
        if cur and cur.get("hostname") and cur.get("service"):
            routes.append(
                {
                    "hostname": cur["hostname"].strip().lower(),
                    "service": cur["service"].strip(),
                    "no_tls_verify": bool(cur.get("no_tls_verify", False)),
                    "http_host_header": cur.get("http_host_header", "").strip(),
                }
            )
        cur = None

    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if indent == 0:
            if in_ingress:
                _flush()
                in_ingress = False
            if stripped.startswith("ingress:"):
                in_ingress = True
                continue
            if stripped.startswith("tunnel:"):
                tunnel = _strip_yaml_quotes(stripped.split(":", 1)[1])
            elif stripped.startswith("credentials-file:"):
                credentials_file = _strip_yaml_quotes(stripped.split(":", 1)[1])
            else:
                extra_top.append(raw_line)
            continue

        if not in_ingress:
            continue

        if stripped.startswith("- "):
            _flush()
            in_origin_req = False
            cur = {}
            rest = stripped[2:].strip()
            if ":" in rest:
                k, v = rest.split(":", 1)
                k = k.strip()
                v = _strip_yaml_quotes(v)
                if k == "hostname":
                    cur["hostname"] = v
                elif k == "service":
                    cur["service"] = v
            continue

        if cur is None:
            continue

        if stripped.startswith("originRequest:"):
            in_origin_req = True
            continue

        if ":" in stripped:
            k, v = stripped.split(":", 1)
            k = k.strip()
            v = _strip_yaml_quotes(v)
            if in_origin_req and indent >= 6:
                if k == "noTLSVerify":
                    cur["no_tls_verify"] = v.lower() == "true"
                elif k == "httpHostHeader":
                    cur["http_host_header"] = v
            else:
                in_origin_req = False
                if k == "hostname":
                    cur["hostname"] = v
                elif k == "service":
                    cur["service"] = v

    if in_ingress:
        _flush()

    return {
        "tunnel": tunnel,
        "credentials_file": credentials_file,
        "extra_top": extra_top,
        "routes": routes,
    }


def render_config_yml(parsed: Dict[str, Any]) -> str:
    lines: List[str] = []
    if parsed.get("tunnel"):
        lines.append(f"tunnel: {parsed['tunnel']}")
    if parsed.get("credentials_file"):
        lines.append(f"credentials-file: {parsed['credentials_file']}")
    for extra in parsed.get("extra_top") or []:
        lines.append(extra)
    lines.append("")
    lines.append("ingress:")
    for r in parsed.get("routes") or []:
        lines.append(f"  - hostname: {r['hostname']}")
        lines.append(f"    service: {r['service']}")
        no_tls = bool(r.get("no_tls_verify"))
        host_hdr = (r.get("http_host_header") or "").strip()
        if no_tls or host_hdr:
            lines.append("    originRequest:")
            if no_tls:
                lines.append("      noTLSVerify: true")
            if host_hdr:
                lines.append(f"      httpHostHeader: {host_hdr}")
    lines.append("  - service: http_status:404")
    return "\n".join(lines) + "\n"


def probe_service(service_url: str, timeout: float = 2.5) -> Dict[str, Any]:
    try:
        clean_url = validate_service_url(service_url)
    except ValueError as exc:
        return {"ok": False, "tcp_ok": False, "error": str(exc)}

    parsed = urlparse(clean_url)
    scheme = parsed.scheme.lower()
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if scheme == "https" else 80)

    t0 = time.monotonic()
    tcp_ok = False
    tcp_ms = 0.0
    tcp_err = ""
    try:
        af = socket.AF_INET6 if ":" in host else socket.AF_INET
        sock = socket.socket(af, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((host, port))
        tcp_ms = round((time.monotonic() - t0) * 1000.0, 1)
        tcp_ok = True
        sock.close()
    except Exception as exc:
        tcp_err = str(exc)

    if not tcp_ok:
        return {
            "ok": False,
            "tcp_ok": False,
            "service": clean_url,
            "error": f"TCP {host}:{port} 不可达 ({tcp_err})",
        }

    http_code = None
    if scheme in ("http", "https"):
        cmd = [
            config.CURL_BIN,
            "-sS",
            "-o",
            os.devnull,
            "-w",
            "%{http_code}",
            "--max-time",
            str(timeout),
        ]
        if scheme == "https":
            cmd.append("-k")
        cmd.append(f"{clean_url}/")
        try:
            res = subprocess.run(
                cmd, capture_output=True, text=True, timeout=timeout + 2, env=clean_direct_env()
            )
            if res.stdout.strip().isdigit():
                http_code = int(res.stdout.strip())
        except Exception:
            pass

    return {
        "ok": True,
        "tcp_ok": True,
        "service": clean_url,
        "tcp_ms": tcp_ms,
        "http_code": http_code,
    }


def _default_validate_yml(cloudflared_bin: str, yml_path: Path) -> Tuple[bool, str]:
    if not Path(cloudflared_bin).exists():
        return True, "cloudflared binary not mounted, skipped external validate"
    try:
        res = subprocess.run(
            [cloudflared_bin, "tunnel", "--config", str(yml_path), "ingress", "validate"],
            capture_output=True,
            text=True,
            timeout=10,
            env=clean_direct_env(),
        )
        out = (res.stdout + "\n" + res.stderr).strip()
        return (res.returncode == 0), out
    except Exception as exc:
        return False, str(exc)


def _default_route_dns(
    cloudflared_bin: str,
    cert_path: Path,
    tunnel_name: str,
    hostname: str,
    overwrite_dns: bool,
) -> Tuple[bool, str]:
    if not Path(cloudflared_bin).exists():
        return False, f"未找到 {cloudflared_bin}，无法自动绑定 DNS"
    if not cert_path.exists():
        return False, f"未找到 {cert_path}，无法自动绑定 DNS"
    cmd = [
        cloudflared_bin,
        "tunnel",
        "--origincert",
        str(cert_path),
        "route",
        "dns",
    ]
    if overwrite_dns:
        cmd.append("--overwrite-dns")
    cmd.extend([tunnel_name, hostname])
    try:
        res = subprocess.run(
            cmd, capture_output=True, text=True, timeout=25, env=clean_direct_env()
        )
        out = (res.stdout + "\n" + res.stderr).strip()
        if res.returncode == 0:
            return True, out
        return False, out or f"cloudflared route dns exited with {res.returncode}"
    except Exception as exc:
        return False, str(exc)


def _atomic_write(path: Path, content: str) -> None:
    tmp = path.with_suffix(".yml.tmp")
    tmp.write_text(content, encoding="utf-8")
    os.replace(tmp, path)


UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)


def parse_argo_cert_token(cert_path: Path) -> Optional[Dict[str, str]]:
    if not cert_path.exists():
        return None
    try:
        raw = cert_path.read_text(encoding="utf-8", errors="replace")
        b64 = "".join(
            line.strip()
            for line in raw.splitlines()
            if line.strip() and not line.strip().startswith("-----")
        )
        if not b64:
            return None
        b64 += "=" * (-len(b64) % 4)
        payload = json.loads(base64.b64decode(b64).decode("utf-8"))
        if not isinstance(payload, dict):
            return None
        account_id = str(payload.get("accountID") or "").strip()
        api_token = str(payload.get("apiToken") or "").strip()
        zone_id = str(payload.get("zoneID") or "").strip()
        if not account_id or not api_token:
            return None
        return {"account_id": account_id, "api_token": api_token, "zone_id": zone_id}
    except Exception:
        return None


def build_remote_ingress_payload(
    parsed_cfg: Dict[str, Any],
    base_config: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    ingress: List[Dict[str, Any]] = []
    for r in parsed_cfg.get("routes") or []:
        entry: Dict[str, Any] = {
            "hostname": r["hostname"],
            "service": r["service"],
        }
        origin_req: Dict[str, Any] = {}
        if r.get("no_tls_verify"):
            origin_req["noTLSVerify"] = True
        host_hdr = str(r.get("http_host_header") or "").strip()
        if host_hdr:
            origin_req["httpHostHeader"] = host_hdr
        if origin_req:
            entry["originRequest"] = origin_req
        ingress.append(entry)
    ingress.append({"service": "http_status:404"})

    cfg = dict(base_config) if isinstance(base_config, dict) else {}
    if "warp-routing" not in cfg:
        cfg["warp-routing"] = {"enabled": False}
    cfg["ingress"] = ingress
    return {"config": cfg}


def _default_sync_remote_config(
    cert_path: Path,
    parsed_cfg: Dict[str, Any],
) -> Tuple[bool, str]:
    tunnel_id = str(parsed_cfg.get("tunnel") or "").strip()
    if (
        not tunnel_id
        or tunnel_id == "00000000-0000-0000-0000-000000000000"
        or not UUID_RE.match(tunnel_id)
    ):
        return True, "skipped"
    tok = parse_argo_cert_token(cert_path)
    if not tok:
        return True, "skipped"

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    headers = {
        "Authorization": f"Bearer {tok['api_token']}",
        "Content-Type": "application/json",
    }
    base_url = f"https://api.cloudflare.com/client/v4/accounts/{tok['account_id']}/cfd_tunnel/{tunnel_id}"

    try:
        req_meta = urllib.request.Request(base_url, headers=headers, method="GET")
        with opener.open(req_meta, timeout=10) as resp:
            meta = json.loads(resp.read().decode("utf-8", errors="replace"))
        config_src = str((meta.get("result") or {}).get("config_src") or "").strip().lower()
    except Exception as exc:
        return True, f"remote check skipped: {exc}"

    if config_src != "cloudflare":
        return True, "local"

    existing_cfg: Dict[str, Any] = {}
    try:
        req_cfg = urllib.request.Request(f"{base_url}/configurations", headers=headers, method="GET")
        with opener.open(req_cfg, timeout=10) as resp:
            cfg_data = json.loads(resp.read().decode("utf-8", errors="replace"))
        res_obj = cfg_data.get("result") or {}
        if isinstance(res_obj.get("config"), dict):
            existing_cfg = res_obj["config"]
    except Exception:
        existing_cfg = {}

    payload = json.dumps(build_remote_ingress_payload(parsed_cfg, existing_cfg)).encode("utf-8")
    try:
        req_put = urllib.request.Request(
            f"{base_url}/configurations", data=payload, headers=headers, method="PUT"
        )
        with opener.open(req_put, timeout=15) as resp:
            put_data = json.loads(resp.read().decode("utf-8", errors="replace"))
            if 200 <= resp.status < 300 and put_data.get("success") is True:
                return True, "synced"
            return False, f"云端受管隧道配置同步失败: {put_data.get('errors') or put_data}"
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")[:200]
        return False, f"云端受管隧道配置同步失败 (HTTP {exc.code}): {err_body}"
    except Exception as exc:
        return False, f"云端受管隧道配置同步失败: {exc}"


class RoutesManager:
    def __init__(
        self,
        config_dir: Path,
        base_domain: str = "example.com",
        tunnel_name: str = "nas-tunnel",
        cloudflared_bin: str = "/usr/local/bin/cloudflared",
        container_name: str = "cloudflared",
        metrics_url: str = "http://127.0.0.1:20241/metrics",
        protected_hosts: Optional[Set[str]] = None,
        docker_client: Optional[Any] = None,
        controller: Optional[Any] = None,
        metrics_reader: Optional[Callable[[str], Dict[str, Any]]] = None,
        validator: Optional[Callable[[str, Path], Tuple[bool, str]]] = None,
        dns_router: Optional[Callable[[str, Path, str, str, bool], Tuple[bool, str]]] = None,
        remote_syncer: Optional[Callable[[Path, Dict[str, Any]], Tuple[bool, str]]] = None,
    ):
        self.config_dir = config_dir
        self.config_path = config_dir / "config.yml"
        self.backup_path = config_dir / "config.yml.bak"
        self.cert_path = config_dir / "cert.pem"
        self.base_domain = base_domain.strip().lower().strip(".")
        self.tunnel_name = tunnel_name
        self.cloudflared_bin = cloudflared_bin
        self.container_name = container_name
        self.metrics_url = metrics_url
        self.protected_hosts = {
            h.strip().lower()
            for h in (
                protected_hosts
                if protected_hosts is not None
                else {f"cf-opt.{self.base_domain}", f"ssh.{self.base_domain}"}
            )
        }
        self.docker = controller or docker_client or DockerController(container_name=container_name)
        self.read_metrics = metrics_reader or read_cloudflared_metrics
        self.validate_yml = validator or _default_validate_yml
        self.route_dns = dns_router or _default_route_dns
        self.sync_remote = remote_syncer or _default_sync_remote_config

    def _read_parsed(self) -> Tuple[Dict[str, Any], str]:
        if not self.config_path.exists():
            return {"tunnel": "", "credentials_file": "", "extra_top": [], "routes": []}, ""
        raw = self.config_path.read_text(encoding="utf-8")
        return parse_config_yml(raw), raw

    def get_hostnames(self) -> List[str]:
        parsed, _ = self._read_parsed()
        return [r["hostname"] for r in parsed.get("routes") or []]

    def get_protected_hosts(self, routes: Optional[List[Dict[str, Any]]] = None) -> Set[str]:
        prot = set(self.protected_hosts)
        if routes is None:
            parsed, _ = self._read_parsed()
            routes = list(parsed.get("routes") or [])
        port_suffix = f":{config.APP_PORT}"
        for r in routes:
            h = (r.get("hostname") or "").strip().lower()
            svc = (r.get("service") or "").strip().lower()
            if not h:
                continue
            if h == f"cf-opt.{self.base_domain}" or (
                h.startswith("cf-opt-") and h.endswith(f".{self.base_domain}")
            ):
                prot.add(h)
            elif svc.endswith(port_suffix) and (
                "127.0.0.1" in svc or "localhost" in svc or "host.docker.internal" in svc
            ):
                prot.add(h)
        return prot

    def list_routes(self) -> Dict[str, Any]:
        parsed, raw = self._read_parsed()
        routes = parsed.get("routes") or []
        prot = self.get_protected_hosts(routes)
        items = []
        for r in routes:
            item = dict(r)
            item["protected"] = r["hostname"] in prot
            items.append(item)
        return {
            "ok": True,
            "base_domain": self.base_domain,
            "tunnel_name": self.tunnel_name,
            "tunnel_id": parsed.get("tunnel", ""),
            "routes": items,
            "raw_yml": raw,
        }

    def _prepare_upsert(
        self,
        hostname_raw: str,
        service_raw: str,
        orig_hostname: str = "",
        no_tls_verify: bool = False,
        http_host_header: str = "",
        confirm_protected: bool = False,
    ) -> Dict[str, Any]:
        try:
            hostname, warning = normalize_hostname(hostname_raw, self.base_domain)
            service = validate_service_url(service_raw)
            host_hdr = (http_host_header or "").strip()
            if host_hdr and not HOST_HEADER_RE.match(host_hdr):
                raise ValueError(f"非法 httpHostHeader: {host_hdr}")
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}

        parsed, prev_raw = self._read_parsed()
        routes = list(parsed.get("routes") or [])
        prot = self.get_protected_hosts(routes)
        if hostname == f"cf-opt.{self.base_domain}" or (
            hostname.startswith("cf-opt-") and hostname.endswith(f".{self.base_domain}")
        ):
            prot.add(hostname)

        orig = (orig_hostname or "").strip().lower()
        if ((orig and orig in prot) or hostname in prot) and not confirm_protected:
            return {
                "ok": False,
                "needs_confirm": True,
                "error": f"{orig or hostname} 为核心管理/SSH 保护路由，修改前请勾选二次确认",
            }

        existing_idx = next((i for i, r in enumerate(routes) if r["hostname"] == hostname), None)
        orig_idx = next((i for i, r in enumerate(routes) if orig and r["hostname"] == orig), None)

        if orig and orig_idx is None:
            return {"ok": False, "error": f"未找到原路由: {orig}"}
        if orig and orig != hostname and existing_idx is not None:
            return {"ok": False, "error": f"目标域名 {hostname} 已存在，请勿重复绑定"}

        new_entry = {
            "hostname": hostname,
            "service": service,
            "no_tls_verify": bool(no_tls_verify),
            "http_host_header": host_hdr,
        }

        is_new_hostname = existing_idx is None
        if orig_idx is not None:
            routes[orig_idx] = new_entry
        elif existing_idx is not None:
            routes[existing_idx] = new_entry
        else:
            routes.append(new_entry)

        parsed["routes"] = routes
        candidate_yml = render_config_yml(parsed)

        tmp_val = Path(tempfile.gettempdir()) / f"config.yml.validate.{os.getpid()}.{threading.get_ident()}"
        try:
            tmp_val.write_text(candidate_yml, encoding="utf-8")
            val_ok, val_msg = self.validate_yml(self.cloudflared_bin, tmp_val)
        finally:
            try:
                if tmp_val.exists():
                    tmp_val.unlink()
            except Exception:
                pass
        if not val_ok:
            return {"ok": False, "error": f"config.yml 语法校验失败: {val_msg}"}

        return {
            "ok": True,
            "hostname": hostname,
            "service": service,
            "warning": warning,
            "is_new_hostname": is_new_hostname,
            "prev_raw": prev_raw,
            "candidate_yml": candidate_yml,
        }

    def precheck_upsert(
        self,
        hostname_raw: str,
        service_raw: str,
        orig_hostname: str = "",
        no_tls_verify: bool = False,
        http_host_header: str = "",
        confirm_protected: bool = False,
    ) -> Dict[str, Any]:
        res = self._prepare_upsert(
            hostname_raw=hostname_raw,
            service_raw=service_raw,
            orig_hostname=orig_hostname,
            no_tls_verify=no_tls_verify,
            http_host_header=http_host_header,
            confirm_protected=confirm_protected,
        )
        if not res.get("ok"):
            return res
        return {"ok": True, "hostname": res["hostname"], "service": res["service"]}

    def upsert_route(
        self,
        store,
        hostname_raw: str,
        service_raw: str,
        orig_hostname: str = "",
        bind_dns: bool = True,
        overwrite_dns: bool = False,
        no_tls_verify: bool = False,
        http_host_header: str = "",
        confirm_protected: bool = False,
        verify_timeout: int = 15,
        actor: str = "",
    ) -> Dict[str, Any]:
        prep = self._prepare_upsert(
            hostname_raw=hostname_raw,
            service_raw=service_raw,
            orig_hostname=orig_hostname,
            no_tls_verify=no_tls_verify,
            http_host_header=http_host_header,
            confirm_protected=confirm_protected,
        )
        if not prep.get("ok"):
            return prep

        hostname = prep["hostname"]
        service = prep["service"]
        warning = prep["warning"]
        is_new_hostname = prep["is_new_hostname"]
        prev_raw = prep["prev_raw"]
        candidate_yml = prep["candidate_yml"]

        dns_msg = "skipped"
        if bind_dns and (is_new_hostname or overwrite_dns):
            dns_ok, dns_msg = self.route_dns(
                self.cloudflared_bin,
                self.cert_path,
                self.tunnel_name,
                hostname,
                overwrite_dns,
            )
            if not dns_ok:
                hint = ""
                if "already exists" in dns_msg.lower():
                    hint = "（Cloudflare 上已存在同名 DNS 记录；如确认要覆盖指向本 NAS，请勾选「允许覆盖已有同名 DNS 记录」）"
                return {"ok": False, "error": f"DNS 绑定失败: {dns_msg}{hint}"}

        apply_res = self._apply_with_rollback(
            store,
            prev_raw,
            candidate_yml,
            action="upsert",
            detail=f"{hostname} -> {service}" + (f" (DNS: {dns_msg[:60]})" if bind_dns else " (仅本地配置)"),
            verify_timeout=verify_timeout,
            actor=actor,
        )
        if warning and apply_res.get("ok"):
            apply_res["warning"] = warning
        apply_res["hostname"] = hostname
        apply_res["service"] = service
        apply_res["dns"] = dns_msg
        return apply_res

    def _prepare_delete(
        self,
        hostname_raw: str,
        confirm_protected: bool = False,
    ) -> Dict[str, Any]:
        hostname = (hostname_raw or "").strip().lower()
        parsed, prev_raw = self._read_parsed()
        routes = list(parsed.get("routes") or [])
        prot = self.get_protected_hosts(routes)
        if hostname in prot and not confirm_protected:
            return {
                "ok": False,
                "needs_confirm": True,
                "error": f"{hostname} 为核心保护路由，删除会导致面板或 SSH 失联，请先二次确认",
            }

        new_routes = [r for r in routes if r["hostname"] != hostname]
        if len(new_routes) == len(routes):
            return {"ok": False, "error": f"未找到路由: {hostname}"}

        parsed["routes"] = new_routes
        candidate_yml = render_config_yml(parsed)

        tmp_val = Path(tempfile.gettempdir()) / f"config.yml.validate.{os.getpid()}.{threading.get_ident()}"
        try:
            tmp_val.write_text(candidate_yml, encoding="utf-8")
            val_ok, val_msg = self.validate_yml(self.cloudflared_bin, tmp_val)
        finally:
            try:
                if tmp_val.exists():
                    tmp_val.unlink()
            except Exception:
                pass
        if not val_ok:
            return {"ok": False, "error": f"config.yml 语法校验失败: {val_msg}"}

        return {
            "ok": True,
            "hostname": hostname,
            "prev_raw": prev_raw,
            "candidate_yml": candidate_yml,
        }

    def precheck_delete(
        self,
        hostname_raw: str,
        confirm_protected: bool = False,
    ) -> Dict[str, Any]:
        res = self._prepare_delete(hostname_raw=hostname_raw, confirm_protected=confirm_protected)
        if not res.get("ok"):
            return res
        return {"ok": True, "hostname": res["hostname"]}

    def delete_route(
        self,
        store,
        hostname_raw: str,
        confirm_protected: bool = False,
        verify_timeout: int = 15,
        actor: str = "",
    ) -> Dict[str, Any]:
        prep = self._prepare_delete(hostname_raw=hostname_raw, confirm_protected=confirm_protected)
        if not prep.get("ok"):
            return prep

        return self._apply_with_rollback(
            store,
            prep["prev_raw"],
            prep["candidate_yml"],
            action="delete",
            detail=f"移除路由 {prep['hostname']}（公网立即返回 404）",
            verify_timeout=verify_timeout,
            actor=actor,
        )

    def _apply_with_rollback(
        self,
        store,
        prev_raw: str,
        new_raw: str,
        action: str,
        detail: str,
        verify_timeout: int = 15,
        actor: str = "",
    ) -> Dict[str, Any]:
        if prev_raw:
            _atomic_write(self.backup_path, prev_raw)
        _atomic_write(self.config_path, new_raw)

        new_parsed = parse_config_yml(new_raw)
        sync_ok, sync_msg = self.sync_remote(self.cert_path, new_parsed)
        if not sync_ok:
            if prev_raw:
                _atomic_write(self.config_path, prev_raw)
            store.add_history("routes", "rollback", f"{action} 云端同步失败({sync_msg})，已还原 config.yml", ok=False, actor=actor)
            return {"ok": False, "rolled_back": True, "error": sync_msg}

        ok_restart, msg = self.docker.restart_container(self.container_name)
        if not ok_restart:
            if prev_raw:
                _atomic_write(self.config_path, prev_raw)
                try:
                    self.sync_remote(self.cert_path, parse_config_yml(prev_raw))
                except Exception:
                    pass
                self.docker.restart_container(self.container_name)
            store.add_history("routes", "rollback", f"{action} 重启失败({msg})，已还原 config.yml", ok=False, actor=actor)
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

        if not connected:
            if prev_raw:
                _atomic_write(self.config_path, prev_raw)
                try:
                    self.sync_remote(self.cert_path, parse_config_yml(prev_raw))
                except Exception:
                    pass
                self.docker.restart_container(self.container_name)
            err = f"cloudflared 重载后 {verify_timeout}s 内活跃连接={last_metrics.get('ha_connections', 0)} (<2)"
            store.add_history("routes", "rollback", f"{detail} 失败({err})，已自动还原 config.yml", ok=False, actor=actor)
            return {"ok": False, "rolled_back": True, "error": err, "metrics": last_metrics}

        store.add_history("routes", action, detail, ok=True, actor=actor)
        return {"ok": True, "rolled_back": False, "metrics": last_metrics}
