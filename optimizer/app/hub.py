import hashlib
import hmac
import json
import os
import re
import secrets
import socket
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from copy import deepcopy
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

import config


NODE_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")
GATEWAY_ERROR_CODES = {502, 504, 520, 521, 522, 523, 524, 525, 526, 530}

LocalDispatchFn = Callable[[str, str, bytes, str], Tuple[int, str, bytes]]


def _normalize_hostname(raw: str) -> str:
    h = (raw or "").strip().lower()
    if not h:
        return ""
    if "://" in h:
        parsed = urlparse(h)
        h = (parsed.hostname or "").lower()
    else:
        h = h.split("/", 1)[0].split("?", 1)[0]
        if ":" in h and not h.startswith("["):
            h = h.split(":", 1)[0]
    return h.rstrip(".")


def _normalize_public_url(raw: str) -> str:
    val = (raw or "").strip().rstrip("/")
    if not val:
        return ""
    parsed = urlparse(val)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc or not parsed.hostname:
        raise ValueError(f"非法的 public_url: {raw}")
    return f"{parsed.scheme.lower()}://{parsed.netloc}{parsed.path}".rstrip("/")


class NodeRegistry:
    def __init__(self, nodes_path: Optional[Path] = None):
        self.nodes_path = Path(nodes_path) if nodes_path else config.NODES_CONFIG_PATH
        self._lock = threading.RLock()
        self._nodes: List[Dict[str, Any]] = []
        self._load()

    def _load(self) -> None:
        with self._lock:
            if not self.nodes_path.exists():
                self._nodes = []
                return
            try:
                raw = self.nodes_path.read_text(encoding="utf-8")
                data = json.loads(raw)
                items = data if isinstance(data, list) else data.get("nodes", [])
                if isinstance(items, list):
                    loaded: List[Dict[str, Any]] = []
                    for item in items:
                        if isinstance(item, dict) and item.get("id"):
                            loaded.append(self._coerce_loaded_node(item))
                    self._nodes = loaded
                else:
                    self._nodes = []
            except Exception:
                self._nodes = []

    def _coerce_loaded_node(self, item: Dict[str, Any]) -> Dict[str, Any]:
        mode = str(item.get("mode") or "remote").strip().lower()
        if mode not in ("local", "remote"):
            mode = "remote"
        mgmt_hosts: List[str] = []
        for h in item.get("management_hosts") or []:
            nh = _normalize_hostname(str(h))
            if nh and nh not in mgmt_hosts:
                mgmt_hosts.append(nh)
        return {
            "id": str(item.get("id") or "").strip(),
            "name": str(item.get("name") or item.get("id") or "").strip(),
            "mode": mode,
            "public_url": str(item.get("public_url") or "").strip().rstrip("/"),
            "secret": str(item.get("secret") or ""),
            "platform": str(item.get("platform") or "").strip(),
            "cf_access_client_id": str(item.get("cf_access_client_id") or "").strip(),
            "cf_access_client_secret": str(item.get("cf_access_client_secret") or ""),
            "enabled": bool(item.get("enabled", True)),
            "management_hosts": mgmt_hosts,
        }

    def _save_locked(self) -> None:
        self.nodes_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.nodes_path.with_name(
            f"{self.nodes_path.name}.tmp.{os.getpid()}.{threading.get_ident()}"
        )
        payload = {"nodes": self._nodes}
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        if not config.IS_WINDOWS:
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
        os.replace(tmp, self.nodes_path)
        if not config.IS_WINDOWS:
            try:
                os.chmod(self.nodes_path, 0o600)
            except OSError:
                pass

    @staticmethod
    def sanitize_node(node: Dict[str, Any]) -> Dict[str, Any]:
        out = deepcopy(node)
        secret = str(out.pop("secret", "") or "")
        cf_sec = str(out.pop("cf_access_client_secret", "") or "")
        out["has_secret"] = bool(secret)
        out["has_cf_access"] = bool(out.get("cf_access_client_id") and cf_sec)
        return out

    def list_nodes(self, include_secret: bool = False) -> List[Dict[str, Any]]:
        with self._lock:
            if include_secret:
                return deepcopy(self._nodes)
            return [self.sanitize_node(n) for n in self._nodes]

    def get_node(self, node_id: str) -> Optional[Dict[str, Any]]:
        nid = (node_id or "").strip()
        if not nid:
            return None
        with self._lock:
            for n in self._nodes:
                if n.get("id") == nid:
                    return deepcopy(n)
            return None

    def upsert_node(self, spec: Dict[str, Any]) -> Dict[str, Any]:
        if not isinstance(spec, dict):
            raise ValueError("node spec must be an object")
        nid = str(spec.get("id") or "").strip()
        if not nid or not NODE_ID_RE.match(nid):
            raise ValueError("非法的节点 id（仅允许字母、数字、下划线、点或连字符）")

        mode = str(spec.get("mode") or "remote").strip().lower()
        if mode not in ("local", "remote"):
            raise ValueError("mode 仅支持 local 或 remote")

        name = str(spec.get("name") or nid).strip() or nid
        raw_url = str(spec.get("public_url") or "").strip()
        if mode == "remote" and not raw_url:
            raise ValueError("remote 节点必须填写 public_url")
        public_url = _normalize_public_url(raw_url) if raw_url else ""

        platform = str(spec.get("platform") or "").strip()
        enabled = bool(spec.get("enabled", True))
        cf_id = str(spec.get("cf_access_client_id") or "").strip()

        mgmt_hosts: List[str] = []
        raw_hosts = spec.get("management_hosts")
        if isinstance(raw_hosts, str):
            raw_hosts = [x.strip() for x in raw_hosts.split(",") if x.strip()]
        if isinstance(raw_hosts, list):
            for h in raw_hosts:
                nh = _normalize_hostname(str(h))
                if nh and nh not in mgmt_hosts:
                    mgmt_hosts.append(nh)

        with self._lock:
            existing_idx: Optional[int] = None
            existing: Optional[Dict[str, Any]] = None
            for idx, n in enumerate(self._nodes):
                if n.get("id") == nid:
                    existing_idx = idx
                    existing = n
                    break

            if "secret" in spec:
                secret_val = str(spec.get("secret") or "")
                if not secret_val and existing is not None:
                    secret_val = str(existing.get("secret") or "")
            else:
                secret_val = str(existing.get("secret") or "") if existing else ""

            if "cf_access_client_secret" in spec:
                cf_sec_val = str(spec.get("cf_access_client_secret") or "")
                if not cf_sec_val and existing is not None:
                    cf_sec_val = str(existing.get("cf_access_client_secret") or "")
            else:
                cf_sec_val = str(existing.get("cf_access_client_secret") or "") if existing else ""

            if "management_hosts" not in spec and existing is not None:
                mgmt_hosts = list(existing.get("management_hosts") or [])

            node_obj = {
                "id": nid,
                "name": name,
                "mode": mode,
                "public_url": public_url,
                "secret": secret_val,
                "platform": platform,
                "cf_access_client_id": cf_id,
                "cf_access_client_secret": cf_sec_val,
                "enabled": enabled,
                "management_hosts": mgmt_hosts,
            }
            if existing_idx is not None:
                self._nodes[existing_idx] = node_obj
            else:
                self._nodes.append(node_obj)
            self._save_locked()
            return self.sanitize_node(node_obj)

    def delete_node(self, node_id: str) -> bool:
        nid = (node_id or "").strip()
        if not nid:
            return False
        with self._lock:
            new_nodes = [n for n in self._nodes if n.get("id") != nid]
            if len(new_nodes) == len(self._nodes):
                return False
            self._nodes = new_nodes
            self._save_locked()
            return True

    @staticmethod
    def node_management_hostnames(node: Dict[str, Any]) -> Set[str]:
        hosts: Set[str] = set()
        pub = str(node.get("public_url") or "").strip()
        if pub:
            nh = _normalize_hostname(pub)
            if nh:
                hosts.add(nh)
        for h in node.get("management_hosts") or []:
            nh = _normalize_hostname(str(h))
            if nh:
                hosts.add(nh)
        return hosts

    def all_management_hostnames(self) -> Set[str]:
        with self._lock:
            out: Set[str] = set()
            for n in self._nodes:
                out.update(self.node_management_hostnames(n))
            return out

    def is_other_node_mgmt_host(self, current_node_id: str, target_hostname: str) -> Optional[str]:
        target = _normalize_hostname(target_hostname)
        if not target:
            return None
        cur_id = (current_node_id or "").strip()
        with self._lock:
            for n in self._nodes:
                nid = str(n.get("id") or "")
                if nid == cur_id:
                    continue
                if target in self.node_management_hostnames(n):
                    return nid
            return None


class HubProxyClient:
    def __init__(self):
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    @staticmethod
    def resolve_timeout(subpath: str) -> float:
        p = "/" + (subpath or "").lstrip("/")
        if p == "/api/status" or p.startswith("/api/ops/") or p == "/healthz" or p == "/api/auth/check":
            return 5.0
        if p.startswith("/api/scan"):
            return 35.0
        if p.startswith("/api/routes/discover"):
            return 25.0
        return 15.0

    @staticmethod
    def sign_headers(
        secret: str,
        method: str,
        path_with_query: str,
        body_bytes: bytes = b"",
        actor: str = "hub",
        ts: Optional[int] = None,
        nonce: Optional[str] = None,
    ) -> Dict[str, str]:
        req_ts = str(int(time.time()) if ts is None else int(ts))
        req_nonce = nonce or secrets.token_hex(16)
        body_hash = hashlib.sha256(body_bytes or b"").hexdigest()
        canonical = f"{req_ts}\n{req_nonce}\n{method.upper()}\n{path_with_query}\n{body_hash}"
        sig = hmac.new(
            (secret or "").encode("utf-8"),
            canonical.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        return {
            "X-CF-Hub-Ts": req_ts,
            "X-CF-Hub-Nonce": req_nonce,
            "X-CF-Hub-Sig": sig,
            "X-CF-Hub-Actor": actor or "hub",
        }

    @staticmethod
    def _json_bytes(obj: Dict[str, Any]) -> bytes:
        return json.dumps(obj, ensure_ascii=False).encode("utf-8")

    @staticmethod
    def _try_parse_json(raw: bytes) -> Optional[Dict[str, Any]]:
        try:
            data = json.loads(raw.decode("utf-8"))
            return data if isinstance(data, dict) else None
        except Exception:
            return None

    def forward(
        self,
        node: Dict[str, Any],
        method: str,
        subpath: str,
        query: str = "",
        body_bytes: bytes = b"",
        actor: str = "hub",
        timeout: Optional[float] = None,
    ) -> Tuple[int, str, bytes]:
        public_url = str(node.get("public_url") or "").strip().rstrip("/")
        if not public_url:
            return (
                400,
                "application/json; charset=utf-8",
                self._json_bytes({"ok": False, "error": "node public_url is empty"}),
            )

        secret = str(node.get("secret") or "")
        if not secret:
            return (
                400,
                "application/json; charset=utf-8",
                self._json_bytes({"ok": False, "error": "node hub secret is not configured"}),
            )

        target_path = "/" + (subpath or "").lstrip("/")
        path_with_query = f"{target_path}?{query}" if query else target_path
        eff_timeout = float(timeout) if timeout is not None else self.resolve_timeout(target_path)

        headers = self.sign_headers(
            secret=secret,
            method=method,
            path_with_query=path_with_query,
            body_bytes=body_bytes,
            actor=actor,
        )
        headers["Connection"] = "close"
        headers.setdefault("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36 cf-opt-hub/1.2")
        if method.upper() in ("POST", "PUT", "PATCH"):
            headers["Content-Type"] = "application/json; charset=utf-8"

        cf_id = str(node.get("cf_access_client_id") or "").strip()
        cf_sec = str(node.get("cf_access_client_secret") or "")
        if cf_id and cf_sec:
            headers["CF-Access-Client-Id"] = cf_id
            headers["CF-Access-Client-Secret"] = cf_sec

        req_data = body_bytes if method.upper() in ("POST", "PUT", "PATCH") else None
        req = urllib.request.Request(
            f"{public_url}{path_with_query}",
            data=req_data,
            method=method.upper(),
            headers=headers,
        )

        try:
            with self._opener.open(req, timeout=eff_timeout) as resp:
                raw = resp.read()
                ct = resp.headers.get("Content-Type") or "application/json; charset=utf-8"
                return resp.status, ct, raw
        except urllib.error.HTTPError as exc:
            try:
                raw = exc.read()
            except Exception:
                raw = b""
            ct = (exc.headers.get("Content-Type") or "") if exc.headers else ""
            parsed = self._try_parse_json(raw)
            if parsed is not None and "ok" in parsed and exc.code not in GATEWAY_ERROR_CODES:
                return exc.code, ct or "application/json; charset=utf-8", raw

            detail = raw.decode("utf-8", errors="replace").strip()[:300]
            payload = {
                "ok": False,
                "gateway_error": True,
                "http_status": exc.code,
                "error": f"远端网关或隧道错误 (HTTP {exc.code})",
                "detail": detail,
            }
            return exc.code, "application/json; charset=utf-8", self._json_bytes(payload)
        except urllib.error.URLError as exc:
            reason = exc.reason
            is_timeout = isinstance(reason, (TimeoutError, socket.timeout))
            status = 504 if is_timeout else 502
            err = "节点请求超时" if is_timeout else f"节点不可达: {reason}"
            payload = {
                "ok": False,
                "gateway_error": True,
                "http_status": status,
                "error": err,
            }
            return status, "application/json; charset=utf-8", self._json_bytes(payload)
        except (TimeoutError, socket.timeout):
            payload = {
                "ok": False,
                "gateway_error": True,
                "http_status": 504,
                "error": "节点请求超时",
            }
            return 504, "application/json; charset=utf-8", self._json_bytes(payload)
        except Exception as exc:
            payload = {
                "ok": False,
                "gateway_error": True,
                "http_status": 502,
                "error": f"代理转发失败: {exc}",
            }
            return 502, "application/json; charset=utf-8", self._json_bytes(payload)


class HubPoller:
    def __init__(
        self,
        registry: NodeRegistry,
        proxy: HubProxyClient,
        local_dispatch: Optional[LocalDispatchFn] = None,
        poll_interval_sec: float = 10.0,
        offline_interval_sec: float = 30.0,
        max_workers: int = 8,
        heartbeat_ttl_sec: float = 90.0,
    ):
        self.registry = registry
        self.proxy = proxy
        self.local_dispatch = local_dispatch
        self.poll_interval_sec = float(poll_interval_sec)
        self.offline_interval_sec = float(offline_interval_sec)
        self.max_workers = max(1, int(max_workers))
        self.heartbeat_ttl_sec = max(1.0, float(heartbeat_ttl_sec))

        self._lock = threading.RLock()
        self._cache: Dict[str, Dict[str, Any]] = {}
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        with self._lock:
            if self.is_running():
                return
            self._stop_event.clear()
            self._thread = threading.Thread(target=self._loop, name="hub-poller", daemon=True)
            self._thread.start()

    def stop(self, timeout: float = 3.0) -> None:
        self._stop_event.set()
        t = self._thread
        if t is not None and t.is_alive():
            t.join(timeout=timeout)
        self._thread = None

    def _loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.poll_once(force=False)
            except Exception:
                pass
            self._stop_event.wait(min(1.0, self.poll_interval_sec))

    def _poll_node(self, node: Dict[str, Any]) -> Dict[str, Any]:
        nid = str(node.get("id") or "")
        mode = str(node.get("mode") or "remote")
        t0 = time.monotonic()
        now_ts = int(time.time())

        if mode == "local":
            if self.local_dispatch is None:
                status_code = 500
                resp_bytes = json.dumps({"ok": False, "error": "local_dispatch not configured"}).encode("utf-8")
            else:
                try:
                    status_code, _ct, resp_bytes = self.local_dispatch("GET", "/api/status", b"", "hub-poller")
                except Exception as exc:
                    status_code = 500
                    resp_bytes = json.dumps({"ok": False, "error": str(exc)}).encode("utf-8")
        else:
            status_code, _ct, resp_bytes = self.proxy.forward(
                node=node,
                method="GET",
                subpath="/api/status",
                query="",
                body_bytes=b"",
                actor="hub",
                timeout=5.0,
            )

        rtt_ms = round((time.monotonic() - t0) * 1000.0, 2)
        parsed: Optional[Dict[str, Any]] = None
        try:
            obj = json.loads(resp_bytes.decode("utf-8"))
            if isinstance(obj, dict):
                parsed = obj
        except Exception:
            parsed = None

        with self._lock:
            prev = self._cache.get(nid, {})
            prev_last_seen = prev.get("last_seen_at")
            prev_failures = int(prev.get("consecutive_failures", 0))
            prev_hb_at = prev.get("last_heartbeat_at")
            prev_hb_mono = prev.get("last_heartbeat_mono")
            prev_hb_sent = prev.get("heartbeat_sent_at")

            if status_code == 200 and parsed is not None and parsed.get("ok") and "state" in parsed:
                entry = {
                    "online": True,
                    "http_status": 200,
                    "error": "",
                    "mgmt_rtt_ms": rtt_ms,
                    "last_poll_at": now_ts,
                    "last_poll_mono": t0,
                    "last_seen_at": now_ts,
                    "last_heartbeat_at": prev_hb_at,
                    "last_heartbeat_mono": prev_hb_mono,
                    "heartbeat_sent_at": prev_hb_sent,
                    "consecutive_failures": 0,
                    "status": parsed,
                }
            else:
                err_code = ""
                if parsed is not None:
                    err_code = str(parsed.get("error") or "")
                elif status_code:
                    err_code = f"http_{status_code}"
                else:
                    err_code = "poll_failed"
                entry = {
                    "online": False,
                    "http_status": status_code,
                    "error": err_code or f"http_{status_code}",
                    "mgmt_rtt_ms": rtt_ms if status_code in (401, 403) else None,
                    "last_poll_at": now_ts,
                    "last_poll_mono": t0,
                    "last_seen_at": prev_last_seen,
                    "last_heartbeat_at": prev_hb_at,
                    "last_heartbeat_mono": prev_hb_mono,
                    "heartbeat_sent_at": prev_hb_sent,
                    "consecutive_failures": prev_failures + 1,
                    "status": prev.get("status"),
                }
            self._cache[nid] = entry
            return deepcopy(entry)

    def record_heartbeat(
        self,
        node_id: str,
        payload: Dict[str, Any],
        now_ts: Optional[int] = None,
        now_mono: Optional[float] = None,
    ) -> Dict[str, Any]:
        ts = int(time.time()) if now_ts is None else int(now_ts)
        mono = time.monotonic() if now_mono is None else float(now_mono)
        hb_status = {
            "ok": True,
            "app_version": payload.get("app_version"),
            "api_version": payload.get("api_version"),
            "managed_hosts": payload.get("managed_hosts") if isinstance(payload.get("managed_hosts"), list) else [],
            "base_domain": payload.get("base_domain") or "",
            "tunnel_name": payload.get("tunnel_name") or "",
            "verify_host": payload.get("verify_host") or "",
            "lan_ip": payload.get("lan_ip") or "",
            "dns_port": payload.get("dns_port"),
            "runtime": payload.get("runtime") or "",
            "platform": payload.get("platform") or "",
            "desktop_mode": bool(payload.get("desktop_mode", False)),
            "state": payload.get("state") if isinstance(payload.get("state"), dict) else {},
        }
        with self._lock:
            prev = deepcopy(self._cache.get(node_id, {}))
            prev_online = bool(prev.get("online"))
            entry = {
                "online": prev_online,
                "http_status": prev.get("http_status", 200 if prev_online else 0),
                "error": prev.get("error", ""),
                "mgmt_rtt_ms": prev.get("mgmt_rtt_ms"),
                "last_poll_at": prev.get("last_poll_at"),
                "last_poll_mono": prev.get("last_poll_mono", 0.0),
                "last_seen_at": ts,
                "last_heartbeat_at": ts,
                "last_heartbeat_mono": mono,
                "heartbeat_sent_at": payload.get("sent_at"),
                "consecutive_failures": prev.get("consecutive_failures", 0),
                "status": prev.get("status") if (prev_online and not hb_status["state"]) else hb_status,
            }
            self._cache[node_id] = entry
        return {
            "node_id": node_id,
            "received_at": ts,
            "heartbeat_sent_at": payload.get("sent_at"),
        }

    def is_heartbeat_fresh(
        self,
        cached: Optional[Dict[str, Any]],
        now_mono: Optional[float] = None,
        now_ts: Optional[int] = None,
    ) -> bool:
        if not cached or not cached.get("last_heartbeat_at"):
            return False
        hb_mono = cached.get("last_heartbeat_mono")
        if hb_mono is not None:
            cur_mono = time.monotonic() if now_mono is None else float(now_mono)
            return (cur_mono - float(hb_mono)) <= self.heartbeat_ttl_sec
        cur_ts = int(time.time()) if now_ts is None else int(now_ts)
        return (cur_ts - int(cached["last_heartbeat_at"])) <= self.heartbeat_ttl_sec

    def poll_once(self, force: bool = False) -> None:
        nodes = self.registry.list_nodes(include_secret=True)
        active_ids = {str(n.get("id") or "") for n in nodes}
        now_mono = time.monotonic()

        with self._lock:
            stale = [k for k in self._cache if k not in active_ids]
            for k in stale:
                self._cache.pop(k, None)

        due: List[Dict[str, Any]] = []
        for n in nodes:
            if not n.get("enabled", True):
                continue
            nid = str(n.get("id") or "")
            if force:
                due.append(n)
                continue
            with self._lock:
                cached = self._cache.get(nid)
            if not cached:
                due.append(n)
                continue
            elapsed = now_mono - float(cached.get("last_poll_mono", 0.0))
            interval = (
                self.offline_interval_sec
                if int(cached.get("consecutive_failures", 0)) > 0
                else self.poll_interval_sec
            )
            if elapsed >= interval:
                due.append(n)

        if not due:
            return

        with ThreadPoolExecutor(max_workers=min(self.max_workers, len(due))) as pool:
            futures = [pool.submit(self._poll_node, n) for n in due]
            for fut in as_completed(futures):
                try:
                    fut.result()
                except Exception:
                    pass

    def probe_node(self, node_id: str) -> Optional[Dict[str, Any]]:
        node = self.registry.get_node(node_id)
        if not node:
            return None
        return self._poll_node(node)

    def remove_cached(self, node_id: str) -> None:
        with self._lock:
            self._cache.pop(node_id, None)

    def get_node_base_domain(self, node_id: str) -> str:
        with self._lock:
            cached = self._cache.get(node_id)
            if cached and isinstance(cached.get("status"), dict):
                bd = str(cached["status"].get("base_domain") or "").strip().lower()
                if bd:
                    return bd
        node = self.registry.get_node(node_id)
        if node and node.get("mode") == "local":
            return config.BASE_DOMAIN
        return ""

    def is_node_online(self, node_id: str) -> Tuple[bool, int]:
        with self._lock:
            cached = self._cache.get(node_id)
            if not cached:
                return False, 0
            return bool(cached.get("online")), int(cached.get("last_poll_at") or 0)

    @staticmethod
    def _derive_health(
        node: Dict[str, Any],
        cached: Optional[Dict[str, Any]],
        heartbeat_fresh: bool = False,
    ) -> str:
        if not node.get("enabled", True):
            return "offline"
        if not cached or (not cached.get("last_poll_at") and not cached.get("last_heartbeat_at")):
            return "offline"
        if not cached.get("online"):
            http_status = int(cached.get("http_status") or 0)
            err = str(cached.get("error") or "")
            if http_status == 401 and err == "clock_skew":
                return "clock_skew"
            if http_status == 401:
                return "auth_error"
            if heartbeat_fresh:
                return "tunnel_down"
            return "offline"

        status = cached.get("status") or {}
        state = status.get("state") or {}
        tunnel = state.get("tunnel") or {}
        live = tunnel.get("live_metrics") or {}
        settings = state.get("settings") or {}
        degraded_rtt = float(settings.get("tunnel_degraded_rtt_ms") or 280.0)

        ha = live.get("ha_connections")
        reachable = live.get("reachable", True)
        avg_rtt = live.get("avg_smoothed_rtt_ms")

        if reachable is False or (ha is not None and int(ha) == 0):
            return "tunnel_down"
        if (ha is not None and int(ha) < 2) or (avg_rtt is not None and float(avg_rtt) > degraded_rtt):
            return "degraded"
        return "healthy"

    def get_overview(self) -> Dict[str, Any]:
        nodes = self.registry.list_nodes(include_secret=False)
        with self._lock:
            cache_snap = deepcopy(self._cache)

        now_mono = time.monotonic()
        now_ts = int(time.time())
        items: List[Dict[str, Any]] = []
        online_cnt = 0
        healthy_cnt = 0
        degraded_cnt = 0
        tunnel_down_cnt = 0
        offline_cnt = 0

        for node in nodes:
            nid = str(node.get("id") or "")
            cached = cache_snap.get(nid)
            online = bool(cached and cached.get("online"))
            hb_fresh = bool(node.get("enabled", True) and self.is_heartbeat_fresh(cached, now_mono=now_mono, now_ts=now_ts))
            process_online = bool(online or hb_fresh)
            health = self._derive_health(node, cached, heartbeat_fresh=hb_fresh)

            if online:
                online_cnt += 1
            elif not hb_fresh:
                offline_cnt += 1
            if health == "healthy":
                healthy_cnt += 1
            elif health == "degraded":
                degraded_cnt += 1
            elif health == "tunnel_down":
                tunnel_down_cnt += 1

            status = (cached.get("status") if cached else None) or {}
            state = status.get("state") or {}
            tunnel = state.get("tunnel") or {}
            eyeball = state.get("eyeball") or {}
            live = tunnel.get("live_metrics") or {}

            app_version = status.get("app_version")
            api_version = status.get("api_version")
            version_ok = bool(process_online and api_version == config.API_VERSION)

            summary = {
                "ha_connections": live.get("ha_connections"),
                "tunnel_rtt_ms": live.get("avg_smoothed_rtt_ms"),
                "protocol_detected": live.get("protocol_detected") or tunnel.get("protocol") or "",
                "tunnel_mode": tunnel.get("mode") or "",
                "tunnel_scanning": bool(tunnel.get("scanning")),
                "eyeball_ip": eyeball.get("active_ip") or "",
                "eyeball_colo": eyeball.get("active_colo") or "",
                "eyeball_speed_mbps": eyeball.get("active_speed_mbps"),
                "eyeball_ttfb_ms": eyeball.get("active_ttfb_ms"),
                "eyeball_mode": eyeball.get("mode") or "",
                "eyeball_scanning": bool(eyeball.get("scanning")),
                "scanning": bool(tunnel.get("scanning") or eyeball.get("scanning")),
                "routes_count": len(status.get("managed_hosts") or []),
                "platform": node.get("platform") or status.get("platform") or "",
                "runtime": status.get("runtime") or "",
                "desktop_mode": bool(status.get("desktop_mode", False)),
                "base_domain": status.get("base_domain") or "",
                "tunnel_name": status.get("tunnel_name") or "",
            }

            items.append(
                {
                    **node,
                    "online": online,
                    "process_online": process_online,
                    "heartbeat_fresh": hb_fresh,
                    "health": health,
                    "mgmt_rtt_ms": cached.get("mgmt_rtt_ms") if cached else None,
                    "last_seen_at": cached.get("last_seen_at") if cached else None,
                    "last_poll_at": cached.get("last_poll_at") if cached else None,
                    "last_heartbeat_at": cached.get("last_heartbeat_at") if cached else None,
                    "heartbeat_sent_at": cached.get("heartbeat_sent_at") if cached else None,
                    "app_version": app_version,
                    "api_version": api_version,
                    "version_ok": version_ok,
                    "error": (cached.get("error") or "") if (cached and not online) else "",
                    "summary": summary,
                }
            )

        return {
            "ok": True,
            "generated_at": now_ts,
            "counts": {
                "total": len(items),
                "online": online_cnt,
                "healthy": healthy_cnt,
                "degraded": degraded_cnt,
                "tunnel_down": tunnel_down_cnt,
                "offline": offline_cnt,
            },
            "nodes": items,
        }


class HubManager:
    def __init__(
        self,
        nodes_path: Optional[Path] = None,
        local_dispatch: Optional[LocalDispatchFn] = None,
        enabled: Optional[bool] = None,
        poll_interval_sec: float = 10.0,
        offline_interval_sec: float = 30.0,
        heartbeat_ttl_sec: float = 90.0,
    ):
        self.registry = NodeRegistry(nodes_path=nodes_path)
        self.proxy = HubProxyClient()
        self.local_dispatch = local_dispatch
        self._enabled_override = enabled
        self.poller = HubPoller(
            registry=self.registry,
            proxy=self.proxy,
            local_dispatch=local_dispatch,
            poll_interval_sec=poll_interval_sec,
            offline_interval_sec=offline_interval_sec,
            heartbeat_ttl_sec=heartbeat_ttl_sec,
        )

    def record_heartbeat(self, node_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        return self.poller.record_heartbeat(node_id=node_id, payload=payload)

    def set_local_dispatch(self, fn: LocalDispatchFn) -> None:
        self.local_dispatch = fn
        self.poller.local_dispatch = fn

    def is_enabled(self) -> bool:
        if self._enabled_override is not None:
            return bool(self._enabled_override)
        return bool(
            config.HUB_ENABLED
            or self.registry.nodes_path.exists()
            or len(self.registry.list_nodes(include_secret=False)) > 0
        )

    def start(self) -> None:
        if self.is_enabled():
            self.poller.start()

    def ensure_started(self) -> None:
        if self.is_enabled() and not self.poller.is_running():
            self.poller.start()

    def stop(self) -> None:
        self.poller.stop()

    def upsert_node(self, spec: Dict[str, Any]) -> Dict[str, Any]:
        node = self.registry.upsert_node(spec)
        self.ensure_started()
        return node

    def delete_node(self, node_id: str) -> bool:
        deleted = self.registry.delete_node(node_id)
        if deleted:
            self.poller.remove_cached(node_id)
        return deleted

    def get_overview(self) -> Dict[str, Any]:
        return self.poller.get_overview()

    def test_node(self, spec: Dict[str, Any]) -> Dict[str, Any]:
        if not isinstance(spec, dict):
            raise ValueError("body must be a JSON object")

        nid = str(spec.get("id") or "").strip()
        existing = self.registry.get_node(nid) if nid else None

        mode = str(spec.get("mode") or (existing.get("mode") if existing else "remote")).strip().lower()
        if mode not in ("local", "remote"):
            mode = "remote"

        t0 = time.monotonic()
        if mode == "local":
            if self.local_dispatch is None:
                return {
                    "ok": False,
                    "online": False,
                    "http_status": 500,
                    "error": "local_dispatch_missing",
                    "diagnosis": "本地进程直调未初始化",
                }
            status_code, _ct, resp_bytes = self.local_dispatch("GET", "/api/status", b"", "hub-test")
        else:
            raw_url = str(spec.get("public_url") or (existing.get("public_url") if existing else "")).strip()
            if not raw_url:
                raise ValueError("请提供 public_url 或已存在的节点 id")
            public_url = _normalize_public_url(raw_url)
            secret = str(spec.get("secret") or (existing.get("secret") if existing else ""))
            if not secret:
                raise ValueError("请提供 Hub Secret")
            cf_id = str(
                spec.get("cf_access_client_id")
                if "cf_access_client_id" in spec
                else (existing.get("cf_access_client_id") if existing else "")
            ).strip()
            cf_sec = str(
                spec.get("cf_access_client_secret") or (existing.get("cf_access_client_secret") if existing else "")
            )
            temp_node = {
                "id": nid or "test",
                "mode": "remote",
                "public_url": public_url,
                "secret": secret,
                "cf_access_client_id": cf_id,
                "cf_access_client_secret": cf_sec,
            }
            status_code, _ct, resp_bytes = self.proxy.forward(
                node=temp_node,
                method="GET",
                subpath="/api/status",
                query="",
                body_bytes=b"",
                actor="hub-test",
                timeout=5.0,
            )

        rtt_ms = round((time.monotonic() - t0) * 1000.0, 2)
        parsed = self.proxy._try_parse_json(resp_bytes)

        if status_code == 200 and parsed is not None and parsed.get("ok") and "state" in parsed:
            api_ver = parsed.get("api_version")
            app_ver = parsed.get("app_version")
            ver_ok = api_ver == config.API_VERSION
            diag = (
                "连接与 HMAC 鉴权成功"
                if ver_ok
                else f"连接成功，但远端 api_version={api_ver}（当前 Hub 为 {config.API_VERSION}），建议升级"
            )
            return {
                "ok": True,
                "online": True,
                "http_status": 200,
                "rtt_ms": rtt_ms,
                "app_version": app_ver,
                "api_version": api_ver,
                "version_ok": ver_ok,
                "base_domain": parsed.get("base_domain", ""),
                "tunnel_name": parsed.get("tunnel_name", ""),
                "diagnosis": diag,
            }

        if status_code == 401:
            err = str((parsed or {}).get("error") or "unauthorized")
            if err == "clock_skew":
                diag = "时钟偏移超过 60 秒，请检查本机与目标节点 NTP 时间同步"
            elif err == "replay_detected":
                diag = "请求 Nonce 重放被拒，请重试"
            else:
                diag = "HMAC 签名校验失败，请核对 CF_OPT_HUB_SECRET 是否一致"
            return {
                "ok": False,
                "online": False,
                "http_status": 401,
                "rtt_ms": rtt_ms,
                "error": err,
                "diagnosis": diag,
            }

        if parsed and parsed.get("gateway_error"):
            err = str(parsed.get("error") or f"HTTP {status_code}")
            return {
                "ok": False,
                "online": False,
                "gateway_error": True,
                "http_status": status_code,
                "rtt_ms": rtt_ms,
                "error": err,
                "diagnosis": f"目标节点不可达或 Cloudflare 隧道未通 (HTTP {status_code}): {err}",
            }

        return {
            "ok": False,
            "online": False,
            "http_status": status_code,
            "rtt_ms": rtt_ms,
            "error": str((parsed or {}).get("error") or "unexpected_response"),
            "diagnosis": "目标返回非 cf-optimizer JSON（可能被 Cloudflare Access 拦截或 URL 配置有误）",
        }

    def scan_all(
        self,
        target: str = "all",
        auto_switch: bool = True,
        actor: str = "hub",
    ) -> Dict[str, Any]:
        if target not in ("all", "eyeball", "tunnel"):
            raise ValueError("target must be all|eyeball|tunnel")

        nodes = self.registry.list_nodes(include_secret=True)
        payload = json.dumps(
            {"target": target, "auto_switch": bool(auto_switch), "sync": False},
            ensure_ascii=False,
        ).encode("utf-8")

        results: Dict[str, Dict[str, Any]] = {}
        to_trigger: List[Dict[str, Any]] = []

        for n in nodes:
            nid = str(n.get("id") or "")
            if not n.get("enabled", True):
                results[nid] = {"ok": False, "skipped": True, "error": "node disabled"}
                continue
            online, last_poll_at = self.poller.is_node_online(nid)
            if last_poll_at > 0 and not online:
                results[nid] = {"ok": False, "skipped": True, "error": "node offline"}
                continue
            to_trigger.append(n)

        def _trigger(node: Dict[str, Any]) -> Tuple[str, Dict[str, Any]]:
            nid = str(node.get("id") or "")
            if node.get("mode") == "local":
                if self.local_dispatch is None:
                    return nid, {"ok": False, "error": "local_dispatch not configured"}
                st, _ct, raw = self.local_dispatch("POST", "/api/scan", payload, actor)
            else:
                st, _ct, raw = self.proxy.forward(
                    node=node,
                    method="POST",
                    subpath="/api/scan",
                    query="",
                    body_bytes=payload,
                    actor=actor,
                    timeout=10.0,
                )
            parsed = self.proxy._try_parse_json(raw) or {}
            ok = 200 <= st < 300 and bool(parsed.get("ok", True))
            return nid, {
                "ok": ok,
                "http_status": st,
                **parsed,
            }

        if to_trigger:
            with ThreadPoolExecutor(max_workers=min(8, len(to_trigger))) as pool:
                futs = [pool.submit(_trigger, n) for n in to_trigger]
                for fut in as_completed(futs):
                    nid, res = fut.result()
                    results[nid] = res

        return {
            "ok": True,
            "target": target,
            "auto_switch": bool(auto_switch),
            "triggered": len(to_trigger),
            "results": results,
        }
