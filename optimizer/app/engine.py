import copy
import hashlib
import hmac
import ipaddress
import json
import platform
import secrets
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import config
from dns_sync import sync_external_dns
from eyeball_scanner import run_eyeball_scan, verify_eyeball_ip
from routes_mgr import RoutesManager
from service_discovery import discover_services
from tunnel_mgr import VALID_IP_VERSIONS, VALID_PROTOCOLS, TunnelManager, validate_edge_endpoint
from tunnel_scanner import (
    read_cloudflared_metrics,
    scan_tunnel_edges,
    select_best_edges,
    should_auto_switch,
)


class OperationTracker:
    def __init__(self, max_size: int = 50, ttl_sec: int = 600):
        self._lock = threading.Lock()
        self._ops: Dict[str, Dict[str, Any]] = {}
        self._max_size = max_size
        self._ttl_sec = ttl_sec

    def _prune_locked(self, now_ts: float) -> None:
        expired = [
            k
            for k, v in self._ops.items()
            if v.get("status") != "running" and (now_ts - float(v.get("updated_at", 0))) > self._ttl_sec
        ]
        for k in expired:
            del self._ops[k]
        while len(self._ops) > self._max_size:
            finished = [
                (k, float(v.get("updated_at", 0)))
                for k, v in self._ops.items()
                if v.get("status") != "running"
            ]
            if finished:
                oldest_k = min(finished, key=lambda kv: kv[1])[0]
            else:
                oldest_k = min(self._ops.keys(), key=lambda k: float(self._ops[k].get("created_at", 0)))
            del self._ops[oldest_k]

    def submit(
        self,
        action: str,
        fn: Callable[[], Dict[str, Any]],
        delay_sec: float = 0.0,
        actor: str = "",
    ) -> str:
        op_id = f"op_{int(time.time())}_{secrets.token_hex(4)}"
        now_ts = time.time()
        with self._lock:
            self._prune_locked(now_ts)
            self._ops[op_id] = {
                "op_id": op_id,
                "action": action,
                "actor": actor,
                "status": "running",
                "created_at": now_ts,
                "updated_at": now_ts,
                "result": None,
                "error": "",
            }
            self._prune_locked(now_ts)

        def _runner() -> None:
            if delay_sec > 0:
                time.sleep(delay_sec)
            try:
                res = fn()
                if not isinstance(res, dict):
                    res = {"ok": bool(res), "value": res}
                ok = bool(res.get("ok"))
                status = "done" if ok else "failed"
                err = "" if ok else str(res.get("error", "operation failed"))
            except Exception as exc:
                res = {"ok": False, "error": str(exc)}
                status = "failed"
                err = str(exc)
            done_ts = time.time()
            with self._lock:
                entry = self._ops.get(op_id)
                if entry is not None:
                    entry["status"] = status
                    entry["updated_at"] = done_ts
                    entry["result"] = copy.deepcopy(res)
                    entry["error"] = err
                self._prune_locked(done_ts)

        t = threading.Thread(target=_runner, name=f"op-{op_id}", daemon=True)
        t.start()
        return op_id

    def get(self, op_id: str) -> Optional[Dict[str, Any]]:
        now_ts = time.time()
        with self._lock:
            self._prune_locked(now_ts)
            entry = self._ops.get(op_id)
            if entry is None:
                return None
            return copy.deepcopy(entry)


class OptimizerEngine:
    def __init__(
        self,
        store: config.StateStore,
        tunnel_mgr: TunnelManager,
        routes_mgr: Optional[RoutesManager] = None,
        hub_url: Optional[str] = None,
        node_id: Optional[str] = None,
        hub_secret: Optional[str] = None,
        heartbeat_interval_sec: float = 30.0,
    ):
        self.store = store
        self.tunnel_mgr = tunnel_mgr
        self.routes_mgr = routes_mgr or RoutesManager(
            config_dir=config.CONFIG_DIR,
            base_domain=config.BASE_DOMAIN,
            tunnel_name=config.TUNNEL_NAME,
            cloudflared_bin=config.CLOUDFLARED_BIN,
            container_name=config.CLOUDFLARED_CONTAINER,
            metrics_url=config.METRICS_URL,
            protected_hosts=config.PROTECTED_HOSTS,
            controller=tunnel_mgr.docker,
        )
        self.ops = OperationTracker()
        self._eyeball_lock = threading.Lock()
        self._tunnel_lock = threading.Lock()
        self._stop = threading.Event()
        self._threads: List[threading.Thread] = []
        self.hub_url = (config.HUB_REPORT_URL if hub_url is None else str(hub_url)).strip().rstrip("/")
        self.node_id = (config.NODE_ID if node_id is None else str(node_id)).strip()
        self._hub_secret_override = hub_secret
        self.heartbeat_interval_sec = max(0.05, float(heartbeat_interval_sec))
        self._heartbeat_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def submit_async_op(
        self,
        action: str,
        fn: Callable[[], Dict[str, Any]],
        delay_sec: float = 0.2,
        actor: str = "",
    ) -> str:
        return self.ops.submit(action=action, fn=fn, delay_sec=delay_sec, actor=actor)

    def get_op(self, op_id: str) -> Optional[Dict[str, Any]]:
        return self.ops.get(op_id)

    def get_managed_hosts(self) -> List[str]:
        seen: List[str] = []
        for h in list(self.routes_mgr.get_hostnames()) + list(config.MANAGED_HOSTS):
            hl = h.strip().lower()
            if hl and hl not in seen:
                seen.append(hl)
        return seen

    def list_routes(self) -> Dict[str, Any]:
        return self.routes_mgr.list_routes()

    def discover_services(self) -> Dict[str, Any]:
        routes_data = self.routes_mgr.list_routes()
        items = discover_services(
            docker_client=self.routes_mgr.docker,
            routes=routes_data.get("routes") or [],
        )
        return {
            "ok": True,
            "base_domain": self.routes_mgr.base_domain,
            "count": len(items),
            "services": items,
        }

    def precheck_upsert_route(self, **kwargs: Any) -> Dict[str, Any]:
        return self.routes_mgr.precheck_upsert(**kwargs)

    def upsert_route(self, **kwargs: Any) -> Dict[str, Any]:
        with self._tunnel_lock:
            return self.routes_mgr.upsert_route(self.store, **kwargs)

    def precheck_delete_route(self, **kwargs: Any) -> Dict[str, Any]:
        return self.routes_mgr.precheck_delete(**kwargs)

    def delete_route(self, **kwargs: Any) -> Dict[str, Any]:
        with self._tunnel_lock:
            return self.routes_mgr.delete_route(self.store, **kwargs)

    def is_heartbeat_enabled(self) -> bool:
        return bool(self.hub_url and self.node_id)

    def _resolve_hub_secret(self) -> str:
        if self._hub_secret_override is not None:
            return str(self._hub_secret_override).strip()
        return str(config.HUB_SECRET or "").strip()

    def build_heartbeat_payload(self) -> Dict[str, Any]:
        self.refresh_live_metrics()
        snap = self.store.snapshot()
        ds = snap.get("settings", {}).get("dns_sync")
        if isinstance(ds, dict) and ds.get("webhook_secret"):
            ds["webhook_secret"] = "***"
        return {
            "node_id": self.node_id,
            "sent_at": int(time.time()),
            "app_version": config.APP_VERSION,
            "api_version": config.API_VERSION,
            "managed_hosts": self.get_managed_hosts(),
            "base_domain": getattr(self.routes_mgr, "base_domain", config.BASE_DOMAIN),
            "tunnel_name": getattr(self.routes_mgr, "tunnel_name", config.TUNNEL_NAME),
            "verify_host": getattr(self.tunnel_mgr, "verify_host", config.VERIFY_HOST),
            "lan_ip": config.LAN_IP,
            "dns_port": config.DNS_PORT,
            "runtime": config.RUNTIME_MODE,
            "platform": platform.system(),
            "desktop_mode": config.DESKTOP_MODE,
            "state": snap,
        }

    def _sign_heartbeat_headers(
        self,
        secret: str,
        path_with_query: str,
        body_bytes: bytes,
        ts: Optional[int] = None,
        nonce: Optional[str] = None,
    ) -> Dict[str, str]:
        req_ts = int(time.time()) if ts is None else int(ts)
        req_nonce = nonce or secrets.token_hex(16)
        body_hash = hashlib.sha256(body_bytes or b"").hexdigest()
        canonical = f"{req_ts}\n{req_nonce}\nPOST\n{path_with_query}\n{body_hash}"
        sig = hmac.new(secret.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()
        return {
            "X-CF-Hub-Ts": str(req_ts),
            "X-CF-Hub-Nonce": req_nonce,
            "X-CF-Hub-Sig": sig,
            "X-CF-Hub-Actor": f"agent:{self.node_id}",
            "Content-Type": "application/json; charset=utf-8",
            "Connection": "close",
            "User-Agent": f"cf-opt-agent/{config.APP_VERSION}",
        }

    def send_heartbeat_once(self, timeout: float = 5.0) -> Tuple[bool, str]:
        if not self.is_heartbeat_enabled():
            return False, "heartbeat_disabled"
        secret = self._resolve_hub_secret()
        if not secret:
            return False, "missing_hub_secret"
        target_url = f"{self.hub_url}/api/hub/heartbeat"
        parsed_path = urlparse(target_url).path or "/api/hub/heartbeat"
        payload = self.build_heartbeat_payload()
        body_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers = self._sign_heartbeat_headers(secret=secret, path_with_query=parsed_path, body_bytes=body_bytes)
        req = urllib.request.Request(target_url, data=body_bytes, headers=headers, method="POST")
        try:
            with self._heartbeat_opener.open(req, timeout=timeout) as resp:
                resp.read()
                if 200 <= resp.status < 300:
                    return True, "ok"
                return False, f"http_{resp.status}"
        except urllib.error.HTTPError as exc:
            try:
                exc.read()
            except Exception:
                pass
            return False, f"http_{exc.code}"
        except Exception as exc:
            return False, str(exc)

    def start_schedulers(self) -> None:
        t1 = threading.Thread(target=self._tunnel_loop, name="tunnel-sched", daemon=True)
        t2 = threading.Thread(target=self._eyeball_loop, name="eyeball-sched", daemon=True)
        t1.start()
        t2.start()
        self._threads = [t1, t2]
        if self.is_heartbeat_enabled():
            t3 = threading.Thread(target=self._heartbeat_loop, name="hub-heartbeat", daemon=True)
            t3.start()
            self._threads.append(t3)

    def stop(self) -> None:
        self._stop.set()

    def get_active_eyeball_ip(self) -> str:
        return self.store.snapshot().get("eyeball", {}).get("active_ip", "")

    def refresh_live_metrics(self) -> Dict[str, Any]:
        metrics = read_cloudflared_metrics(config.METRICS_URL)
        self.store.update(lambda s: s["tunnel"].__setitem__("live_metrics", metrics))
        return metrics

    def scan_tunnel(self, allow_auto_switch: bool = True) -> Dict[str, Any]:
        if not self._tunnel_lock.acquire(blocking=False):
            return {"ok": False, "busy": True, "error": "tunnel scan already running"}
        try:
            self.store.update(lambda s: s["tunnel"].update({"scanning": True, "last_error": ""}))
            candidates = scan_tunnel_edges(probes=3, timeout=2.5)
            metrics = read_cloudflared_metrics(config.METRICS_URL)
            now_ts = int(time.time())

            def _save_scan(s: Dict[str, Any]) -> None:
                s["tunnel"]["candidates"] = candidates
                s["tunnel"]["live_metrics"] = metrics
                s["tunnel"]["last_scan_at"] = now_ts
                s["tunnel"]["scanning"] = False

            snap = self.store.update(_save_scan)
            t_state = snap["tunnel"]
            settings = snap["settings"]
            best = select_best_edges(candidates, ip_version=t_state.get("ip_version", "auto"), count=4)

            switch_result = None
            decision_reason = "auto switch disabled for this call"
            if allow_auto_switch:
                do_switch, decision_reason = should_auto_switch(
                    t_state, settings, candidates, best, metrics, now_ts=now_ts
                )
                if do_switch:
                    switch_result = self.tunnel_mgr.apply(
                        self.store,
                        mode="auto",
                        protocol=t_state.get("protocol", "auto"),
                        ip_version=t_state.get("ip_version", "auto"),
                        edges=[c["endpoint"] for c in best],
                        reason=decision_reason,
                    )
            return {
                "ok": True,
                "scanned": len(candidates),
                "top_edges": best,
                "decision": decision_reason,
                "switch_result": switch_result,
                "metrics": metrics,
            }
        except Exception as exc:
            self.store.update(lambda s: s["tunnel"].update({"scanning": False, "last_error": str(exc)}))
            self.store.add_history("tunnel", "scan_error", str(exc), ok=False)
            return {"ok": False, "error": str(exc)}
        finally:
            self._tunnel_lock.release()

    def scan_eyeball(self, allow_auto_switch: bool = True) -> Dict[str, Any]:
        if not self._eyeball_lock.acquire(blocking=False):
            return {"ok": False, "busy": True, "error": "eyeball scan already running"}
        try:
            self.store.update(lambda s: s["eyeball"].update({"scanning": True, "last_error": ""}))
            snap = self.store.snapshot()
            settings = snap["settings"]
            candidates = run_eyeball_scan(
                verify_host=config.VERIFY_HOST,
                ip_version=settings.get("eyeball_ip_version", "4"),
                cfst_bin=config.CFST_BIN,
                cfst_dir=config.CFST_DIR,
                speed_url=settings.get("cfst_speed_url", ""),
            )
            now_ts = int(time.time())
            verified = [c for c in candidates if c.get("ok")]
            switched = False
            best = verified[0] if verified else None

            def _save(s: Dict[str, Any]) -> None:
                nonlocal switched
                eb = s["eyeball"]
                eb["candidates"] = candidates[:20]
                eb["last_scan_at"] = now_ts
                eb["scanning"] = False
                if allow_auto_switch and eb.get("mode") == "auto" and best:
                    prev_ip = eb.get("active_ip", "")
                    eb["active_ip"] = best["ip"]
                    eb["active_colo"] = best["colo"]
                    eb["active_rtt_ms"] = best["rtt_ms"]
                    eb["active_speed_mbps"] = best["speed_mbps"]
                    eb["active_ttfb_ms"] = best["ttfb_ms"]
                    if prev_ip != best["ip"]:
                        eb["last_switch_at"] = now_ts
                        switched = True

            snap = self.store.update(_save)
            if switched and best:
                self.store.add_history(
                    "eyeball",
                    "auto_switch",
                    f"自动切换优选 IP -> {best['ip']} ({best['colo']}, TTFB {best['ttfb_ms']}ms, {best['speed_mbps']}MB/s)",
                    ok=True,
                )
                ok_sync, sync_msg = sync_external_dns(
                    snap["settings"].get("dns_sync", {}),
                    self.get_managed_hosts(),
                    best["ip"],
                    colo=best["colo"],
                    speed_mbps=best["speed_mbps"],
                    ttfb_ms=best["ttfb_ms"],
                )
                if sync_msg != "disabled":
                    self.store.add_history("dns_sync", "sync", sync_msg, ok=ok_sync)
            elif not verified:
                self.store.add_history("eyeball", "scan_warn", "未找到返回 HTTP 200 的优选节点", ok=False)

            return {
                "ok": True,
                "total": len(candidates),
                "verified": len(verified),
                "best": best,
                "switched": switched,
            }
        except Exception as exc:
            self.store.update(lambda s: s["eyeball"].update({"scanning": False, "last_error": str(exc)}))
            self.store.add_history("eyeball", "scan_error", str(exc), ok=False)
            return {"ok": False, "error": str(exc)}
        finally:
            self._eyeball_lock.release()

    def select_eyeball(self, mode: str, ip: str = "") -> Dict[str, Any]:
        mode = (mode or "auto").strip().lower()
        if mode not in {"auto", "manual"}:
            return {"ok": False, "error": "mode must be 'auto' or 'manual'"}

        snap = self.store.snapshot()
        now_ts = int(time.time())
        if mode == "manual":
            ip_s = ip.strip()
            try:
                ipaddress.ip_address(ip_s)
            except ValueError:
                return {"ok": False, "error": f"invalid IP address: {ip_s}"}

            cand = next((c for c in snap["eyeball"].get("candidates", []) if c["ip"] == ip_s), None)
            if not cand:
                v = verify_eyeball_ip(ip_s, verify_host=config.VERIFY_HOST, timeout=5.5)
                if not v["ok"]:
                    return {
                        "ok": False,
                        "error": f"节点 {ip_s} 验活失败 (HTTP {v['http_code']})，拒绝锁定",
                    }
                cand = {
                    "ip": ip_s,
                    "colo": v["colo"],
                    "rtt_ms": v["conn_ms"],
                    "ttfb_ms": v["ttfb_ms"],
                    "speed_mbps": 0.0,
                }

            def _lock(s: Dict[str, Any]) -> None:
                eb = s["eyeball"]
                eb["mode"] = "manual"
                eb["locked_ip"] = ip_s
                eb["active_ip"] = ip_s
                eb["active_colo"] = cand.get("colo", "?")
                eb["active_rtt_ms"] = cand.get("rtt_ms")
                eb["active_speed_mbps"] = cand.get("speed_mbps")
                eb["active_ttfb_ms"] = cand.get("ttfb_ms")
                eb["last_switch_at"] = now_ts

            snap = self.store.update(_lock)
            self.store.add_history(
                "eyeball",
                "manual_lock",
                f"手动锁定优选 IP -> {ip_s} ({cand.get('colo', '?')})",
                ok=True,
            )
            ok_sync, sync_msg = sync_external_dns(
                snap["settings"].get("dns_sync", {}),
                self.get_managed_hosts(),
                ip_s,
                colo=cand.get("colo", ""),
                speed_mbps=float(cand.get("speed_mbps") or 0.0),
                ttfb_ms=float(cand.get("ttfb_ms") or 0.0),
            )
            if sync_msg != "disabled":
                self.store.add_history("dns_sync", "sync", sync_msg, ok=ok_sync)
            return {"ok": True, "mode": "manual", "active_ip": ip_s, "colo": cand.get("colo", "?")}

        verified = [c for c in snap["eyeball"].get("candidates", []) if c.get("ok")]
        best = verified[0] if verified else None

        def _auto(s: Dict[str, Any]) -> None:
            eb = s["eyeball"]
            eb["mode"] = "auto"
            eb["locked_ip"] = ""
            if best:
                eb["active_ip"] = best["ip"]
                eb["active_colo"] = best["colo"]
                eb["active_rtt_ms"] = best["rtt_ms"]
                eb["active_speed_mbps"] = best["speed_mbps"]
                eb["active_ttfb_ms"] = best["ttfb_ms"]
                eb["last_switch_at"] = now_ts

        self.store.update(_auto)
        self.store.add_history(
            "eyeball",
            "auto_mode",
            "已恢复自动优选模式" + (f"（当前最优 {best['ip']} / {best['colo']}）" if best else ""),
            ok=True,
        )
        return {"ok": True, "mode": "auto", "active_ip": best["ip"] if best else ""}

    def precheck_select_tunnel(
        self,
        mode: str,
        edges: Optional[List[str]] = None,
        protocol: Optional[str] = None,
        ip_version: Optional[str] = None,
    ) -> Dict[str, Any]:
        if mode not in {"cf-default", "auto", "manual"}:
            return {"ok": False, "error": f"invalid mode: {mode}"}
        if protocol is not None and str(protocol).strip().lower() not in VALID_PROTOCOLS:
            return {"ok": False, "error": f"invalid protocol: {protocol}"}
        if ip_version is not None and str(ip_version).strip().lower() not in VALID_IP_VERSIONS:
            return {"ok": False, "error": f"invalid ip_version: {ip_version}"}
        if mode == "manual" and edges:
            for e in edges:
                es = str(e).strip()
                if not es:
                    continue
                try:
                    validate_edge_endpoint(es)
                except ValueError as exc:
                    return {"ok": False, "error": str(exc)}
        return {"ok": True}

    def select_tunnel(
        self,
        mode: str,
        edges: Optional[List[str]] = None,
        protocol: Optional[str] = None,
        ip_version: Optional[str] = None,
        verify_timeout: int = 15,
        actor: str = "",
    ) -> Dict[str, Any]:
        with self._tunnel_lock:
            snap = self.store.snapshot()
            t_state = snap["tunnel"]
            eff_proto = protocol if protocol is not None else t_state.get("protocol", "auto")
            eff_ipv = ip_version if ip_version is not None else t_state.get("ip_version", "auto")

            if mode == "cf-default":
                target_edges: List[str] = []
                reason = "用户切换回 Cloudflare 默认自动发现"
            elif mode == "auto":
                cands = t_state.get("candidates") or scan_tunnel_edges(probes=3, timeout=2.5)
                best = select_best_edges(cands, ip_version=eff_ipv, count=4)
                target_edges = [c["endpoint"] for c in best]
                reason = "用户恢复自动回源择优"
            elif mode == "manual":
                target_edges = [e.strip() for e in (edges or []) if e.strip()]
                if not target_edges:
                    target_edges = t_state.get("active_edges") or []
                reason = "用户手动锁定 Tunnel Edge / 协议"
            else:
                return {"ok": False, "error": f"invalid mode: {mode}"}

            return self.tunnel_mgr.apply(
                self.store,
                mode=mode,
                protocol=eff_proto,
                ip_version=eff_ipv,
                edges=target_edges,
                reason=reason,
                verify_timeout=verify_timeout,
                actor=actor,
            )

    def update_settings(self, patch: Dict[str, Any], actor: str = "") -> Dict[str, Any]:
        def _apply(s: Dict[str, Any]) -> None:
            st = s["settings"]
            for key, lo, hi in (
                ("eyeball_interval_min", 10, 1440),
                ("tunnel_interval_min", 5, 1440),
                ("tunnel_cooldown_min", 5, 1440),
            ):
                if key in patch:
                    st[key] = max(lo, min(hi, int(patch[key])))
            if "tunnel_improve_threshold_ms" in patch:
                st["tunnel_improve_threshold_ms"] = max(1.0, min(200.0, float(patch["tunnel_improve_threshold_ms"])))
            if "tunnel_degraded_rtt_ms" in patch:
                st["tunnel_degraded_rtt_ms"] = max(100.0, min(2000.0, float(patch["tunnel_degraded_rtt_ms"])))
            if patch.get("eyeball_ip_version") in {"4", "6"}:
                st["eyeball_ip_version"] = patch["eyeball_ip_version"]
            if "cfst_speed_url" in patch:
                st["cfst_speed_url"] = str(patch["cfst_speed_url"]).strip()
            if isinstance(patch.get("dns_sync"), dict):
                ds = st.setdefault("dns_sync", {})
                for k in ("enabled", "provider", "webhook_url", "webhook_secret"):
                    if k in patch["dns_sync"]:
                        ds[k] = patch["dns_sync"][k]

        snap = self.store.update(_apply)
        self.store.add_history("settings", "update", "更新定时调度与防抖策略", ok=True, actor=actor)
        return {"ok": True, "settings": snap["settings"]}

    def export_client_config(self, fmt: str) -> str:
        snap = self.store.snapshot()
        ip = snap["eyeball"].get("active_ip") or "<待测速生成>"
        colo = snap["eyeball"].get("active_colo") or "?"
        hosts = self.get_managed_hosts()
        lan_ip = config.LAN_IP
        dns_port = config.DNS_PORT

        if fmt == "hosts":
            lines = [f"# Cloudflare 优选 IP ({colo}) - 由 cf-optimizer 自动生成"]
            for h in hosts:
                lines.append(f"{ip} {h}")
            return "\n".join(lines) + "\n"

        if fmt == "clash":
            lines = [
                f"# Clash / Mihomo 配置片段（当前最优节点: {ip} / {colo}）",
                "# 1) 在 rules: 最顶部加入直连规则，避免代理绕路境外节点：",
                "rules:",
            ]
            for h in hosts:
                lines.append(f"  - DOMAIN,{h},DIRECT")
            lines.extend(
                [
                    "",
                    "# 2A) 方式一：固定写入当前优选 IP",
                    "hosts:",
                ]
            )
            for h in hosts:
                lines.append(f"  '{h}': '{ip}'")
            lines.extend(
                [
                    "",
                    "# 2B) 方式二（局域网推荐，自动跟随切节点）：用 nameserver-policy 指向 NAS 内置 DNS",
                    "dns:",
                    "  nameserver-policy:",
                ]
            )
            for h in hosts:
                lines.append(f"    '{h}': '{lan_ip}:{dns_port}'")
            return "\n".join(lines) + "\n"

        if fmt == "surge":
            lines = [
                f"# Surge / Shadowrocket 配置片段（当前最优节点: {ip} / {colo}）",
                "[Rule]",
            ]
            for h in hosts:
                lines.append(f"DOMAIN,{h},DIRECT")
            lines.extend(["", "[Host]"])
            for h in hosts:
                lines.append(f"{h} = {ip}")
            lines.extend(
                [
                    "",
                    f"# 局域网自动跟随（可选）：{hosts[0]} = server:{lan_ip}:{dns_port}",
                ]
            )
            return "\n".join(lines) + "\n"

        return ""

    def _tunnel_loop(self) -> None:
        self._stop.wait(15)
        while not self._stop.is_set():
            snap = self.store.snapshot()
            interval = max(5, int(snap["settings"].get("tunnel_interval_min", 30))) * 60
            last = snap["tunnel"].get("last_scan_at") or 0
            if int(time.time()) - last >= interval:
                self.scan_tunnel(allow_auto_switch=True)
            else:
                self.refresh_live_metrics()
            self._stop.wait(60)

    def _eyeball_loop(self) -> None:
        self._stop.wait(25)
        while not self._stop.is_set():
            snap = self.store.snapshot()
            interval = max(10, int(snap["settings"].get("eyeball_interval_min", 120))) * 60
            last = snap["eyeball"].get("last_scan_at") or 0
            if int(time.time()) - last >= interval:
                self.scan_eyeball(allow_auto_switch=True)
            self._stop.wait(60)

    def _heartbeat_loop(self) -> None:
        self._stop.wait(1.0)
        while not self._stop.is_set():
            try:
                self.send_heartbeat_once()
            except Exception:
                pass
            self._stop.wait(self.heartbeat_interval_sec)
