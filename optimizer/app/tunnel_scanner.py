import concurrent.futures
import re
import socket
import statistics
import time
import urllib.request
from typing import Any, Dict, List, Tuple

TUNNEL_REGIONS = ["region1.v2.argotunnel.com", "region2.v2.argotunnel.com"]
TUNNEL_PORT = 7844


def format_edge_endpoint(ip: str, port: int = TUNNEL_PORT) -> str:
    if ":" in ip:
        return f"[{ip}]:{port}"
    return f"{ip}:{port}"


def _probe_tcp(item: Tuple[str, str, int, str], probes: int, timeout: float) -> Dict[str, Any]:
    region, family, af, ip = item
    rtts: List[float] = []
    for _ in range(probes):
        t0 = time.monotonic()
        sock = socket.socket(af, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect((ip, TUNNEL_PORT))
            rtts.append((time.monotonic() - t0) * 1000.0)
        except Exception:
            pass
        finally:
            try:
                sock.close()
            except Exception:
                pass
    loss_pct = round(((probes - len(rtts)) / probes) * 100.0, 1)
    if rtts:
        avg_ms = round(sum(rtts) / len(rtts), 1)
        min_ms = round(min(rtts), 1)
        max_ms = round(max(rtts), 1)
        jitter_ms = round(statistics.pstdev(rtts), 1) if len(rtts) > 1 else 0.0
    else:
        avg_ms = 9999.0
        min_ms = 9999.0
        max_ms = 9999.0
        jitter_ms = 9999.0
    return {
        "region": region,
        "family": family,
        "ip": ip,
        "endpoint": format_edge_endpoint(ip, TUNNEL_PORT),
        "avg_ms": avg_ms,
        "min_ms": min_ms,
        "max_ms": max_ms,
        "jitter_ms": jitter_ms,
        "loss_pct": loss_pct,
        "ok": len(rtts) > 0,
    }


def scan_tunnel_edges(probes: int = 3, timeout: float = 2.5) -> List[Dict[str, Any]]:
    targets: List[Tuple[str, str, int, str]] = []
    seen = set()
    for host in TUNNEL_REGIONS:
        region = host.split(".")[0]
        for af, fam in ((socket.AF_INET, "v4"), (socket.AF_INET6, "v6")):
            try:
                infos = socket.getaddrinfo(host, TUNNEL_PORT, af, socket.SOCK_STREAM)
                for info in infos:
                    ip = info[4][0]
                    if ip not in seen:
                        seen.add(ip)
                        targets.append((region, fam, af, ip))
            except Exception:
                continue

    if not targets:
        return []

    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
        results = list(ex.map(lambda t: _probe_tcp(t, probes, timeout), targets))

    results.sort(key=lambda r: (r["loss_pct"], r["avg_ms"], r["jitter_ms"]))
    return results


def parse_prometheus_metrics(text: str) -> Dict[str, Any]:
    ha_connections = 0
    total_requests = 0
    request_errors = 0
    locations: List[Dict[str, str]] = []
    smoothed_rtts: Dict[str, float] = {}
    min_rtts: Dict[str, float] = {}

    loc_re = re.compile(
        r'^cloudflared_tunnel_server_locations\{connection_id="([^"]+)",edge_location="([^"]+)"\}\s+([0-9.eE+-]+)'
    )
    rtt_s_re = re.compile(
        r'^quic_client_smoothed_rtt\{conn_index="([^"]+)"\}\s+([0-9.eE+-]+)'
    )
    rtt_m_re = re.compile(
        r'^quic_client_min_rtt\{conn_index="([^"]+)"\}\s+([0-9.eE+-]+)'
    )

    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("cloudflared_tunnel_ha_connections "):
            try:
                ha_connections = int(float(line.split()[1]))
            except Exception:
                pass
        elif line.startswith("cloudflared_tunnel_total_requests "):
            try:
                total_requests = int(float(line.split()[1]))
            except Exception:
                pass
        elif line.startswith("cloudflared_tunnel_request_errors "):
            try:
                request_errors = int(float(line.split()[1]))
            except Exception:
                pass
        else:
            m = loc_re.match(line)
            if m and float(m.group(3)) >= 1.0:
                locations.append({"conn_id": m.group(1), "location": m.group(2)})
                continue
            m = rtt_s_re.match(line)
            if m:
                smoothed_rtts[m.group(1)] = round(float(m.group(2)), 1)
                continue
            m = rtt_m_re.match(line)
            if m:
                min_rtts[m.group(1)] = round(float(m.group(2)), 1)

    locations.sort(key=lambda x: x["conn_id"])
    avg_smoothed = (
        round(sum(smoothed_rtts.values()) / len(smoothed_rtts), 1)
        if smoothed_rtts
        else None
    )
    return {
        "reachable": True,
        "ha_connections": ha_connections,
        "locations": locations,
        "smoothed_rtts": smoothed_rtts,
        "min_rtts": min_rtts,
        "avg_smoothed_rtt_ms": avg_smoothed,
        "total_requests": total_requests,
        "request_errors": request_errors,
        "protocol_detected": "quic" if smoothed_rtts else ("http2" if ha_connections > 0 else "unknown"),
    }


def read_cloudflared_metrics(url: str = "http://127.0.0.1:20241/metrics") -> Dict[str, Any]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(url, timeout=3.0) as resp:
            text = resp.read().decode("utf-8", errors="replace")
        return parse_prometheus_metrics(text)
    except Exception as exc:
        return {
            "reachable": False,
            "ha_connections": 0,
            "locations": [],
            "smoothed_rtts": {},
            "min_rtts": {},
            "avg_smoothed_rtt_ms": None,
            "total_requests": 0,
            "request_errors": 0,
            "protocol_detected": "unreachable",
            "error": str(exc),
        }


def select_best_edges(
    candidates: List[Dict[str, Any]],
    ip_version: str = "auto",
    count: int = 4,
) -> List[Dict[str, Any]]:
    fam_filter = {"4": "v4", "6": "v6"}.get(ip_version)
    healthy = [
        c
        for c in candidates
        if c.get("ok")
        and c.get("loss_pct", 100) < 50
        and (fam_filter is None or c.get("family") == fam_filter)
    ]
    healthy.sort(key=lambda r: (r["loss_pct"], r["avg_ms"], r["jitter_ms"]))
    if not healthy:
        return []

    r1 = [c for c in healthy if c.get("region") == "region1"]
    r2 = [c for c in healthy if c.get("region") == "region2"]
    chosen: List[Dict[str, Any]] = []
    chosen_eps = set()

    for pool in (r1[:2], r2[:2]):
        for c in pool:
            if c["endpoint"] not in chosen_eps and len(chosen) < count:
                chosen.append(c)
                chosen_eps.add(c["endpoint"])

    for c in healthy:
        if c["endpoint"] not in chosen_eps and len(chosen) < count:
            chosen.append(c)
            chosen_eps.add(c["endpoint"])

    return chosen


def should_auto_switch(
    tunnel_state: Dict[str, Any],
    settings: Dict[str, Any],
    all_candidates: List[Dict[str, Any]],
    best_edges: List[Dict[str, Any]],
    live_metrics: Dict[str, Any],
    now_ts: int | None = None,
) -> Tuple[bool, str]:
    now = int(time.time()) if now_ts is None else now_ts
    if tunnel_state.get("mode") != "auto":
        return False, f"mode={tunnel_state.get('mode')}, skip auto switch"
    if not best_edges:
        return False, "no healthy tunnel edge candidates"

    best_eps = [c["endpoint"] for c in best_edges]
    active_eps = tunnel_state.get("active_edges") or []
    best_avg = sum(c["avg_ms"] for c in best_edges) / len(best_edges)

    ha = live_metrics.get("ha_connections", 0)
    if live_metrics.get("reachable") is False or ha < 2:
        if best_eps != active_eps:
            return True, f"degraded: ha_connections={ha}, switching to top edges"
        return False, f"degraded: ha_connections={ha}, already on top edges"

    if not active_eps:
        return True, f"initial auto edge pinning (avg {best_avg:.1f}ms)"

    if set(best_eps) == set(active_eps):
        return False, "already on optimal edges"

    degraded_rtt = float(settings.get("tunnel_degraded_rtt_ms", 280.0))
    live_rtt = live_metrics.get("avg_smoothed_rtt_ms")
    if live_rtt is not None and live_rtt > degraded_rtt and (live_rtt - best_avg) >= 10.0:
        return True, f"degraded: live_rtt={live_rtt:.1f}ms > {degraded_rtt:.0f}ms (candidate {best_avg:.1f}ms)"

    cooldown_sec = int(settings.get("tunnel_cooldown_min", 30)) * 60
    last_switch = tunnel_state.get("last_switch_at") or 0
    if now - last_switch < cooldown_sec:
        remain = int((cooldown_sec - (now - last_switch)) / 60) + 1
        return False, f"cooldown active ({remain}m remaining)"

    cand_map = {c["endpoint"]: c for c in all_candidates}
    active_rtts = [
        cand_map[ep]["avg_ms"]
        for ep in active_eps
        if ep in cand_map and cand_map[ep].get("ok")
    ]
    if not active_rtts:
        return True, "active edges no longer healthy in latest scan"

    cur_avg = sum(active_rtts) / len(active_rtts)
    threshold = float(settings.get("tunnel_improve_threshold_ms", 15.0))
    gain = cur_avg - best_avg
    if gain >= threshold:
        return True, f"latency improved by {gain:.1f}ms ({cur_avg:.1f}ms -> {best_avg:.1f}ms)"
    return False, f"gain {gain:.1f}ms < threshold {threshold:.1f}ms"
