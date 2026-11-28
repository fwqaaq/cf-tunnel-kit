import json
import time
import urllib.request
from typing import Any, Dict, List, Tuple


def sync_external_dns(
    dns_sync_cfg: Dict[str, Any],
    hosts: List[str],
    ip: str,
    colo: str = "",
    speed_mbps: float = 0.0,
    ttfb_ms: float = 0.0,
) -> Tuple[bool, str]:
    """Pluggable external DNS sync hook (ready for future SaaS + Aliyun/DNSPod/Huawei DNS)."""
    if not dns_sync_cfg.get("enabled"):
        return True, "disabled"

    provider = (dns_sync_cfg.get("provider") or "webhook").strip().lower()
    if provider == "webhook":
        url = (dns_sync_cfg.get("webhook_url") or "").strip()
        if not url:
            return False, "webhook_url is empty"
        payload = json.dumps(
            {
                "event": "eyeball_ip_updated",
                "hosts": hosts,
                "ip": ip,
                "colo": colo,
                "speed_mbps": speed_mbps,
                "ttfb_ms": ttfb_ms,
                "ts": int(time.time()),
            }
        ).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        secret = (dns_sync_cfg.get("webhook_secret") or "").strip()
        if secret:
            headers["X-Webhook-Secret"] = secret
        req = urllib.request.Request(url, data=payload, headers=headers, method="POST")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=8.0) as resp:
                return (200 <= resp.status < 300), f"webhook HTTP {resp.status}"
        except Exception as exc:
            return False, f"webhook error: {exc}"

    return False, f"provider '{provider}' not configured"
