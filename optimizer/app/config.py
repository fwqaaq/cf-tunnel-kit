import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from copy import deepcopy
from pathlib import Path
from typing import Any, Dict, List


def env_str(name: str, default: str = "") -> str:
    val = os.environ.get(name)
    return default if val is None or val == "" else val


def env_int(name: str, default: int) -> int:
    try:
        return int(env_str(name, str(default)))
    except ValueError:
        return default


APP_PORT = env_int("CF_OPT_PORT", 18099)
DNS_PORT = env_int("CF_OPT_DNS_PORT", 18053)
DATA_DIR = Path(env_str("CF_OPT_DATA_DIR", "/data"))
CONFIG_DIR = Path(env_str("CF_OPT_CONFIG_DIR", "/etc/cloudflared"))
WEB_DIR = Path(env_str("CF_OPT_WEB_DIR", str(Path(__file__).resolve().parent.parent / "web")))

BASE_DOMAIN = env_str("CF_OPT_BASE_DOMAIN", "example.com").lower().strip(".")
TUNNEL_NAME = env_str("CF_OPT_TUNNEL_NAME", "nas-tunnel")
VERIFY_HOST = env_str("CF_OPT_VERIFY_HOST", f"nas.{BASE_DOMAIN}")
CLOUDFLARED_BIN = env_str("CF_OPT_CLOUDFLARED_BIN", "/usr/local/bin/cloudflared")

PROTECTED_HOSTS = {
    h.strip().lower()
    for h in env_str(
        "CF_OPT_PROTECTED_HOSTS",
        f"cf-opt.{BASE_DOMAIN},ssh.{BASE_DOMAIN}",
    ).split(",")
    if h.strip()
}

MANAGED_HOSTS = [
    h.strip().lower()
    for h in env_str(
        "CF_OPT_MANAGED_HOSTS",
        f"nas.{BASE_DOMAIN},cf-opt.{BASE_DOMAIN},ssh.{BASE_DOMAIN}",
    ).split(",")
    if h.strip()
]

LAN_IP = env_str("CF_OPT_LAN_IP", "192.168.1.100")
METRICS_URL = env_str("CF_OPT_METRICS_URL", "http://127.0.0.1:20241/metrics")
CLOUDFLARED_CONTAINER = env_str("CF_OPT_CLOUDFLARED_CONTAINER", "cloudflared")
CFST_BIN = env_str("CF_OPT_CFST_BIN", "/usr/local/bin/cfst")
CFST_DIR = Path(env_str("CF_OPT_CFST_DIR", "/opt/cfst"))


def default_state() -> Dict[str, Any]:
    return {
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
                "webhook_secret": "",
            },
        },
        "eyeball": {
            "mode": "auto",
            "active_ip": "",
            "active_colo": "",
            "active_rtt_ms": None,
            "active_speed_mbps": None,
            "active_ttfb_ms": None,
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
            "active_edges": [],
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


def _deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    out = deepcopy(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = deepcopy(v)
    return out


class StateStore:
    def __init__(self, path: Path):
        self.path = path
        self.lock = threading.RLock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._state = self._load()

    def _load(self) -> Dict[str, Any]:
        if self.path.exists():
            try:
                raw = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    merged = _deep_merge(default_state(), raw)
                    merged["eyeball"]["scanning"] = False
                    merged["tunnel"]["scanning"] = False
                    return merged
            except Exception:
                pass
        return default_state()

    def _save_locked(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(
            json.dumps(self._state, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        os.replace(tmp, self.path)

    def snapshot(self) -> Dict[str, Any]:
        with self.lock:
            return deepcopy(self._state)

    def update(self, fn) -> Dict[str, Any]:
        with self.lock:
            fn(self._state)
            self._save_locked()
            return deepcopy(self._state)

    def add_history(
        self,
        category: str,
        action: str,
        detail: str,
        ok: bool = True,
    ) -> None:
        entry = {
            "ts": int(time.time()),
            "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
            "category": category,
            "action": action,
            "detail": detail,
            "ok": ok,
        }

        def _append(s: Dict[str, Any]) -> None:
            hist: List[Dict[str, Any]] = s.setdefault("history", [])
            hist.insert(0, entry)
            del hist[100:]

        self.update(_append)


class AuthManager:
    COOKIE_NAME = "cf_opt_session"
    TTL_SECONDS = 7 * 86400

    def __init__(
        self,
        password: str | None = None,
        token: str | None = None,
        cookie_secret: str | None = None,
    ):
        self.password = (
            password if password is not None else env_str("CF_OPT_PASSWORD", "")
        )
        self.token = token if token is not None else env_str("CF_OPT_TOKEN", "")
        self.cookie_secret = (
            cookie_secret
            if cookie_secret is not None
            else env_str("CF_OPT_COOKIE_SECRET", "")
        )
        if not self.cookie_secret:
            self.cookie_secret = hashlib.sha256(
                f"{self.password}:{self.token}:cf-opt".encode("utf-8")
            ).hexdigest()

    def verify_password(self, candidate: str) -> bool:
        if not self.password or not candidate:
            return False
        return hmac.compare_digest(candidate.encode("utf-8"), self.password.encode("utf-8"))

    def verify_bearer(self, auth_header: str) -> bool:
        if not self.token or not auth_header:
            return False
        prefix = "Bearer "
        if not auth_header.startswith(prefix):
            return False
        supplied = auth_header[len(prefix) :].strip()
        return hmac.compare_digest(supplied.encode("utf-8"), self.token.encode("utf-8"))

    def _sign(self, payload: str) -> str:
        return hmac.new(
            self.cookie_secret.encode("utf-8"),
            payload.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

    def issue_session_value(self, now_ts: int | None = None) -> str:
        now = int(time.time()) if now_ts is None else now_ts
        exp = now + self.TTL_SECONDS
        nonce = secrets.token_hex(8)
        payload = f"{exp}.{nonce}"
        sig = self._sign(payload)
        return f"{payload}.{sig}"

    def verify_session_cookie(
        self, cookie_header: str, now_ts: int | None = None
    ) -> bool:
        if not cookie_header:
            return False
        now = int(time.time()) if now_ts is None else now_ts
        for part in cookie_header.split(";"):
            part = part.strip()
            if not part.startswith(f"{self.COOKIE_NAME}="):
                continue
            val = part[len(self.COOKIE_NAME) + 1 :].strip()
            pieces = val.split(".")
            if len(pieces) != 3:
                return False
            exp_s, nonce, sig = pieces
            try:
                exp = int(exp_s)
            except ValueError:
                return False
            if exp < now:
                return False
            expected = self._sign(f"{exp_s}.{nonce}")
            return hmac.compare_digest(sig.encode("utf-8"), expected.encode("utf-8"))
        return False

    def is_authenticated(self, headers: Any) -> bool:
        auth_h = headers.get("Authorization", "") if headers else ""
        if self.verify_bearer(auth_h):
            return True
        cookie_h = headers.get("Cookie", "") if headers else ""
        return self.verify_session_cookie(cookie_h)
