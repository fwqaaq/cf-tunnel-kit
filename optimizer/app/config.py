import hashlib
import hmac
import json
import math
import os
import secrets
import shutil
import threading
import time
from copy import deepcopy
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


def env_str(name: str, default: str = "") -> str:
    val = os.environ.get(name)
    return default if val is None or val == "" else val


def env_int(name: str, default: int) -> int:
    try:
        return int(env_str(name, str(default)))
    except ValueError:
        return default


def env_bool(name: str, default: bool = False) -> bool:
    val = os.environ.get(name)
    if val is None or val == "":
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


IS_WINDOWS = os.name == "nt"
REPO_ROOT = Path(__file__).resolve().parent.parent.parent
IN_DOCKER = Path("/.dockerenv").exists()

RUNTIME_MODE = env_str("CF_OPT_RUNTIME", "").strip().lower()
if RUNTIME_MODE not in ("docker", "native"):
    RUNTIME_MODE = "docker" if IN_DOCKER else "native"

DESKTOP_MODE = env_bool("CF_OPT_DESKTOP_MODE", False)

APP_VERSION = "1.2.0"
API_VERSION = 2

APP_PORT = env_int("CF_OPT_PORT", 18099)
DNS_PORT = env_int("CF_OPT_DNS_PORT", 18053)
DATA_DIR = Path(env_str("CF_OPT_DATA_DIR", "/data" if IN_DOCKER else str(REPO_ROOT / "optimizer" / "state")))
CONFIG_DIR = Path(env_str("CF_OPT_CONFIG_DIR", "/etc/cloudflared" if IN_DOCKER else str(REPO_ROOT / "config")))
WEB_DIR = Path(env_str("CF_OPT_WEB_DIR", str(Path(__file__).resolve().parent.parent / "web")))

AUTH_ENV_PATH = Path(env_str("CF_OPT_AUTH_FILE", str(DATA_DIR / "auth.env")))
HUB_SECRET = env_str("CF_OPT_HUB_SECRET")
LOCAL_TOKEN_ONLY = env_bool("CF_OPT_LOCAL_TOKEN_ONLY", True)
NODES_CONFIG_PATH = Path(env_str("CF_OPT_NODES_FILE", str(DATA_DIR / "nodes.json")))
HUB_ENABLED = env_bool("CF_OPT_HUB_ENABLED", False)
HUB_REPORT_URL = env_str("CF_OPT_HUB_URL")
NODE_ID = env_str("CF_OPT_NODE_ID")

BASE_DOMAIN = env_str("CF_OPT_BASE_DOMAIN", "example.com").lower().strip(".")
TUNNEL_NAME = env_str("CF_OPT_TUNNEL_NAME", "nas-tunnel")
VERIFY_HOST = env_str("CF_OPT_VERIFY_HOST", f"nas.{BASE_DOMAIN}")


def resolve_cloudflared_bin() -> str:
    explicit = env_str("CF_OPT_CLOUDFLARED_BIN", "")
    if explicit:
        return explicit
    exe = "cloudflared.exe" if IS_WINDOWS else "cloudflared"
    candidates = [
        REPO_ROOT / "build" / exe,
        Path(f"/usr/local/bin/{exe}"),
        Path(f"/opt/homebrew/bin/{exe}"),
    ]
    for p in candidates:
        if p.exists():
            return str(p)
    found = shutil.which(exe)
    return found or str(REPO_ROOT / "build" / exe)


def resolve_cfst_bin() -> str:
    explicit = env_str("CF_OPT_CFST_BIN", "")
    if explicit:
        return explicit
    exe = "cfst.exe" if IS_WINDOWS else "cfst"
    bin_dir = REPO_ROOT / "optimizer" / "bin"
    if bin_dir.exists():
        for match in bin_dir.rglob(exe):
            if match.is_file():
                return str(match)
    if Path("/usr/local/bin/cfst").exists():
        return "/usr/local/bin/cfst"
    found = shutil.which(exe)
    return found or exe


def resolve_curl_bin() -> str:
    if IS_WINDOWS:
        sys_root = os.environ.get("SystemRoot", r"C:\Windows")
        win_curl = Path(sys_root) / "System32" / "curl.exe"
        if win_curl.exists():
            return str(win_curl)
    return shutil.which("curl") or "curl"


def resolve_docker_socket() -> str:
    explicit = env_str("CF_OPT_DOCKER_SOCKET", "")
    if explicit:
        return explicit
    candidates = [Path("/var/run/docker.sock")]
    try:
        candidates.append(Path.home() / ".docker" / "run" / "docker.sock")
    except RuntimeError:
        pass
    for c in candidates:
        if c.exists():
            return str(c)
    return "/var/run/docker.sock"


CLOUDFLARED_BIN = resolve_cloudflared_bin()
CFST_BIN = resolve_cfst_bin()
CFST_DIR = Path(
    env_str(
        "CF_OPT_CFST_DIR",
        str(Path(CFST_BIN).resolve().parent) if Path(CFST_BIN).exists() else "/opt/cfst",
    )
)
CURL_BIN = resolve_curl_bin()
DOCKER_SOCKET = resolve_docker_socket()

PROTECTED_HOSTS = {
    h.strip().lower()
    for h in env_str(
        "CF_OPT_PROTECTED_HOSTS",
        f"cf-opt.{BASE_DOMAIN},ssh.{BASE_DOMAIN}",
    ).split(",")
    if h.strip()
}
if VERIFY_HOST.lower().startswith("cf-opt"):
    PROTECTED_HOSTS.add(VERIFY_HOST.lower())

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
        actor: str = "",
    ) -> None:
        actor_clean = (actor or "").strip()
        formatted_detail = (
            f"[{actor_clean}] {detail}"
            if actor_clean and not detail.startswith(f"[{actor_clean}]")
            else detail
        )
        entry: Dict[str, Any] = {
            "ts": int(time.time()),
            "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
            "category": category,
            "action": action,
            "detail": formatted_detail,
            "ok": ok,
        }
        if actor_clean:
            entry["actor"] = actor_clean

        def _append(s: Dict[str, Any]) -> None:
            hist: List[Dict[str, Any]] = s.setdefault("history", [])
            hist.insert(0, entry)
            del hist[100:]

        self.update(_append)


def ensure_hub_secret(auth_env_path: Optional[Path] = None) -> str:
    global HUB_SECRET
    path = auth_env_path or AUTH_ENV_PATH
    lines: List[str] = []
    file_secret = ""
    found_idx: Optional[int] = None
    if path.exists():
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except Exception:
            lines = []
        for idx, raw in enumerate(lines):
            s = raw.strip()
            if not s or s.startswith("#") or "=" not in s:
                continue
            k, v = s.split("=", 1)
            if k.strip() == "CF_OPT_HUB_SECRET":
                found_idx = idx
                file_secret = v.strip().strip('"').strip("'")
                break

    env_secret = env_str("CF_OPT_HUB_SECRET").strip()
    secret = env_secret or file_secret or secrets.token_hex(32)

    if not file_secret or (env_secret and file_secret != env_secret):
        new_line = f"CF_OPT_HUB_SECRET={secret}"
        if found_idx is not None:
            lines[found_idx] = new_line
        else:
            lines.append(new_line)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
        os.replace(tmp, path)
        if not IS_WINDOWS:
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass

    os.environ["CF_OPT_HUB_SECRET"] = secret
    HUB_SECRET = secret
    return secret


def _header_get(headers: Any, name: str) -> str:
    if not headers:
        return ""
    if isinstance(headers, dict):
        if name in headers:
            return str(headers.get(name) or "")
        low = name.lower()
        for k, v in headers.items():
            if str(k).lower() == low:
                return str(v or "")
        return ""
    return str(headers.get(name, "") or "")


class AuthManager:
    COOKIE_NAME = "cf_opt_session"
    TTL_SECONDS = 7 * 86400
    HUB_CLOCK_SKEW_SEC = 60
    HUB_NONCE_TTL_SEC = 120
    HUB_NONCE_MAX_SIZE = 4096
    LOGIN_WINDOW_SEC = 300
    LOGIN_MAX_FAILURES = 5
    LOGIN_LOCK_SEC = 300

    def __init__(
        self,
        password: str | None = None,
        token: str | None = None,
        cookie_secret: str | None = None,
        hub_secret: str | None = None,
        local_token_only: bool | None = None,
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
        self.hub_secret = (
            hub_secret if hub_secret is not None else env_str("CF_OPT_HUB_SECRET", "")
        ).strip()
        self.local_token_only = (
            env_bool("CF_OPT_LOCAL_TOKEN_ONLY", True)
            if local_token_only is None
            else bool(local_token_only)
        )
        self._nonce_lock = threading.Lock()
        self._nonce_cache: Dict[str, int] = {}
        self._login_lock = threading.Lock()
        self._login_failures: Dict[str, List[float]] = {}
        self._login_locked_until: Dict[str, float] = {}

    def verify_password(self, candidate: str) -> bool:
        if not self.password or not candidate:
            return False
        return hmac.compare_digest(candidate.encode("utf-8"), self.password.encode("utf-8"))

    def verify_bearer(self, auth_header: str, headers: Any = None) -> bool:
        if self.local_token_only and headers is not None:
            cf_ip = _header_get(headers, "CF-Connecting-IP").strip()
            cf_ray = _header_get(headers, "CF-Ray").strip()
            if cf_ip or cf_ray:
                return False
        if not self.token or not auth_header:
            return False
        prefix = "Bearer "
        if not auth_header.startswith(prefix):
            return False
        supplied = auth_header[len(prefix) :].strip()
        return hmac.compare_digest(supplied.encode("utf-8"), self.token.encode("utf-8"))

    def has_hub_headers(self, headers: Any) -> bool:
        return bool(
            _header_get(headers, "X-CF-Hub-Sig").strip()
            or _header_get(headers, "X-CF-Hub-Ts").strip()
        )

    def verify_hub_signature(
        self,
        headers: Any,
        method: str,
        path_with_query: str,
        body_bytes: bytes = b"",
        now_ts: int | None = None,
        secret: str | None = None,
    ) -> Tuple[bool, str]:
        signing_secret = self.hub_secret if secret is None else str(secret or "")
        if not signing_secret:
            return False, "unauthorized"
        ts_str = _header_get(headers, "X-CF-Hub-Ts").strip()
        nonce = _header_get(headers, "X-CF-Hub-Nonce").strip()
        sig = _header_get(headers, "X-CF-Hub-Sig").strip()
        if not ts_str or not nonce or not sig:
            return False, "unauthorized"
        try:
            ts = int(ts_str)
        except ValueError:
            return False, "unauthorized"

        body_hash = hashlib.sha256(body_bytes or b"").hexdigest()
        canonical = f"{ts_str}\n{nonce}\n{method.upper()}\n{path_with_query}\n{body_hash}"
        expected_sig = hmac.new(
            signing_secret.encode("utf-8"),
            canonical.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(sig.lower().encode("utf-8"), expected_sig.encode("utf-8")):
            return False, "unauthorized"

        now = int(time.time()) if now_ts is None else int(now_ts)
        if abs(now - ts) > self.HUB_CLOCK_SKEW_SEC:
            return False, "clock_skew"

        with self._nonce_lock:
            expired = [
                k for k, v in self._nonce_cache.items() if abs(now - v) > self.HUB_NONCE_TTL_SEC
            ]
            for k in expired:
                del self._nonce_cache[k]
            if nonce in self._nonce_cache:
                return False, "replay_detected"
            if len(self._nonce_cache) >= self.HUB_NONCE_MAX_SIZE:
                overflow = len(self._nonce_cache) - self.HUB_NONCE_MAX_SIZE + 1
                oldest = sorted(self._nonce_cache.items(), key=lambda kv: kv[1])[:overflow]
                for k, _ in oldest:
                    del self._nonce_cache[k]
            self._nonce_cache[nonce] = ts
        return True, "ok"

    def check_login_allowed(
        self, ip: str, now_ts: float | None = None
    ) -> Tuple[bool, int]:
        key = (ip or "unknown").strip() or "unknown"
        now = time.time() if now_ts is None else float(now_ts)
        with self._login_lock:
            locked_until = self._login_locked_until.get(key, 0.0)
            if locked_until > now:
                return False, max(1, math.ceil(locked_until - now))
            if key in self._login_locked_until:
                del self._login_locked_until[key]
            return True, 0

    def record_login_result(
        self, ip: str, ok: bool, now_ts: float | None = None
    ) -> None:
        key = (ip or "unknown").strip() or "unknown"
        now = time.time() if now_ts is None else float(now_ts)
        with self._login_lock:
            if ok:
                self._login_failures.pop(key, None)
                self._login_locked_until.pop(key, None)
                return
            fails = [
                t
                for t in self._login_failures.get(key, [])
                if now - t <= self.LOGIN_WINDOW_SEC
            ]
            fails.append(now)
            if len(fails) >= self.LOGIN_MAX_FAILURES:
                self._login_locked_until[key] = now + self.LOGIN_LOCK_SEC
                self._login_failures.pop(key, None)
            else:
                self._login_failures[key] = fails
            if len(self._login_failures) > 1024:
                stale = [
                    k
                    for k, ts_list in self._login_failures.items()
                    if not ts_list or (now - ts_list[-1] > self.LOGIN_WINDOW_SEC)
                ]
                for k in stale:
                    del self._login_failures[k]
            if len(self._login_locked_until) > 1024:
                stale_locks = [
                    k for k, until in self._login_locked_until.items() if until <= now
                ]
                for k in stale_locks:
                    del self._login_locked_until[k]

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
        auth_h = _header_get(headers, "Authorization")
        if self.verify_bearer(auth_h, headers=headers):
            return True
        cookie_h = _header_get(headers, "Cookie")
        return self.verify_session_cookie(cookie_h)

    def verify_request(
        self,
        method: str,
        path_with_query: str,
        body_bytes: bytes,
        headers: Any,
        now_ts: int | None = None,
    ) -> Tuple[bool, str]:
        if self.has_hub_headers(headers):
            return self.verify_hub_signature(
                headers,
                method,
                path_with_query,
                body_bytes=body_bytes,
                now_ts=now_ts,
            )
        if self.is_authenticated(headers):
            return True, "ok"
        return False, "unauthorized"
