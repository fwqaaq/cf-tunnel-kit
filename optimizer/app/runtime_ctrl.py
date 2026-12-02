import json
import os
import shlex
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from docker_api import DockerClient


def read_edge_env_file(env_path: Path) -> Dict[str, str]:
    values = {"CF_PROTOCOL": "auto", "CF_EDGE_IP_VERSION": "auto", "CF_EDGES": ""}
    if not env_path.exists():
        return values
    for raw in env_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip().strip('"').strip("'")
        if k in values:
            values[k] = v
    return values


def build_cloudflared_args(
    config_dir: Path,
    metrics_url: str = "http://127.0.0.1:20241/metrics",
) -> List[str]:
    cfg_yml = (config_dir / "config.yml").as_posix()
    edge_cfg = read_edge_env_file(config_dir / "edge.env")

    parsed_m = urlparse(metrics_url)
    metrics_host = parsed_m.hostname or "127.0.0.1"
    metrics_port = parsed_m.port or 20241
    metrics_addr = f"{metrics_host}:{metrics_port}"

    args = [
        "tunnel",
        "--no-autoupdate",
        "--metrics",
        metrics_addr,
        "--config",
        cfg_yml,
    ]
    proto = edge_cfg.get("CF_PROTOCOL", "auto").strip().lower()
    if proto and proto != "auto":
        args.extend(["--protocol", proto])

    ipv = edge_cfg.get("CF_EDGE_IP_VERSION", "auto").strip().lower()
    if ipv and ipv != "auto":
        args.extend(["--edge-ip-version", ipv])

    edges = edge_cfg.get("CF_EDGES", "").strip()
    if edges:
        for edge in edges.split(","):
            ep = edge.strip()
            if ep:
                args.extend(["--edge", ep])

    args.append("run")
    return args


def _clean_direct_env() -> Dict[str, str]:
    return {
        k: v
        for k, v in os.environ.items()
        if k.lower() not in {"http_proxy", "https_proxy", "all_proxy", "no_proxy"}
    }


class DockerController:
    mode = "docker"

    def __init__(
        self,
        container_name: str = "cloudflared",
        socket_path: str = "/var/run/docker.sock",
        docker_client: Optional[DockerClient] = None,
    ):
        self.container_name = container_name
        self.socket_path = socket_path
        self.docker = docker_client or DockerClient(socket_path=socket_path)

    def start(self) -> Tuple[bool, str]:
        return True, "managed by docker"

    def stop(self) -> None:
        pass

    def restart_container(self, name: Optional[str] = None, stop_timeout: int = 5) -> Tuple[bool, str]:
        target = name or self.container_name
        if os.name != "nt" and Path(self.socket_path).exists():
            ok, msg = self.docker.restart_container(target, stop_timeout=stop_timeout)
            if ok:
                return True, msg
            # If socket failed unexpectedly, still try CLI fallback if docker exists
            if not shutil.which("docker"):
                return False, msg

        docker_bin = shutil.which("docker")
        if not docker_bin:
            return False, f"docker socket unavailable ({self.socket_path}) and docker CLI not found"
        try:
            res = subprocess.run(
                [docker_bin, "restart", "-t", str(stop_timeout), target],
                capture_output=True,
                text=True,
                timeout=45,
            )
            if res.returncode == 0:
                return True, "restarted via docker cli"
            cli_err = (res.stderr or res.stdout).strip()[:200]
        except Exception as exc:
            cli_err = f"docker cli error: {exc}"

        try:
            subprocess.run(
                [docker_bin, "kill", target],
                capture_output=True,
                text=True,
                timeout=15,
            )
            res_start = subprocess.run(
                [docker_bin, "start", target],
                capture_output=True,
                text=True,
                timeout=90,
            )
            if res_start.returncode == 0:
                return True, "restarted via docker cli (kill+start)"
            return False, (res_start.stderr or res_start.stdout).strip()[:200] or cli_err
        except Exception as exc:
            return False, f"{cli_err}; kill+start fallback error: {exc}"

    def list_containers(self) -> list:
        if os.name != "nt" and Path(self.socket_path).exists():
            try:
                return self.docker.list_containers()
            except Exception:
                pass
        docker_bin = shutil.which("docker")
        if not docker_bin:
            return []
        try:
            res = subprocess.run(
                [docker_bin, "ps", "--no-trunc", "--format", "{{json .}}"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if res.returncode != 0:
                return []
            out = []
            for line in res.stdout.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    raw = json.loads(line)
                    out.append(
                        {
                            "Names": ["/" + raw.get("Names", "")],
                            "Image": raw.get("Image", ""),
                            "Status": raw.get("Status", ""),
                            "HostConfig": {"NetworkMode": raw.get("Networks", "")},
                            "Ports": _parse_docker_cli_ports(raw.get("Ports", "")),
                        }
                    )
                except Exception:
                    continue
            return out
        except Exception:
            return []


def _parse_docker_cli_ports(ports_str: str) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    for part in (ports_str or "").split(","):
        part = part.strip()
        if "->" not in part:
            continue
        left, right = part.split("->", 1)
        proto = "tcp"
        if "/" in right:
            priv_s, proto = right.split("/", 1)
        else:
            priv_s = right
        pub_s = left.rsplit(":", 1)[-1]
        try:
            items.append(
                {
                    "PublicPort": int(pub_s),
                    "PrivatePort": int(priv_s),
                    "Type": proto.lower(),
                }
            )
        except ValueError:
            continue
    return items


class NativeProcessController:
    mode = "native"

    def __init__(
        self,
        cloudflared_bin: str,
        config_dir: Path,
        data_dir: Path,
        metrics_url: str = "http://127.0.0.1:20241/metrics",
        extra_args: Optional[List[str]] = None,
    ):
        self.cloudflared_bin = cloudflared_bin
        self.config_dir = config_dir
        self.data_dir = data_dir
        self.metrics_url = metrics_url
        self.extra_args = extra_args
        self.log_path = data_dir / "cloudflared.log"
        self._lock = threading.RLock()
        self._proc: Optional[subprocess.Popen] = None
        self._log_fh = None
        self._stop_event = threading.Event()
        self._restarting = False
        self._watchdog_thread: Optional[threading.Thread] = None

    def _spawn_locked(self) -> Tuple[bool, str]:
        cfg_file = self.config_dir / "config.yml"
        if self.extra_args is None and not cfg_file.exists():
            return False, f"未找到 {cfg_file}，请先运行安装引导生成配置"
        if not Path(self.cloudflared_bin).exists() and not shutil.which(self.cloudflared_bin):
            return False, f"未找到 cloudflared 可执行文件: {self.cloudflared_bin}"

        args = (
            list(self.extra_args)
            if self.extra_args is not None
            else build_cloudflared_args(self.config_dir, self.metrics_url)
        )
        cmd = [self.cloudflared_bin] + args

        self.data_dir.mkdir(parents=True, exist_ok=True)
        # Rotate log if > 5 MB
        try:
            if self.log_path.exists() and self.log_path.stat().st_size > 5 * 1024 * 1024:
                bak = self.log_path.with_suffix(".log.1")
                if bak.exists():
                    bak.unlink()
                os.replace(self.log_path, bak)
        except Exception:
            pass

        self._close_log_locked()
        self._log_fh = open(self.log_path, "a", encoding="utf-8", errors="replace")
        self._log_fh.write(f"\n--- [cf-optimizer] starting: {' '.join(shlex.quote(x) for x in cmd)} ---\n")
        self._log_fh.flush()

        kwargs: Dict[str, Any] = {
            "stdout": self._log_fh,
            "stderr": subprocess.STDOUT,
            "env": _clean_direct_env(),
        }
        if os.name == "nt":
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)

        try:
            self._proc = subprocess.Popen(cmd, **kwargs)
        except Exception as exc:
            self._close_log_locked()
            return False, f"启动 cloudflared 失败: {exc}"

        time.sleep(0.5)
        rc = self._proc.poll()
        if rc is not None:
            tail = self._read_log_tail()
            return False, f"cloudflared 启动后立即退出 (code={rc}): {tail}"
        return True, f"started pid={self._proc.pid}"

    def _read_log_tail(self, lines: int = 8) -> str:
        try:
            if not self.log_path.exists():
                return ""
            raw = self.log_path.read_text(encoding="utf-8", errors="replace").splitlines()
            return " | ".join(raw[-lines:])[:300]
        except Exception:
            return ""

    def _close_log_locked(self) -> None:
        if self._log_fh is not None:
            try:
                self._log_fh.close()
            except Exception:
                pass
            self._log_fh = None

    def _terminate_locked(self) -> None:
        if self._proc is None:
            return
        if self._proc.poll() is None:
            try:
                self._proc.terminate()
                self._proc.wait(timeout=4.0)
            except subprocess.TimeoutExpired:
                try:
                    self._proc.kill()
                    self._proc.wait(timeout=2.0)
                except Exception:
                    pass
            except Exception:
                pass
        self._proc = None
        self._close_log_locked()

    def is_running(self) -> bool:
        with self._lock:
            return self._proc is not None and self._proc.poll() is None

    def start(self) -> Tuple[bool, str]:
        with self._lock:
            self._stop_event.clear()
            if self._proc is not None and self._proc.poll() is None:
                ok, msg = True, f"already running pid={self._proc.pid}"
            else:
                ok, msg = self._spawn_locked()
            if self._watchdog_thread is None or not self._watchdog_thread.is_alive():
                self._watchdog_thread = threading.Thread(
                    target=self._watchdog_loop, name="cf-native-watchdog", daemon=True
                )
                self._watchdog_thread.start()
            return ok, msg

    def restart_container(self, name: Optional[str] = None, stop_timeout: int = 5) -> Tuple[bool, str]:
        with self._lock:
            self._restarting = True
            try:
                self._terminate_locked()
                return self._spawn_locked()
            finally:
                self._restarting = False

    def stop(self) -> None:
        self._stop_event.set()
        with self._lock:
            self._terminate_locked()

    def list_containers(self) -> list:
        return DockerController().list_containers()

    def _watchdog_loop(self) -> None:
        while not self._stop_event.wait(2.5):
            with self._lock:
                if self._stop_event.is_set() or self._restarting:
                    continue
                if self._proc is None or self._proc.poll() is not None:
                    if self.extra_args is not None or (self.config_dir / "config.yml").exists():
                        self._spawn_locked()
