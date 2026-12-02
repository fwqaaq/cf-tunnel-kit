import http.client
import json
import socket
from typing import Any, Dict, Tuple


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: str, timeout: float = 15.0):
        super().__init__("localhost", timeout=timeout)
        self.socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self.socket_path)
        self.sock = sock


class DockerClient:
    def __init__(self, socket_path: str = "/var/run/docker.sock"):
        self.socket_path = socket_path

    def _request(
        self, method: str, path: str, timeout: float = 20.0
    ) -> Tuple[int, str]:
        conn = UnixHTTPConnection(self.socket_path, timeout=timeout)
        try:
            conn.request(method, path, headers={"Host": "docker"})
            resp = conn.getresponse()
            body = resp.read().decode("utf-8", errors="replace")
            return resp.status, body
        finally:
            conn.close()

    def restart_container(self, name: str, stop_timeout: int = 5) -> Tuple[bool, str]:
        stop_wait = float(max(12, stop_timeout + 8))
        need_kill = False
        try:
            st, body = self._request(
                "POST", f"/containers/{name}/stop?t={stop_timeout}", timeout=stop_wait
            )
            if st not in (204, 304) and not (200 <= st < 300):
                need_kill = True
        except Exception:
            need_kill = True

        if need_kill:
            try:
                self._request("POST", f"/containers/{name}/kill", timeout=15.0)
            except Exception:
                pass

        try:
            status, body = self._request(
                "POST", f"/containers/{name}/start", timeout=90.0
            )
            if 200 <= status < 300 or status == 304:
                return True, "restarted"
            return False, f"docker start HTTP {status}: {body[:200]}"
        except Exception as exc:
            return False, f"docker socket error: {exc}"

    def inspect_container(self, name: str) -> Dict[str, Any]:
        status, body = self._request("GET", f"/containers/{name}/json", timeout=10.0)
        if status != 200:
            raise RuntimeError(f"docker inspect HTTP {status}: {body[:200]}")
        return json.loads(body)

    def list_containers(self) -> list:
        status, body = self._request("GET", "/containers/json", timeout=10.0)
        if status != 200:
            raise RuntimeError(f"docker list containers HTTP {status}: {body[:200]}")
        data = json.loads(body)
        return data if isinstance(data, list) else []
