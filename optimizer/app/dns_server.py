import socket
import struct
import threading
from typing import Any, Callable, List, Optional, Tuple


def parse_dns_question(packet: bytes) -> Optional[Tuple[int, int, str, int, int, int]]:
    """Return (txid, flags, qname_lower, qtype, qclass, question_end_offset)."""
    if len(packet) < 12:
        return None
    txid, flags, qdcount, _, _, _ = struct.unpack("!HHHHHH", packet[:12])
    if qdcount < 1:
        return None
    idx = 12
    labels: List[str] = []
    while idx < len(packet):
        length = packet[idx]
        if length == 0:
            idx += 1
            break
        if (length & 0xC0) == 0xC0:
            return None
        idx += 1
        if idx + length > len(packet):
            return None
        labels.append(packet[idx : idx + length].decode("ascii", errors="ignore"))
        idx += length
    if idx + 4 > len(packet):
        return None
    qtype, qclass = struct.unpack("!HH", packet[idx : idx + 4])
    qname = ".".join(labels).lower()
    return txid, flags, qname, qtype, qclass, idx + 4


def build_dns_response(
    query: bytes,
    question_end: int,
    qtype: int,
    active_ip: str,
    ttl: int = 60,
) -> bytes:
    txid, req_flags = struct.unpack("!HH", query[:4])
    rd = req_flags & 0x0100
    resp_flags = 0x8400 | rd | 0x0080
    question = query[12:question_end]

    answer = b""
    ancount = 0
    if active_ip:
        is_v6 = ":" in active_ip
        if qtype == 1 and not is_v6:
            rdata = socket.inet_pton(socket.AF_INET, active_ip)
            answer = struct.pack("!HHHLH", 0xC00C, 1, 1, ttl, len(rdata)) + rdata
            ancount = 1
        elif qtype == 28 and is_v6:
            rdata = socket.inet_pton(socket.AF_INET6, active_ip)
            answer = struct.pack("!HHHLH", 0xC00C, 28, 1, ttl, len(rdata)) + rdata
            ancount = 1

    header = struct.pack("!HHHHHH", txid, resp_flags, 1, ancount, 0, 0)
    return header + question + answer


def _detect_upstream() -> Tuple[str, int]:
    try:
        with open("/etc/resolv.conf", "r", encoding="utf-8") as f:
            for line in f:
                parts = line.strip().split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    ip = parts[1]
                    if ":" not in ip and not ip.startswith("127."):
                        return (ip, 53)
    except Exception:
        pass
    return ("223.5.5.5", 53)


class PreferredDNSServer:
    def __init__(
        self,
        port: int,
        managed_hosts: Any,
        get_active_ip: Callable[[], str],
        upstream: Optional[Tuple[str, int]] = None,
    ):
        self.port = port
        if callable(managed_hosts):
            self._get_hosts = managed_hosts
        else:
            static = {h.strip().lower().rstrip(".") for h in managed_hosts if h.strip()}
            self._get_hosts = lambda: static
        self.get_active_ip = get_active_ip
        self.upstream = upstream or _detect_upstream()
        self._stop = threading.Event()
        self._sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None

    def _managed_set(self) -> set:
        return {h.strip().lower().rstrip(".") for h in self._get_hosts() if h.strip()}

    def start(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("0.0.0.0", self.port))
        sock.settimeout(1.0)
        self._sock = sock
        self._thread = threading.Thread(target=self._serve, name="cf-opt-dns", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass

    def _forward_upstream(self, query: bytes) -> Optional[bytes]:
        up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        up.settimeout(2.0)
        try:
            up.sendto(query, self.upstream)
            data, _ = up.recvfrom(4096)
            return data
        except Exception:
            return None
        finally:
            up.close()

    def handle_packet(self, data: bytes) -> Optional[bytes]:
        parsed = parse_dns_question(data)
        if not parsed:
            return None
        _, _, qname, qtype, qclass, qend = parsed
        if qclass == 1 and qname in self._managed_set():
            active_ip = self.get_active_ip()
            if active_ip:
                return build_dns_response(data, qend, qtype, active_ip, ttl=60)
        return self._forward_upstream(data)

    def _serve(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                data, addr = self._sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                reply = self.handle_packet(data)
                if reply:
                    self._sock.sendto(reply, addr)
            except Exception:
                continue
