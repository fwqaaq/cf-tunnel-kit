import concurrent.futures
import csv
import os
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List

import config

DEFAULT_SPEED_URL = "https://speed.cloudflare.com/__down?bytes=25000000"
SEED_IPS_V4 = [
    "104.16.91.15",
    "104.24.190.244",
    "162.159.135.42",
    "108.162.198.1",
    "188.114.96.1",
]


def clean_direct_env() -> Dict[str, str]:
    return {
        k: v
        for k, v in os.environ.items()
        if k.lower() not in {"http_proxy", "https_proxy", "all_proxy", "no_proxy"}
    }


def verify_eyeball_ip(
    ip: str,
    verify_host: str = "nas.example.com",
    timeout: float = 7.0,
    fallback_colo: str = "",
) -> Dict[str, Any]:
    env = clean_direct_env()
    is_v6 = ":" in ip
    resolve_arg = f"{verify_host}:443:[{ip}]" if is_v6 else f"{verify_host}:443:{ip}"
    ip_flag = "-6" if is_v6 else "-4"

    http_code = 0
    conn_ms = 9999.0
    tls_ms = 9999.0
    ttfb_ms = 9999.0
    colo = fallback_colo
    hdr_path = str(Path(tempfile.gettempdir()) / f"cf_hdr_{os.getpid()}_{abs(hash(ip)) % 100000}.txt")
    try:
        page_res = subprocess.run(
            [
                config.CURL_BIN,
                ip_flag,
                "-sS",
                "-o",
                os.devnull,
                "-D",
                hdr_path,
                "--max-time",
                str(timeout),
                "--resolve",
                resolve_arg,
                "-w",
                "%{http_code} %{time_connect} %{time_appconnect} %{time_starttransfer}",
                f"https://{verify_host}/",
            ],
            capture_output=True,
            text=True,
            timeout=timeout + 2,
            env=env,
        )
        parts = page_res.stdout.strip().split()
        if len(parts) == 4:
            http_code = int(parts[0])
            conn_ms = round(float(parts[1]) * 1000.0, 1)
            tls_ms = round(float(parts[2]) * 1000.0, 1)
            ttfb_ms = round(float(parts[3]) * 1000.0, 1)
        if os.path.exists(hdr_path):
            with open(hdr_path, "r", encoding="utf-8", errors="replace") as hf:
                for line in hf:
                    if line.lower().startswith("cf-ray:"):
                        ray = line.split(":", 1)[1].strip()
                        if "-" in ray:
                            colo = ray.rsplit("-", 1)[1].strip().upper()
                        break
    except Exception:
        pass
    finally:
        try:
            if os.path.exists(hdr_path):
                os.unlink(hdr_path)
        except Exception:
            pass

    return {
        "ip": ip,
        "family": "v6" if is_v6 else "v4",
        "ok": http_code == 200,
        "http_code": http_code,
        "colo": colo or "?",
        "conn_ms": conn_ms,
        "tls_ms": tls_ms,
        "ttfb_ms": ttfb_ms,
    }


def _parse_cfst_csv(csv_path: Path) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    if not csv_path.exists():
        return rows
    with csv_path.open("r", encoding="utf-8", errors="replace") as f:
        reader = csv.reader(f)
        header = next(reader, None)
        if not header:
            return rows
        for row in reader:
            if len(row) < 6:
                continue
            ip = row[0].strip()
            if not ip:
                continue
            try:
                raw_loss = row[3].strip()
                val = float(raw_loss.rstrip("%"))
                loss = round(val * 100.0 if ("%" not in raw_loss and val <= 1.0) else val, 1)
            except Exception:
                loss = 0.0
            try:
                rtt = round(float(row[4].strip()), 1)
            except Exception:
                rtt = 9999.0
            try:
                speed = round(float(row[5].strip()), 2)
            except Exception:
                speed = 0.0
            cfst_colo = row[6].strip() if len(row) >= 7 else ""
            if cfst_colo.upper() == "N/A":
                cfst_colo = ""
            rows.append(
                {
                    "ip": ip,
                    "loss_pct": loss,
                    "rtt_ms": rtt,
                    "speed_mbps": speed,
                    "cfst_colo": cfst_colo,
                }
            )
    return rows


def run_eyeball_scan(
    verify_host: str = "nas.example.com",
    ip_version: str = "4",
    cfst_bin: str = "/usr/local/bin/cfst",
    cfst_dir: Path = Path("/opt/cfst"),
    speed_url: str = "",
) -> List[Dict[str, Any]]:
    env = clean_direct_env()
    csv_path = Path(tempfile.gettempdir()) / "cfst_result.csv"
    if csv_path.exists():
        csv_path.unlink()

    ip_file = cfst_dir / ("ipv6.txt" if ip_version == "6" else "ip.txt")
    eff_url = (speed_url or DEFAULT_SPEED_URL).strip()
    base_cmd = [
        cfst_bin,
        "-f",
        str(ip_file),
        "-n",
        "500",
        "-t",
        "2",
        "-dn",
        "6",
        "-dt",
        "5",
        "-tl",
        "250",
        "-tlr",
        "0.05",
        "-sl",
        "0",
        "-url",
        eff_url,
        "-p",
        "0",
        "-o",
        str(csv_path),
    ]

    try:
        subprocess.run(base_cmd, capture_output=True, text=True, timeout=180, env=env)
    except Exception:
        pass

    raw_rows = _parse_cfst_csv(csv_path)
    if len(raw_rows) < 3:
        if csv_path.exists():
            csv_path.unlink()
        fallback_cmd = [
            cfst_bin,
            "-f",
            str(ip_file),
            "-n",
            "500",
            "-t",
            "2",
            "-dd",
            "-tl",
            "320",
            "-tlr",
            "0.10",
            "-p",
            "0",
            "-o",
            str(csv_path),
        ]
        try:
            subprocess.run(fallback_cmd, capture_output=True, text=True, timeout=90, env=env)
        except Exception:
            pass
        fallback_rows = _parse_cfst_csv(csv_path)
        seen_ips = {r["ip"] for r in raw_rows}
        for r in fallback_rows:
            if r["ip"] not in seen_ips:
                raw_rows.append(r)
                seen_ips.add(r["ip"])

    raw_rows.sort(key=lambda r: (-(r["speed_mbps"] > 0), -r["speed_mbps"], r["rtt_ms"]))
    candidates_raw = raw_rows[:12]
    seen_ips = {r["ip"] for r in candidates_raw}
    if ip_version != "6":
        for sip in SEED_IPS_V4:
            if sip not in seen_ips:
                candidates_raw.append(
                    {"ip": sip, "loss_pct": 0.0, "rtt_ms": 0.0, "speed_mbps": 0.0, "cfst_colo": ""}
                )
                seen_ips.add(sip)

    def _enrich(item: Dict[str, Any]) -> Dict[str, Any]:
        v = verify_eyeball_ip(
            item["ip"],
            verify_host=verify_host,
            timeout=7.0,
            fallback_colo=item.get("cfst_colo", ""),
        )
        rtt = item["rtt_ms"] if item["rtt_ms"] > 0 else v["conn_ms"]
        colo = v["colo"] if v["colo"] != "?" else (item.get("cfst_colo") or "?")
        speed = item["speed_mbps"]
        score = round(v["ttfb_ms"] - min(speed, 50.0) * 12.0, 1) if v["ok"] else 99999.0
        return {
            "ip": item["ip"],
            "family": v["family"],
            "ok": v["ok"],
            "http_code": v["http_code"],
            "colo": colo,
            "rtt_ms": round(rtt, 1),
            "conn_ms": v["conn_ms"],
            "tls_ms": v["tls_ms"],
            "ttfb_ms": v["ttfb_ms"],
            "loss_pct": item["loss_pct"],
            "speed_mbps": speed,
            "score": score,
            "checked_at": int(time.time()),
        }

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        enriched = list(ex.map(_enrich, candidates_raw))

    enriched.sort(key=lambda c: (not c["ok"], c["score"], c["ttfb_ms"], c["rtt_ms"]))
    return enriched
