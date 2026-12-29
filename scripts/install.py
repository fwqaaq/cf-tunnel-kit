#!/usr/bin/env python3
"""
Cross-platform installer & bootstrap tool for cf-tunnel-kit (Linux / macOS / Windows).
Supports both Native daemon mode (macOS launchd / Windows Task Scheduler / Linux systemd --user)
and Docker / Docker Desktop mode.
"""

import argparse
import json
import os
import platform
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
import time
import urllib.request
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

ROOT_DIR = Path(__file__).resolve().parent.parent


def detect_platform(system_override: str = "", machine_override: str = "") -> Tuple[str, str]:
    sys_raw = (system_override or platform.system()).strip().lower()
    if sys_raw.startswith("darwin") or sys_raw == "macos":
        os_name = "darwin"
    elif sys_raw.startswith("win"):
        os_name = "windows"
    elif sys_raw.startswith("linux"):
        os_name = "linux"
    else:
        raise RuntimeError(f"Unsupported OS: {sys_raw}")

    mach_raw = (machine_override or platform.machine()).strip().lower()
    if mach_raw in ("x86_64", "amd64", "x64"):
        arch = "amd64"
    elif mach_raw in ("aarch64", "arm64"):
        arch = "arm64"
    else:
        raise RuntimeError(f"Unsupported CPU architecture: {mach_raw}")

    return os_name, arch


def resolve_release_assets(os_name: str, arch: str) -> Dict[str, str]:
    """Return official download URLs and archive kinds for cloudflared & CloudflareSpeedTest."""
    if os_name == "linux":
        cfd_url = f"https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-{arch}"
        cfd_kind = "raw"
        cfd_exe = "cloudflared"
    elif os_name == "darwin":
        cfd_url = f"https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-darwin-{arch}.tgz"
        cfd_kind = "tgz"
        cfd_exe = "cloudflared"
    elif os_name == "windows":
        # Cloudflare only publishes windows-amd64.exe (ARM64 Windows runs it via built-in x64 emulation)
        cfd_url = "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-windows-amd64.exe"
        cfd_kind = "raw"
        cfd_exe = "cloudflared.exe"
    else:
        raise RuntimeError(f"Unsupported OS: {os_name}")

    if os_name == "linux":
        cfst_asset = f"cfst_linux_{arch}.tar.gz"
    elif os_name == "darwin":
        cfst_asset = f"cfst_darwin_{arch}.zip"
    else:
        cfst_asset = f"cfst_windows_{arch}.zip"

    return {
        "cloudflared_url": cfd_url,
        "cloudflared_kind": cfd_kind,
        "cloudflared_exe": cfd_exe,
        "cfst_asset": cfst_asset,
        "cfst_exe": "cfst.exe" if os_name == "windows" else "cfst",
    }


def _build_opener(proxy_url: str = "") -> urllib.request.OpenerDirector:
    if proxy_url:
        return urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
        )
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _download_file(url: str, dest: Path, proxy_url: str = "", timeout: int = 120) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(url, headers={"User-Agent": "cf-tunnel-kit-installer"})
    opener = _build_opener(proxy_url)
    with opener.open(req, timeout=timeout) as resp, open(dest, "wb") as out:
        shutil.copyfileobj(resp, out)


def _fetch_cfst_download_url(asset_name: str, proxy_url: str = "") -> str:
    api_url = "https://api.github.com/repos/XIU2/CloudflareSpeedTest/releases/latest"
    req = urllib.request.Request(api_url, headers={"User-Agent": "cf-tunnel-kit-installer"})
    opener = _build_opener(proxy_url)
    try:
        with opener.open(req, timeout=20) as resp:
            data = json.load(resp)
        for asset in data.get("assets", []):
            if asset.get("name") == asset_name:
                return asset["browser_download_url"]
    except Exception:
        pass
    return f"https://github.com/XIU2/CloudflareSpeedTest/releases/latest/download/{asset_name}"


def _clear_macos_quarantine(path: Path) -> None:
    if platform.system().lower() == "darwin" and shutil.which("xattr"):
        subprocess.run(["xattr", "-cr", str(path)], check=False, capture_output=True)


def _chmod_exec(path: Path) -> None:
    if os.name != "nt" and path.exists():
        mode = path.stat().st_mode
        path.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def detect_lan_ip() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("223.5.5.5", 80))
        return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"
    finally:
        s.close()


def fetch_binaries(os_name: str, arch: str, proxy_url: str = "") -> Tuple[Path, Path]:
    assets = resolve_release_assets(os_name, arch)
    build_dir = ROOT_DIR / "build"
    bin_dir = ROOT_DIR / "optimizer" / "bin"
    build_dir.mkdir(parents=True, exist_ok=True)
    bin_dir.mkdir(parents=True, exist_ok=True)

    cfd_target = build_dir / assets["cloudflared_exe"]
    print(f"==> 下载 cloudflared ({os_name}/{arch}): {assets['cloudflared_url']}")
    if assets["cloudflared_kind"] == "tgz":
        tgz_path = build_dir / "cloudflared.tgz"
        _download_file(assets["cloudflared_url"], tgz_path, proxy_url=proxy_url)
        with tarfile.open(tgz_path, "r:gz") as tf:
            for member in tf.getmembers():
                if member.isfile() and Path(member.name).name == assets["cloudflared_exe"]:
                    src_f = tf.extractfile(member)
                    assert src_f is not None
                    with open(cfd_target, "wb") as dst_f:
                        shutil.copyfileobj(src_f, dst_f)
                    break
        tgz_path.unlink(missing_ok=True)
    else:
        _download_file(assets["cloudflared_url"], cfd_target, proxy_url=proxy_url)

    _chmod_exec(cfd_target)
    _clear_macos_quarantine(cfd_target)

    ca_src = Path("/etc/ssl/certs/ca-certificates.crt")
    if ca_src.exists():
        shutil.copy2(ca_src, build_dir / "ca-certificates.crt")

    cfst_url = _fetch_cfst_download_url(assets["cfst_asset"], proxy_url=proxy_url)
    print(f"==> 下载 CloudflareSpeedTest ({assets['cfst_asset']}): {cfst_url}")
    archive_path = bin_dir / assets["cfst_asset"]
    _download_file(cfst_url, archive_path, proxy_url=proxy_url)
    extract_dir = bin_dir / f"cfst_{os_name}_{arch}"
    if extract_dir.exists():
        shutil.rmtree(extract_dir)
    extract_dir.mkdir(parents=True, exist_ok=True)

    if assets["cfst_asset"].endswith(".zip"):
        with zipfile.ZipFile(archive_path, "r") as zf:
            zf.extractall(extract_dir)
    else:
        with tarfile.open(archive_path, "r:gz") as tf:
            tf.extractall(extract_dir)
    archive_path.unlink(missing_ok=True)

    cfst_target = None
    for candidate in extract_dir.rglob(assets["cfst_exe"]):
        if candidate.is_file():
            cfst_target = candidate
            break
    if cfst_target is None:
        raise RuntimeError(f"解压后未找到 {assets['cfst_exe']}")
    _chmod_exec(cfst_target)
    _clear_macos_quarantine(extract_dir)
    print(f"==> 二进制准备完成:\n    cloudflared: {cfd_target}\n    cfst:        {cfst_target}")
    return cfd_target, cfst_target


def ensure_auth_env() -> Tuple[Path, str]:
    state_dir = ROOT_DIR / "optimizer" / "state"
    state_dir.mkdir(parents=True, exist_ok=True)
    auth_file = state_dir / "auth.env"
    if auth_file.exists():
        lines = auth_file.read_text(encoding="utf-8").splitlines()
        pwd = ""
        has_hub_secret = False
        out_lines = []
        for line in lines:
            if line.startswith("CF_OPT_PASSWORD="):
                pwd = line.split("=", 1)[1].strip()
            if line.startswith("CF_OPT_HUB_SECRET="):
                val = line.split("=", 1)[1].strip()
                if val:
                    has_hub_secret = True
                    out_lines.append(line)
                continue
            out_lines.append(line)
        if not has_hub_secret:
            out_lines.append(f"CF_OPT_HUB_SECRET={secrets.token_hex(32)}")
            auth_file.write_text("\n".join(out_lines) + "\n", encoding="utf-8")
            if os.name != "nt":
                auth_file.chmod(0o600)
        return auth_file, pwd

    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
    pwd = "".join(secrets.choice(alphabet) for _ in range(16))
    tok = secrets.token_hex(24)
    sec = secrets.token_hex(32)
    hub_sec = secrets.token_hex(32)
    auth_file.write_text(
        f"CF_OPT_PASSWORD={pwd}\nCF_OPT_TOKEN={tok}\nCF_OPT_COOKIE_SECRET={sec}\nCF_OPT_HUB_SECRET={hub_sec}\n",
        encoding="utf-8",
    )
    if os.name != "nt":
        state_dir.chmod(0o700)
        auth_file.chmod(0o600)
    return auth_file, pwd


def load_env_file(path: Path) -> Dict[str, str]:
    out: Dict[str, str] = {}
    if not path.exists():
        return out
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def resolve_mgmt_host(os_name: str, domain: str, mgmt_sub: str = "") -> str:
    sub = (mgmt_sub or "").strip().lower()
    if sub:
        return sub if "." in sub else f"{sub}.{domain}"
    default_sub = "cf-opt-win" if os_name == "windows" else "cf-opt"
    return f"{default_sub}.{domain}"


def write_project_env(
    os_name: str,
    runtime_mode: str,
    domain: str,
    tunnel_name: str,
    verify_host: str,
    lan_ip: str,
    port: int,
    dns_port: int,
    managed_hosts: List[str],
    mgmt_host: str = "",
    hub_url: str = "",
    node_id: str = "",
    preserve_existing: bool = False,
) -> Path:
    env_path = ROOT_DIR / ".env"
    existing = load_env_file(env_path) if (preserve_existing and env_path.exists()) else {}

    uid = os.getuid() if hasattr(os, "getuid") else 1000
    gid = os.getgid() if hasattr(os, "getgid") else 1000
    docker_gid = gid
    if os_name == "linux":
        try:
            import grp

            docker_gid = grp.getgrnam("docker").gr_gid
        except Exception:
            pass

    eff_mgmt = (mgmt_host or "").strip().lower() or resolve_mgmt_host(os_name, domain)
    protected = [eff_mgmt]
    if os_name != "windows":
        protected.append(f"ssh.{domain}")

    def _merge_csv(old_val: str, new_items: List[str]) -> List[str]:
        out: List[str] = []
        for item in [x.strip() for x in (old_val or "").split(",") if x.strip()] + list(new_items):
            val = item.strip()
            if val and val not in out:
                out.append(val)
        return out

    eff_runtime = existing.get("CF_OPT_RUNTIME", "").strip() or runtime_mode
    eff_desktop = existing.get("CF_OPT_DESKTOP_MODE", "").strip() or (
        "1" if (eff_runtime == "docker" and os_name != "linux") else "0"
    )
    eff_domain = existing.get("CF_OPT_BASE_DOMAIN", "").strip() or domain
    eff_tunnel = existing.get("CF_OPT_TUNNEL_NAME", "").strip() or tunnel_name
    eff_verify = existing.get("CF_OPT_VERIFY_HOST", "").strip() or verify_host
    eff_lan = existing.get("CF_OPT_LAN_IP", "").strip() or lan_ip
    eff_port = existing.get("CF_OPT_PORT", "").strip() or str(port)
    eff_dns_port = existing.get("CF_OPT_DNS_PORT", "").strip() or str(dns_port)
    eff_managed = _merge_csv(existing.get("CF_OPT_MANAGED_HOSTS", ""), managed_hosts)
    eff_protected = _merge_csv(existing.get("CF_OPT_PROTECTED_HOSTS", ""), protected)
    eff_hub_url = hub_url.strip().rstrip("/") or existing.get("CF_OPT_HUB_URL", "").strip().rstrip("/")
    eff_node_id = node_id.strip() or existing.get("CF_OPT_NODE_ID", "").strip()

    kv_pairs: List[Tuple[str, str]] = [
        ("CF_OPT_RUNTIME", existing.get("CF_OPT_RUNTIME", "").strip() or eff_runtime),
        ("CF_OPT_DESKTOP_MODE", eff_desktop),
        ("CF_OPT_UID", existing.get("CF_OPT_UID", "").strip() or str(uid)),
        ("CF_OPT_GID", existing.get("CF_OPT_GID", "").strip() or str(gid)),
        ("CF_OPT_DOCKER_GID", existing.get("CF_OPT_DOCKER_GID", "").strip() or str(docker_gid)),
        ("CF_OPT_BASE_DOMAIN", eff_domain),
        ("CF_OPT_TUNNEL_NAME", eff_tunnel),
        ("CF_OPT_VERIFY_HOST", eff_verify),
        ("CF_OPT_MANAGED_HOSTS", ",".join(eff_managed)),
        ("CF_OPT_PROTECTED_HOSTS", ",".join(eff_protected)),
        ("CF_OPT_LAN_IP", eff_lan),
        ("CF_OPT_PORT", eff_port),
        ("CF_OPT_DNS_PORT", eff_dns_port),
    ]
    if eff_hub_url:
        kv_pairs.append(("CF_OPT_HUB_URL", eff_hub_url))
    if eff_node_id:
        kv_pairs.append(("CF_OPT_NODE_ID", eff_node_id))

    known_keys = {k for k, _ in kv_pairs}
    for k, v in existing.items():
        if k not in known_keys and v:
            kv_pairs.append((k, v))

    lines = [f"{k}={v}" for k, v in kv_pairs]
    env_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    if os.name != "nt":
        env_path.chmod(0o600)
    return env_path


def run_tunnel_login(cfd_bin: Path, config_dir: Path) -> Path:
    config_dir.mkdir(parents=True, exist_ok=True)
    cert_path = config_dir / "cert.pem"
    if cert_path.exists():
        print(f"==> 已存在授权证书: {cert_path}")
        return cert_path

    tmp_home = ROOT_DIR / "optimizer" / "state" / "_cf_login_home"
    cf_dir = tmp_home / ".cloudflared"
    cf_dir.mkdir(parents=True, exist_ok=True)
    env = {
        k: v
        for k, v in os.environ.items()
        if k.lower() not in {"http_proxy", "https_proxy", "all_proxy"}
    }
    env["HOME"] = str(tmp_home)
    env["USERPROFILE"] = str(tmp_home)

    print("==> 正在向 Cloudflare 请求一次性浏览器授权链接（请在浏览器打开链接并选择对应域名点击 Authorize）...")
    proc = subprocess.Popen(
        [str(cfd_bin), "tunnel", "login"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        env=env,
        bufsize=1,
    )
    assert proc.stdout is not None
    for line in proc.stdout:
        print(line, end="", flush=True)
    rc = proc.wait()
    src_cert = cf_dir / "cert.pem"
    if rc != 0 or not src_cert.exists():
        raise RuntimeError(f"cloudflared tunnel login 失败 (code={rc})")

    shutil.move(str(src_cert), str(cert_path))
    shutil.rmtree(tmp_home, ignore_errors=True)
    if os.name != "nt":
        cert_path.chmod(0o600)
    print(f"==> 授权证书已保存至: {cert_path}")
    return cert_path


def setup_tunnel_and_routes(
    cfd_bin: Path,
    config_dir: Path,
    tunnel_name: str,
    domain: str,
    routes: List[Tuple[str, str]],
    runtime_mode: str,
    os_name: str,
) -> Path:
    cert_path = config_dir / "cert.pem"
    if not cert_path.exists():
        raise RuntimeError(f"缺少授权证书 {cert_path}，请先执行 --step login")

    env = {
        k: v
        for k, v in os.environ.items()
        if k.lower() not in {"http_proxy", "https_proxy", "all_proxy"}
    }
    existing_jsons = sorted(config_dir.glob("*.json"))
    if not existing_jsons:
        print(f"==> 创建隧道: {tunnel_name}")
        res = subprocess.run(
            [str(cfd_bin), "tunnel", "--origincert", str(cert_path), "create", tunnel_name],
            env=env,
            text=True,
            capture_output=True,
        )
        print(res.stdout + res.stderr)
        if res.returncode != 0:
            # Also check if cloudflared wrote json into default ~/.cloudflared
            raise RuntimeError(f"创建隧道失败: {res.stderr or res.stdout}")
        existing_jsons = sorted(config_dir.glob("*.json"))

    if not existing_jsons:
        raise RuntimeError(f"未在 {config_dir} 找到隧道凭据 JSON 文件")

    cred_json = existing_jsons[0]
    tunnel_id = cred_json.stem
    if os.name != "nt":
        cred_json.chmod(0o600)

    cred_ref = (
        f"/etc/cloudflared/{cred_json.name}"
        if runtime_mode == "docker"
        else cred_json.resolve().as_posix()
    )

    cfg_yml = config_dir / "config.yml"
    if not cfg_yml.exists():
        lines = [
            f"tunnel: {tunnel_id}",
            f"credentials-file: {cred_ref}",
            "",
            "ingress:",
        ]
        for host, svc in routes:
            lines.append(f"  - hostname: {host}")
            lines.append(f"    service: {svc}")
        lines.append("  - service: http_status:404")
        cfg_yml.write_text("\n".join(lines) + "\n", encoding="utf-8")

        for host, _ in routes:
            print(f"==> 绑定 Cloudflare DNS CNAME: {host}")
            r = subprocess.run(
                [str(cfd_bin), "tunnel", "--origincert", str(cert_path), "route", "dns", tunnel_name, host],
                env=env,
                text=True,
                capture_output=True,
            )
            print((r.stdout + r.stderr).strip())

    edge_env = config_dir / "edge.env"
    if not edge_env.exists():
        shutil.copy2(ROOT_DIR / "config" / "edge.env.example", edge_env)

    val = subprocess.run(
        [str(cfd_bin), "tunnel", "--config", str(cfg_yml), "ingress", "validate"],
        env=env,
        text=True,
        capture_output=True,
    )
    if val.returncode != 0:
        raise RuntimeError(f"config.yml 校验失败: {val.stderr or val.stdout}")
    print(f"==> config.yml 语法校验通过 ({cfg_yml})")
    return cfg_yml


def _install_cli_wrapper(os_name: str) -> str:
    local_bin = Path.home() / ".local" / "bin"
    local_bin.mkdir(parents=True, exist_ok=True)
    if os_name == "windows":
        dst = local_bin / "cf-opt.cmd"
        shutil.copy2(ROOT_DIR / "cli" / "cf-opt.cmd", dst)
        # Update cmd to point directly to repo cli/cf-opt
        dst.write_text(
            f'@echo off\nwhere py >nul 2>nul && (py -3 "{ROOT_DIR / "cli" / "cf-opt"}" %* & exit /b %ERRORLEVEL%)\npython "{ROOT_DIR / "cli" / "cf-opt"}" %*\n',
            encoding="utf-8",
        )
        return str(dst)
    dst = local_bin / "cf-opt"
    if dst.is_symlink() or dst.exists():
        dst.unlink()
    dst.symlink_to(ROOT_DIR / "cli" / "cf-opt")
    _chmod_exec(ROOT_DIR / "cli" / "cf-opt")
    return str(dst)


def install_native_service(os_name: str, env_map: Dict[str, str], auth_file: Path) -> str:
    combined_env = dict(env_map)
    combined_env.update(load_env_file(auth_file))
    combined_env["CF_OPT_RUNTIME"] = "native"
    combined_env["CF_OPT_DATA_DIR"] = str(ROOT_DIR / "optimizer" / "state")
    combined_env["CF_OPT_CONFIG_DIR"] = str(ROOT_DIR / "config")
    combined_env["CF_OPT_WEB_DIR"] = str(ROOT_DIR / "optimizer" / "web")
    py_exe = sys.executable
    main_py = str(ROOT_DIR / "optimizer" / "app" / "main.py")
    log_out = str(ROOT_DIR / "optimizer" / "state" / "optimizer.log")

    if os_name == "darwin":
        agents_dir = Path.home() / "Library" / "LaunchAgents"
        agents_dir.mkdir(parents=True, exist_ok=True)
        plist_path = agents_dir / "com.cf-tunnel-kit.optimizer.plist"
        env_xml = "\n".join(
            f"      <key>{k}</key><string>{v}</string>" for k, v in sorted(combined_env.items())
        )
        plist_content = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.cf-tunnel-kit.optimizer</string>
  <key>ProgramArguments</key>
  <array>
    <string>{py_exe}</string>
    <string>-u</string>
    <string>{main_py}</string>
  </array>
  <key>WorkingDirectory</key><string>{ROOT_DIR}</string>
  <key>EnvironmentVariables</key>
  <dict>
{env_xml}
  </dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>{log_out}</string>
  <key>StandardErrorPath</key><string>{log_out}</string>
</dict>
</plist>
"""
        plist_path.write_text(plist_content, encoding="utf-8")
        subprocess.run(["launchctl", "unload", str(plist_path)], check=False, capture_output=True)
        res = subprocess.run(["launchctl", "load", "-w", str(plist_path)], text=True, capture_output=True)
        if res.returncode != 0:
            raise RuntimeError(f"launchctl load 失败: {res.stderr or res.stdout}")
        return f"macOS LaunchAgent 已加载: {plist_path}"

    if os_name == "windows":
        run_vbs = ROOT_DIR / "optimizer" / "state" / "start-hidden.vbs"
        run_cmd = ROOT_DIR / "optimizer" / "state" / "run-native.cmd"
        cmd_lines = ["@echo off", f'cd /d "{ROOT_DIR}"']
        for k, v in sorted(combined_env.items()):
            cmd_lines.append(f'set "{k}={v}"')
        cmd_lines.append(f'"{py_exe}" -u "{main_py}" >> "{log_out}" 2>&1')
        run_cmd.write_text("\r\n".join(cmd_lines) + "\r\n", encoding="utf-8")
        run_vbs.write_text(
            f'CreateObject("WScript.Shell").Run """{run_cmd}""", 0, False\r\n',
            encoding="utf-8",
        )
        task_name = "CFTunnelKitOptimizer"
        subprocess.run(
            ["schtasks", "/Create", "/TN", task_name, "/TR", f'wscript.exe "{run_vbs}"', "/SC", "ONLOGON", "/F"],
            check=False,
            capture_output=True,
        )
        subprocess.run(["wscript.exe", str(run_vbs)], check=False)
        return f"Windows 计划任务已注册并启动: {task_name} ({run_cmd})"

    # Linux systemd --user
    unit_dir = Path.home() / ".config" / "systemd" / "user"
    unit_dir.mkdir(parents=True, exist_ok=True)
    unit_path = unit_dir / "cf-optimizer.service"
    env_file_native = ROOT_DIR / "optimizer" / "state" / "native.env"
    env_file_native.write_text(
        "\n".join(f"{k}={v}" for k, v in sorted(combined_env.items())) + "\n",
        encoding="utf-8",
    )
    env_file_native.chmod(0o600)
    unit_path.write_text(
        f"""[Unit]
Description=CF Tunnel Kit Optimizer & Native Cloudflared Supervisor
After=network-online.target

[Service]
Type=simple
WorkingDirectory={ROOT_DIR}
EnvironmentFile={env_file_native}
ExecStart={py_exe} -u {main_py}
Restart=always
RestartSec=3

[Install]
WantedBy=default.target
""",
        encoding="utf-8",
    )
    subprocess.run(["systemctl", "--user", "daemon-reload"], check=False)
    subprocess.run(["systemctl", "--user", "enable", "--now", "cf-optimizer.service"], check=False)
    return f"Linux systemd --user 服务已启动: {unit_path}"


def start_docker_mode(os_name: str) -> str:
    os.chdir(ROOT_DIR)
    subprocess.run(
        ["docker", "build", "-f", "docker/cloudflared.Dockerfile", "-t", "cloudflared:local", "."],
        check=True,
    )
    subprocess.run(
        ["docker", "build", "-f", "docker/optimizer.Dockerfile", "-t", "cf-optimizer:local", "."],
        check=True,
    )
    compose_file = "docker-compose.yml" if os_name == "linux" else "docker-compose.desktop.yml"
    subprocess.run(["docker", "compose", "-f", compose_file, "up", "-d"], check=True)
    return f"Docker Compose ({compose_file}) 已启动"


def wait_healthz(port: int, timeout: int = 20) -> bool:
    url = f"http://127.0.0.1:{port}/healthz"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with opener.open(url, timeout=2) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            pass
        time.sleep(1.0)
    return False


def format_install_summary(
    os_name: str,
    arch: str,
    runtime_mode: str,
    tunnel_name: str,
    domain: str,
    mgmt_host: str,
    port: int,
    pwd: str,
    auth_file: Path,
    hub_secret: str,
    cli_path: Path,
    service_msg: str,
    hub_url: str = "",
    node_id: str = "",
) -> str:
    node_url = f"https://{mgmt_host}"
    suggested_node_id = (node_id or "").strip() or ("win" if os_name == "windows" else os_name)
    suggested_hub_url = (hub_url or "").strip() or f"https://cf-opt-oracle.{domain}"
    hb_status = (
        f"已配置 (CF_OPT_HUB_URL={hub_url}, CF_OPT_NODE_ID={suggested_node_id}, 每30s上报 /api/hub/heartbeat)"
        if (hub_url.strip() and node_id.strip())
        else "未启用（如需单向心跳，请在 .env 或启动环境中设置以下变量后重启服务）"
    )
    lines = [
        "",
        "================ 安装摘要 ================",
        f"  运行平台:   {os_name}/{arch} ({runtime_mode})",
        f"  隧道名称:   {tunnel_name}",
        f"  管理子域:   {mgmt_host}",
        f"  控制台入口: {node_url} 或 http://127.0.0.1:{port}",
        f"  登录密码:   {pwd} (保存在 {auth_file})",
        f"  CLI 命令:   {cli_path}",
        f"  服务状态:   {service_msg}",
        "------------ Hub 纳管所需信息 ------------",
        f"  Node URL:   {node_url}",
        f"  Secret:     {hub_secret}",
        f"  单向心跳:   {hb_status}",
        f"    CF_OPT_HUB_URL={suggested_hub_url}",
        f"    CF_OPT_NODE_ID={suggested_node_id}",
        f"    CF_OPT_HUB_SECRET={hub_secret}  (已自动写入 {auth_file}，无需重复填写)",
        "    # 配置后 Agent 每 30s 向 Hub POST /api/hub/heartbeat 发送 HMAC 签名状态快照",
        "==========================================",
    ]
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="cf-tunnel-kit 全平台一键安装与引导工具 (Linux / macOS / Windows)")
    parser.add_argument("--step", default="all", choices=["all", "fetch", "login", "setup", "service"], help="分步执行阶段（默认 all）")
    parser.add_argument("--mode", default="auto", choices=["auto", "native", "docker"], help="运行模式：Linux 默认 docker，macOS/Windows 默认 native")
    parser.add_argument("--domain", default="", help="托管在 Cloudflare 的主域名（如 example.com）")
    parser.add_argument("--tunnel", default="", help="隧道名称（默认 nas-tunnel / desktop-tunnel）")
    parser.add_argument("--mgmt-sub", default="", help="管理控制台子域名（Windows 默认 cf-opt-win，其他平台默认 cf-opt）")
    parser.add_argument("--hub-url", default="", help="可选：Hub 管理地址（设置后启用每 30s 单向心跳，如 https://cf-opt-oracle.example.com）")
    parser.add_argument("--node-id", default="", help="可选：本节点在 Hub 中的 ID（与 --hub-url 配合启用单向心跳）")
    parser.add_argument("--lan-ip", default="", help="本机局域网 IP（默认自动探测）")
    parser.add_argument("--nas-port", default="5666", help="首个默认暴露服务端口（如 fnOS 5666 或本地 Web 8080）")
    parser.add_argument("--routes", default="", help="逗号分隔的初始路由，格式 sub=url，如 nas=http://127.0.0.1:5666,app=http://127.0.0.1:8080")
    parser.add_argument("--port", type=int, default=18099, help="Web 控制台端口（默认 18099）")
    parser.add_argument("--dns-port", type=int, default=18053, help="内置优选 DNS UDP 端口（默认 18053）")
    parser.add_argument("--proxy", default="", help="下载二进制时使用的可选 HTTP 代理，如 http://127.0.0.1:7890")
    parser.add_argument("--install-service", action="store_true", help="注册开机/登录自启并后台启动")
    parser.add_argument("--non-interactive", action="store_true", help="非交互模式（缺少必填参数时直接报错而非询问）")
    parser.add_argument("--preserve-existing", action="store_true", help="幂等模式：保留已有 .env、二进制与路由配置，仅补齐 Hub 参数并确保服务运行")
    args = parser.parse_args()

    existing_env = load_env_file(ROOT_DIR / ".env") if (args.preserve_existing and (ROOT_DIR / ".env").exists()) else {}

    os_name, arch = detect_platform()
    runtime_mode = args.mode
    if runtime_mode == "auto":
        if existing_env.get("CF_OPT_RUNTIME") in ("docker", "native"):
            runtime_mode = existing_env["CF_OPT_RUNTIME"]
        elif os_name == "linux" and shutil.which("docker"):
            runtime_mode = "docker"
        else:
            runtime_mode = "native"

    print(f"==> 检测到平台: {os_name}/{arch} | 选择运行模式: {runtime_mode}")

    assets = resolve_release_assets(os_name, arch)
    cfd_bin = ROOT_DIR / "build" / assets["cloudflared_exe"]
    has_cfst = any((ROOT_DIR / "optimizer" / "bin").rglob(assets["cfst_exe"])) if (ROOT_DIR / "optimizer" / "bin").exists() else False

    if args.step in ("all", "fetch"):
        if args.preserve_existing and cfd_bin.exists() and has_cfst:
            print(f"==> 已存在二进制文件，跳过重复下载: {cfd_bin}")
        else:
            cfd_bin, _ = fetch_binaries(os_name, arch, proxy_url=args.proxy)
        if args.step == "fetch":
            return
    else:
        if not cfd_bin.exists() or (args.preserve_existing and not has_cfst):
            cfd_bin, _ = fetch_binaries(os_name, arch, proxy_url=args.proxy)

    if args.step == "login":
        run_tunnel_login(cfd_bin, ROOT_DIR / "config")
        return

    domain = args.domain.strip().lower() or existing_env.get("CF_OPT_BASE_DOMAIN", "").strip().lower()
    if not domain and not args.non_interactive:
        domain = input("请输入已托管在 Cloudflare 的主域名 (例如 example.com): ").strip().lower()
    if not domain:
        raise SystemExit("ERROR: 请通过 --domain 指定托管在 Cloudflare 的主域名")

    default_tunnel = f"{os_name}-tunnel" if os_name != "linux" else "nas-tunnel"
    tunnel_name = args.tunnel.strip() or existing_env.get("CF_OPT_TUNNEL_NAME", "").strip() or default_tunnel
    mgmt_host = resolve_mgmt_host(os_name, domain, args.mgmt_sub)
    lan_ip = args.lan_ip.strip() or existing_env.get("CF_OPT_LAN_IP", "").strip() or detect_lan_ip()
    eff_port = int(existing_env.get("CF_OPT_PORT", str(args.port)) or args.port) if args.preserve_existing else args.port
    eff_dns_port = int(existing_env.get("CF_OPT_DNS_PORT", str(args.dns_port)) or args.dns_port) if args.preserve_existing else args.dns_port

    svc_host = "host.docker.internal" if (runtime_mode == "docker" and os_name != "linux") else "127.0.0.1"
    routes: List[Tuple[str, str]] = []
    if args.routes.strip():
        for pair in args.routes.split(","):
            if "=" not in pair:
                continue
            sub, target = pair.split("=", 1)
            sub = sub.strip().lower()
            host = sub if "." in sub else f"{sub}.{domain}"
            routes.append((host, target.strip()))
    else:
        if os_name == "linux":
            routes.append((f"nas.{domain}", f"http://{svc_host}:{args.nas_port}"))
        routes.append((mgmt_host, f"http://127.0.0.1:{eff_port}"))
        if os_name != "windows":
            routes.append((f"ssh.{domain}", f"ssh://{svc_host}:22"))

    # Ensure management subdomain is always routed
    if not any(h == mgmt_host for h, _ in routes):
        routes.append((mgmt_host, f"http://127.0.0.1:{eff_port}"))

    verify_host = routes[0][0]
    managed_hosts = [h for h, _ in routes]

    auth_file, pwd = ensure_auth_env()
    write_project_env(
        os_name=os_name,
        runtime_mode=runtime_mode,
        domain=domain,
        tunnel_name=tunnel_name,
        verify_host=verify_host,
        lan_ip=lan_ip,
        port=eff_port,
        dns_port=eff_dns_port,
        managed_hosts=managed_hosts,
        mgmt_host=mgmt_host,
        hub_url=args.hub_url,
        node_id=args.node_id,
        preserve_existing=args.preserve_existing,
    )

    if args.step == "all":
        run_tunnel_login(cfd_bin, ROOT_DIR / "config")

    if args.step in ("all", "setup"):
        setup_tunnel_and_routes(
            cfd_bin=cfd_bin,
            config_dir=ROOT_DIR / "config",
            tunnel_name=tunnel_name,
            domain=domain,
            routes=routes,
            runtime_mode=runtime_mode,
            os_name=os_name,
        )

    cli_path = _install_cli_wrapper(os_name)
    service_msg = "未注册自启（如需立即后台运行，请加 --install-service）"
    if args.step in ("all", "service", "setup") and (args.install_service or args.step == "service"):
        if runtime_mode == "docker":
            service_msg = start_docker_mode(os_name)
        else:
            env_map = load_env_file(ROOT_DIR / ".env")
            service_msg = install_native_service(os_name, env_map, auth_file)

        if wait_healthz(eff_port, timeout=20):
            print("==> 健康探活 /healthz 返回 200 OK")
        else:
            print("==> 提示：服务正在后台拉起，若 10 秒后仍未就绪请检查日志", file=sys.stderr)

    auth_env_map = load_env_file(auth_file)
    hub_secret = auth_env_map.get("CF_OPT_HUB_SECRET", "")

    print(
        format_install_summary(
            os_name=os_name,
            arch=arch,
            runtime_mode=runtime_mode,
            tunnel_name=tunnel_name,
            domain=domain,
            mgmt_host=mgmt_host,
            port=eff_port,
            pwd=pwd,
            auth_file=auth_file,
            hub_secret=hub_secret,
            cli_path=cli_path,
            service_msg=service_msg,
            hub_url=args.hub_url,
            node_id=args.node_id,
        )
    )


if __name__ == "__main__":
    main()
