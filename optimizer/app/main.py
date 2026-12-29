import platform
import signal
import sys
import threading

import config
from dns_server import PreferredDNSServer
from engine import OptimizerEngine
from hub import HubManager
from routes_mgr import RoutesManager
from runtime_ctrl import DockerController, NativeProcessController
from tunnel_mgr import TunnelManager
from web import create_server


def main() -> None:
    hub_secret = config.ensure_hub_secret()
    store = config.StateStore(config.DATA_DIR / "state.json")
    auth = config.AuthManager(hub_secret=hub_secret)

    if config.RUNTIME_MODE == "native":
        controller = NativeProcessController(
            cloudflared_bin=config.CLOUDFLARED_BIN,
            config_dir=config.CONFIG_DIR,
            data_dir=config.DATA_DIR,
            metrics_url=config.METRICS_URL,
        )
        ok_start, start_msg = controller.start()
        print(f"[cf-optimizer] Native cloudflared startup: ok={ok_start} ({start_msg})", flush=True)
    else:
        controller = DockerController(
            container_name=config.CLOUDFLARED_CONTAINER,
            socket_path=config.DOCKER_SOCKET,
        )

    tunnel_mgr = TunnelManager(
        config_dir=config.CONFIG_DIR,
        container_name=config.CLOUDFLARED_CONTAINER,
        metrics_url=config.METRICS_URL,
        verify_host=config.VERIFY_HOST,
        controller=controller,
    )
    routes_mgr = RoutesManager(
        config_dir=config.CONFIG_DIR,
        base_domain=config.BASE_DOMAIN,
        tunnel_name=config.TUNNEL_NAME,
        cloudflared_bin=config.CLOUDFLARED_BIN,
        container_name=config.CLOUDFLARED_CONTAINER,
        metrics_url=config.METRICS_URL,
        protected_hosts=config.PROTECTED_HOSTS,
        controller=controller,
    )
    engine = OptimizerEngine(store=store, tunnel_mgr=tunnel_mgr, routes_mgr=routes_mgr)
    hub = HubManager()

    dns_srv = PreferredDNSServer(
        port=config.DNS_PORT,
        managed_hosts=engine.get_managed_hosts,
        get_active_ip=engine.get_active_eyeball_ip,
    )
    dns_srv.start()
    engine.start_schedulers()

    http_srv = create_server(config.APP_PORT, auth, store, engine, web_dir=config.WEB_DIR, hub=hub)
    hub.start()
    print(
        f"[cf-optimizer] Runtime={config.RUNTIME_MODE} ({platform.system()}) | "
        f"Web UI 0.0.0.0:{config.APP_PORT} | DNS UDP 0.0.0.0:{config.DNS_PORT} | "
        f"Managed hosts: {','.join(engine.get_managed_hosts())}",
        flush=True,
    )

    def _shutdown(signum, _frame):
        print(f"[cf-optimizer] Received signal {signum}, shutting down...", flush=True)
        # Call shutdown() off the main thread so serve_forever() can exit without deadlocking.
        threading.Thread(target=http_srv.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    try:
        http_srv.serve_forever()
    finally:
        hub.stop()
        engine.stop()
        dns_srv.stop()
        controller.stop()
        http_srv.server_close()
        sys.exit(0)


if __name__ == "__main__":
    main()
