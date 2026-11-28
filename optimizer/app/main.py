import signal
import sys

import config
from dns_server import PreferredDNSServer
from engine import OptimizerEngine
from routes_mgr import RoutesManager
from tunnel_mgr import TunnelManager
from web import create_server


def main() -> None:
    store = config.StateStore(config.DATA_DIR / "state.json")
    auth = config.AuthManager()
    tunnel_mgr = TunnelManager(
        config_dir=config.CONFIG_DIR,
        container_name=config.CLOUDFLARED_CONTAINER,
        metrics_url=config.METRICS_URL,
        verify_host=config.VERIFY_HOST,
    )
    routes_mgr = RoutesManager(
        config_dir=config.CONFIG_DIR,
        base_domain=config.BASE_DOMAIN,
        tunnel_name=config.TUNNEL_NAME,
        cloudflared_bin=config.CLOUDFLARED_BIN,
        container_name=config.CLOUDFLARED_CONTAINER,
        metrics_url=config.METRICS_URL,
        protected_hosts=config.PROTECTED_HOSTS,
    )
    engine = OptimizerEngine(store=store, tunnel_mgr=tunnel_mgr, routes_mgr=routes_mgr)

    dns_srv = PreferredDNSServer(
        port=config.DNS_PORT,
        managed_hosts=engine.get_managed_hosts,
        get_active_ip=engine.get_active_eyeball_ip,
    )
    dns_srv.start()
    engine.start_schedulers()

    http_srv = create_server(config.APP_PORT, auth, store, engine, web_dir=config.WEB_DIR)
    print(
        f"[cf-optimizer] Web UI listening on 0.0.0.0:{config.APP_PORT} (assets={config.WEB_DIR}) | "
        f"Preferred DNS UDP on 0.0.0.0:{config.DNS_PORT} | "
        f"Managed hosts: {','.join(engine.get_managed_hosts())}",
        flush=True,
    )

    def _shutdown(signum, _frame):
        print(f"[cf-optimizer] Received signal {signum}, shutting down...", flush=True)
        engine.stop()
        dns_srv.stop()
        http_srv.shutdown()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    try:
        http_srv.serve_forever()
    finally:
        engine.stop()
        dns_srv.stop()
        http_srv.server_close()
        sys.exit(0)


if __name__ == "__main__":
    main()
