package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path"
	"strings"
	"syscall"
	"time"

	"cf-tunnel-kit/internal/auth"
	"cf-tunnel-kit/internal/config"
	"cf-tunnel-kit/internal/dns"
	"cf-tunnel-kit/internal/engine"
	"cf-tunnel-kit/internal/hub"
	"cf-tunnel-kit/internal/routes"
	rt "cf-tunnel-kit/internal/runtime"
	"cf-tunnel-kit/internal/tunnel"
	"cf-tunnel-kit/internal/web"
)

func isOptimizerAlias(argv0 string) bool {
	normalized := strings.ReplaceAll(strings.TrimSpace(argv0), "\\", "/")
	base := strings.ToLower(path.Base(normalized))
	base = strings.TrimSuffix(base, ".exe")
	return base == "cf-optimizer"
}

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version", "--version", "-v":
			fmt.Printf("cf-opt %s (api v%d)\n", config.AppVersion, config.APIVersion)
			if config.GitCommit != "" {
				fmt.Printf("commit %s\n", config.GitCommit)
			}
			return
		case "-h", "--help", "help":
			printUsage()
			return
		case "serve":
			ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			if err := serveRuntime(ctx, nil); err != nil {
				fmt.Fprintf(os.Stderr, "[cf-optimizer] fatal: %v\n", err)
				os.Exit(1)
			}
			return
		default:
			fmt.Fprintf(os.Stderr, "unknown command %q\n", os.Args[1])
			printUsage()
			os.Exit(2)
		}
	}

	if isOptimizerAlias(os.Args[0]) {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		if err := serveRuntime(ctx, nil); err != nil {
			fmt.Fprintf(os.Stderr, "[cf-optimizer] fatal: %v\n", err)
			os.Exit(1)
		}
		return
	}

	printUsage()
}

func printUsage() {
	fmt.Printf("cf-opt %s (api v%d)\n", config.AppVersion, config.APIVersion)
	fmt.Println("Usage:")
	fmt.Println("  cf-opt serve     Start DNS, optimizer engine, hub, and web UI server")
	fmt.Println("  cf-opt version   Print version information")
}

func serveRuntime(ctx context.Context, readyCh chan<- string) error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	hubSecret, err := config.EnsureHubSecret(cfg.AuthEnvPath, cfg.HubSecret)
	if err != nil {
		return fmt.Errorf("ensure hub secret: %w", err)
	}
	cfg.HubSecret = hubSecret

	store, err := config.NewStateStore(cfg.StatePath)
	if err != nil {
		return fmt.Errorf("init state store: %w", err)
	}

	authMgr := auth.New(auth.Options{
		Password:       cfg.Password,
		Token:          cfg.Token,
		CookieSecret:   cfg.CookieSecret,
		HubSecret:      hubSecret,
		LocalTokenOnly: &cfg.LocalTokenOnly,
	})

	ctrl := rt.NewController(cfg)
	if strings.EqualFold(cfg.RuntimeMode, "native") {
		okStart, startMsg := ctrl.Start()
		fmt.Printf("[cf-optimizer] Native cloudflared startup: ok=%v (%s)\n", okStart, startMsg)
	}

	tunnelMgr := tunnel.NewTunnelManager(
		cfg.ConfigDir,
		ctrl,
		cfg.MetricsURL,
		cfg.VerifyHost,
		cfg.CloudflaredContainer,
	)

	routesMgr := routes.NewRoutesManager(routes.RoutesManagerOptions{
		ConfigDir:      cfg.ConfigDir,
		BaseDomain:     cfg.BaseDomain,
		TunnelName:     cfg.TunnelName,
		CloudflaredBin: cfg.CloudflaredBin,
		ContainerName:  cfg.CloudflaredContainer,
		MetricsURL:     cfg.MetricsURL,
		ProtectedHosts: cfg.ProtectedHosts,
		AppPort:        cfg.AppPort,
		Controller:     ctrl,
	})

	eng := engine.NewOptimizerEngine(engine.EngineOptions{
		Config:    cfg,
		Store:     store,
		TunnelMgr: tunnelMgr,
		RoutesMgr: routesMgr,
		HubURL:    cfg.HubReportURL,
		NodeID:    cfg.NodeID,
		HubSecret: hubSecret,
	})

	hubMgr := hub.NewHubManager(hub.ManagerOptions{
		NodesPath:        cfg.NodesConfigPath,
		LocalBaseDomain:  cfg.BaseDomain,
		HubEnabledConfig: cfg.HubEnabled,
	})

	dnsSrv := dns.NewServer(dns.ServerOptions{
		Port:         cfg.DNSPort,
		Upstream:     cfg.UpstreamDNS,
		ManagedHosts: eng.GetManagedHosts,
		GetActiveIP:  eng.GetActiveEyeballIP,
	})

	webSrv, err := web.NewServer(web.ServerOptions{
		Port:   cfg.AppPort,
		Config: cfg,
		Auth:   authMgr,
		Store:  store,
		Engine: eng,
		Hub:    hubMgr,
	})
	if err != nil {
		return fmt.Errorf("create web server: %w", err)
	}

	if err := dnsSrv.Start(); err != nil {
		_ = webSrv.Close()
		return fmt.Errorf("start dns server: %w", err)
	}

	eng.StartSchedulers()
	hubMgr.Start()

	serveErrCh := make(chan error, 1)
	go func() {
		if err := webSrv.Serve(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErrCh <- err
		}
	}()

	fmt.Printf("[cf-optimizer] Runtime=%s (%s)\n", cfg.RuntimeMode, eng.PlatformName())
	fmt.Printf("[cf-optimizer] Web UI %s | DNS UDP 0.0.0.0:%d\n", webSrv.Addr(), dnsSrv.Port())
	fmt.Printf("[cf-optimizer] Managed hosts: %s\n", strings.Join(eng.GetManagedHosts(), ", "))

	if readyCh != nil {
		readyCh <- webSrv.Addr()
	}

	var serveErr error
	select {
	case <-ctx.Done():
		fmt.Println("[cf-optimizer] Received shutdown signal, stopping...")
	case serveErr = <-serveErrCh:
		fmt.Fprintf(os.Stderr, "[cf-optimizer] Web server exited unexpectedly: %v\n", serveErr)
	}

	hubMgr.Stop()
	eng.Stop()
	dnsSrv.Stop()
	ctrl.Stop()

	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = webSrv.Shutdown(shutCtx)

	return serveErr
}
