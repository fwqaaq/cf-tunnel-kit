package engine

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"cf-tunnel-kit/internal/config"
	"cf-tunnel-kit/internal/discovery"
	"cf-tunnel-kit/internal/netutil"
	"cf-tunnel-kit/internal/routes"
	rt "cf-tunnel-kit/internal/runtime"
	"cf-tunnel-kit/internal/scanner"
	"cf-tunnel-kit/internal/tunnel"
)

// EngineOptions configures an OptimizerEngine instance.
type EngineOptions struct {
	Config            *config.Config
	Store             *config.StateStore
	TunnelMgr         *tunnel.TunnelManager
	RoutesMgr         *routes.RoutesManager
	HubURL            string
	NodeID            string
	HubSecret         string
	HeartbeatInterval time.Duration
	SleepFn           func(time.Duration)
	OpDelay           time.Duration

	EyeballScannerFn   func(ctx context.Context, opts scanner.EyeballScanOptions) []config.EyeballCandidate
	EyeballVerifierFn  func(ctx context.Context, ip string, verifyHost string, timeout time.Duration) netutil.ProbeResult
	TunnelScannerFn    func(ctx context.Context, opts scanner.TunnelScanOptions) []config.TunnelCandidate
	MetricsReaderFn    func(ctx context.Context, metricsURL string, timeout time.Duration) config.TunnelLiveMetrics
	DNSSyncFn          func(ctx context.Context, dnsSync config.DNSSyncConfig, hosts []string, ip, colo string, speedMbps, ttfbMS float64) (bool, string)
	DiscoverServicesFn func(opts discovery.DiscoverOptions) []discovery.ServiceItem
	HeartbeatClient    *http.Client
}

// OptimizerEngine coordinates eyeball/tunnel scanning, auto-switching, routes, and hub heartbeats.
type OptimizerEngine struct {
	Config            *config.Config
	Store             *config.StateStore
	TunnelMgr         *tunnel.TunnelManager
	RoutesMgr         *routes.RoutesManager
	HubURL            string
	NodeID            string
	HubSecretOverride string
	HasHubSecret      bool
	HeartbeatInterval time.Duration
	SleepFn           func(time.Duration)
	OpDelay           time.Duration
	Ops               *OperationTracker

	EyeballScannerFn   func(ctx context.Context, opts scanner.EyeballScanOptions) []config.EyeballCandidate
	EyeballVerifierFn  func(ctx context.Context, ip string, verifyHost string, timeout time.Duration) netutil.ProbeResult
	TunnelScannerFn    func(ctx context.Context, opts scanner.TunnelScanOptions) []config.TunnelCandidate
	MetricsReaderFn    func(ctx context.Context, metricsURL string, timeout time.Duration) config.TunnelLiveMetrics
	DNSSyncFn          func(ctx context.Context, dnsSync config.DNSSyncConfig, hosts []string, ip, colo string, speedMbps, ttfbMS float64) (bool, string)
	DiscoverServicesFn func(opts discovery.DiscoverOptions) []discovery.ServiceItem
	HeartbeatClient    *http.Client

	eyeballLock sync.Mutex
	tunnelLock  sync.Mutex

	stopMu  sync.Mutex
	stopCh  chan struct{}
	running bool
	wg      sync.WaitGroup
}

// NewOptimizerEngine builds an OptimizerEngine with production defaults for omitted hooks.
func NewOptimizerEngine(opts EngineOptions) *OptimizerEngine {
	cfg := opts.Config
	if cfg == nil {
		loaded, err := config.Load(config.LoadOptions{})
		if err == nil {
			cfg = loaded
		} else {
			cfg = &config.Config{
				BaseDomain:   "example.com",
				TunnelName:   "nas-tunnel",
				VerifyHost:   "nas.example.com",
				LANIP:        "192.168.1.100",
				DNSPort:      18053,
				AppPort:      18099,
				RuntimeMode:  "docker",
				MetricsURL:   "http://127.0.0.1:20241/metrics",
				CFSTBin:      "/usr/local/bin/cfst",
				CFSTDir:      "/opt/cfst",
				ManagedHosts: []string{},
			}
		}
	}

	hubURL := strings.TrimRight(strings.TrimSpace(opts.HubURL), "/")
	if hubURL == "" && opts.HubURL == "" {
		hubURL = strings.TrimRight(strings.TrimSpace(cfg.HubReportURL), "/")
	}
	nodeID := strings.TrimSpace(opts.NodeID)
	if nodeID == "" && opts.NodeID == "" {
		nodeID = strings.TrimSpace(cfg.NodeID)
	}
	hbInterval := opts.HeartbeatInterval
	if hbInterval <= 0 {
		hbInterval = 30 * time.Second
	}
	if hbInterval < 50*time.Millisecond {
		hbInterval = 50 * time.Millisecond
	}
	sleepFn := opts.SleepFn
	if sleepFn == nil {
		sleepFn = time.Sleep
	}
	opDelay := opts.OpDelay
	if opDelay < 0 {
		opDelay = 200 * time.Millisecond
	}

	tMgr := opts.TunnelMgr
	if tMgr == nil {
		tMgr = tunnel.NewTunnelManager(cfg.ConfigDir, nil, cfg.CloudflaredContainer, cfg.MetricsURL, cfg.VerifyHost)
	}
	rMgr := opts.RoutesMgr
	if rMgr == nil {
		rMgr = routes.NewRoutesManager(routes.RoutesManagerOptions{
			ConfigDir:      cfg.ConfigDir,
			BaseDomain:     cfg.BaseDomain,
			TunnelName:     cfg.TunnelName,
			CloudflaredBin: cfg.CloudflaredBin,
			ContainerName:  cfg.CloudflaredContainer,
			MetricsURL:     cfg.MetricsURL,
			AppPort:        cfg.AppPort,
			ProtectedHosts: cfg.ProtectedHosts,
		})
	}

	e := &OptimizerEngine{
		Config:             cfg,
		Store:              opts.Store,
		TunnelMgr:          tMgr,
		RoutesMgr:          rMgr,
		HubURL:             hubURL,
		NodeID:             nodeID,
		HubSecretOverride:  strings.TrimSpace(opts.HubSecret),
		HasHubSecret:       opts.HubSecret != "",
		HeartbeatInterval:  hbInterval,
		SleepFn:            sleepFn,
		OpDelay:            opDelay,
		Ops:                NewOperationTracker(50, 600*time.Second),
		EyeballScannerFn:   opts.EyeballScannerFn,
		EyeballVerifierFn:  opts.EyeballVerifierFn,
		TunnelScannerFn:    opts.TunnelScannerFn,
		MetricsReaderFn:    opts.MetricsReaderFn,
		DNSSyncFn:          opts.DNSSyncFn,
		DiscoverServicesFn: opts.DiscoverServicesFn,
		HeartbeatClient:    opts.HeartbeatClient,
	}
	if e.EyeballScannerFn == nil {
		e.EyeballScannerFn = scanner.RunEyeballScan
	}
	if e.EyeballVerifierFn == nil {
		e.EyeballVerifierFn = func(ctx context.Context, ip, verifyHost string, timeout time.Duration) netutil.ProbeResult {
			return netutil.ProbeEyeballIPWithOptions(ctx, ip, verifyHost, netutil.ProbeOptions{Timeout: timeout})
		}
	}
	if e.TunnelScannerFn == nil {
		e.TunnelScannerFn = scanner.ScanTunnelEdges
	}
	if e.MetricsReaderFn == nil {
		e.MetricsReaderFn = scanner.ReadCloudflaredMetrics
	}
	if e.DNSSyncFn == nil {
		e.DNSSyncFn = SyncExternalDNS
	}
	if e.DiscoverServicesFn == nil {
		e.DiscoverServicesFn = discovery.DiscoverServices
	}
	if e.HeartbeatClient == nil {
		e.HeartbeatClient = netutil.NewDirectHTTPClient(5 * time.Second)
	}
	return e
}

func f64Ptr(v float64) *float64 {
	return &v
}

func i64Ptr(v int64) *int64 {
	return &v
}

func (e *OptimizerEngine) metricsURL() string {
	if e.Config != nil && strings.TrimSpace(e.Config.MetricsURL) != "" {
		return e.Config.MetricsURL
	}
	if e.TunnelMgr != nil && strings.TrimSpace(e.TunnelMgr.MetricsURL) != "" {
		return e.TunnelMgr.MetricsURL
	}
	return "http://127.0.0.1:20241/metrics"
}

func (e *OptimizerEngine) verifyHost() string {
	return e.VerifyHost()
}

// VerifyHost returns the effective verification hostname.
func (e *OptimizerEngine) VerifyHost() string {
	if e.TunnelMgr != nil && strings.TrimSpace(e.TunnelMgr.VerifyHost) != "" {
		return e.TunnelMgr.VerifyHost
	}
	if e.Config != nil && strings.TrimSpace(e.Config.VerifyHost) != "" {
		return e.Config.VerifyHost
	}
	return "nas.example.com"
}

func (e *OptimizerEngine) baseDomain() string {
	return e.BaseDomain()
}

// BaseDomain returns the effective base domain.
func (e *OptimizerEngine) BaseDomain() string {
	if e.RoutesMgr != nil && strings.TrimSpace(e.RoutesMgr.BaseDomain) != "" {
		return e.RoutesMgr.BaseDomain
	}
	if e.Config != nil && strings.TrimSpace(e.Config.BaseDomain) != "" {
		return e.Config.BaseDomain
	}
	return "example.com"
}

func (e *OptimizerEngine) tunnelName() string {
	return e.TunnelName()
}

// TunnelName returns the effective Cloudflare tunnel name.
func (e *OptimizerEngine) TunnelName() string {
	if e.RoutesMgr != nil && strings.TrimSpace(e.RoutesMgr.TunnelName) != "" {
		return e.RoutesMgr.TunnelName
	}
	if e.Config != nil && strings.TrimSpace(e.Config.TunnelName) != "" {
		return e.Config.TunnelName
	}
	return "nas-tunnel"
}

func (e *OptimizerEngine) platformName() string {
	return e.PlatformName()
}

// PlatformName returns the Python-compatible platform system name (Linux/Darwin/Windows).
func (e *OptimizerEngine) PlatformName() string {
	switch runtime.GOOS {
	case "linux":
		return "Linux"
	case "darwin":
		return "Darwin"
	case "windows":
		return "Windows"
	default:
		return runtime.GOOS
	}
}

// ProtectedHosts returns sorted protected hostnames.
func (e *OptimizerEngine) ProtectedHosts() []string {
	seen := make(map[string]struct{})
	if e.RoutesMgr != nil {
		for h := range e.RoutesMgr.GetProtectedHosts(nil) {
			hl := strings.ToLower(strings.TrimSpace(h))
			if hl != "" {
				seen[hl] = struct{}{}
			}
		}
	} else if e.Config != nil {
		for _, h := range e.Config.ProtectedHosts {
			hl := strings.ToLower(strings.TrimSpace(h))
			if hl != "" {
				seen[hl] = struct{}{}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for h := range seen {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// SubmitAsyncOp submits a mutating operation to OperationTracker.
func (e *OptimizerEngine) SubmitAsyncOp(action string, fn func() any, delay time.Duration, actor string) Operation {
	if delay < 0 {
		delay = e.OpDelay
	}
	return e.Ops.Submit(action, fn, delay, actor)
}

// GetOp returns a snapshot of a tracked operation.
func (e *OptimizerEngine) GetOp(opID string) (Operation, bool) {
	return e.Ops.GetOp(opID)
}

// GetManagedHosts returns deduplicated hostnames from config.yml routes + CF_OPT_MANAGED_HOSTS.
func (e *OptimizerEngine) GetManagedHosts() []string {
	seen := make(map[string]struct{})
	out := make([]string, 0)
	if e.RoutesMgr != nil {
		for _, h := range e.RoutesMgr.GetHostnames() {
			hl := strings.ToLower(strings.TrimSpace(h))
			if hl != "" {
				if _, ok := seen[hl]; !ok {
					seen[hl] = struct{}{}
					out = append(out, hl)
				}
			}
		}
	}
	if e.Config != nil {
		for _, h := range e.Config.ManagedHosts {
			hl := strings.ToLower(strings.TrimSpace(h))
			if hl != "" {
				if _, ok := seen[hl]; !ok {
					seen[hl] = struct{}{}
					out = append(out, hl)
				}
			}
		}
	}
	return out
}

// ListRoutes returns all configured ingress routes with protection flags.
func (e *OptimizerEngine) ListRoutes() routes.ListRoutesResult {
	return e.RoutesMgr.ListRoutes()
}

// DiscoverServices discovers local host ports and Docker container ports with binding info.
func (e *OptimizerEngine) DiscoverServices() map[string]any {
	res := e.RoutesMgr.ListRoutes()
	ingress := make([]tunnel.IngressRule, 0, len(res.Routes))
	for _, r := range res.Routes {
		ingress = append(ingress, tunnel.IngressRule{
			Hostname:       r.Hostname,
			Service:        r.Service,
			NoTLSVerify:    r.NoTLSVerify,
			HTTPHostHeader: r.HTTPHostHeader,
		})
	}
	var ctrl rt.Controller
	if e.RoutesMgr != nil {
		ctrl = e.RoutesMgr.Controller
	}
	desktopMode := e.Config != nil && e.Config.DesktopMode
	items := e.DiscoverServicesFn(discovery.DiscoverOptions{
		Controller:  ctrl,
		Routes:      ingress,
		DesktopMode: desktopMode,
	})
	if items == nil {
		items = make([]discovery.ServiceItem, 0)
	}
	return map[string]any{
		"ok":          true,
		"base_domain": e.baseDomain(),
		"count":       len(items),
		"services":    items,
	}
}

// PrecheckUpsertRoute runs synchronous validation for async route upsert.
func (e *OptimizerEngine) PrecheckUpsertRoute(
	hostnameRaw, serviceRaw, origHostname string,
	noTLSVerify bool,
	httpHostHeader string,
	confirmProtected bool,
) routes.PrepareResult {
	return e.RoutesMgr.PrecheckUpsert(context.Background(), hostnameRaw, serviceRaw, origHostname, noTLSVerify, httpHostHeader, confirmProtected)
}

// UpsertRoute adds or updates an ingress route under tunnel lock.
func (e *OptimizerEngine) UpsertRoute(
	hostnameRaw, serviceRaw, origHostname string,
	noTLSVerify bool,
	httpHostHeader string,
	confirmProtected, bindDNS, overwriteDNS, syncRemote bool,
	verifyTimeout time.Duration,
	actor string,
) routes.RouteOpResult {
	e.tunnelLock.Lock()
	defer e.tunnelLock.Unlock()
	return e.RoutesMgr.UpsertRoute(
		context.Background(),
		e.Store,
		hostnameRaw,
		serviceRaw,
		origHostname,
		noTLSVerify,
		httpHostHeader,
		confirmProtected,
		bindDNS,
		overwriteDNS,
		syncRemote,
		verifyTimeout,
		actor,
	)
}

// PrecheckDeleteRoute runs synchronous validation for async route deletion.
func (e *OptimizerEngine) PrecheckDeleteRoute(hostnameRaw string, confirmProtected bool) routes.PrepareResult {
	return e.RoutesMgr.PrecheckDelete(context.Background(), hostnameRaw, confirmProtected)
}

// DeleteRoute deletes an ingress route under tunnel lock.
func (e *OptimizerEngine) DeleteRoute(
	hostnameRaw string,
	confirmProtected, syncRemote bool,
	verifyTimeout time.Duration,
	actor string,
) routes.RouteOpResult {
	e.tunnelLock.Lock()
	defer e.tunnelLock.Unlock()
	return e.RoutesMgr.DeleteRoute(
		context.Background(),
		e.Store,
		hostnameRaw,
		confirmProtected,
		syncRemote,
		verifyTimeout,
		actor,
	)
}

// IsHeartbeatEnabled returns true when both HubURL and NodeID are non-empty.
func (e *OptimizerEngine) IsHeartbeatEnabled() bool {
	return strings.TrimSpace(e.HubURL) != "" && strings.TrimSpace(e.NodeID) != ""
}

// ResolveHubSecret returns the HMAC secret for agent->hub heartbeats.
func (e *OptimizerEngine) ResolveHubSecret() string {
	if e.HasHubSecret {
		return e.HubSecretOverride
	}
	if env := strings.TrimSpace(os.Getenv("CF_OPT_HUB_SECRET")); env != "" {
		return env
	}
	if e.Config != nil {
		return strings.TrimSpace(e.Config.HubSecret)
	}
	return ""
}

// BuildHeartbeatPayload refreshes live tunnel metrics and builds the Hub heartbeat payload.
func (e *OptimizerEngine) BuildHeartbeatPayload() map[string]any {
	e.RefreshLiveMetrics()
	snap := e.Store.Snapshot()
	if snap.Settings.DNSSync.WebhookSecret != "" {
		snap.Settings.DNSSync.WebhookSecret = "***"
	}
	lanIP := ""
	dnsPort := 18053
	rtMode := "docker"
	desktopMode := false
	if e.Config != nil {
		lanIP = e.Config.LANIP
		dnsPort = e.Config.DNSPort
		rtMode = e.Config.RuntimeMode
		desktopMode = e.Config.DesktopMode
	}
	return map[string]any{
		"node_id":       e.NodeID,
		"sent_at":       time.Now().Unix(),
		"app_version":   config.AppVersion,
		"api_version":   config.APIVersion,
		"managed_hosts": e.GetManagedHosts(),
		"base_domain":   e.baseDomain(),
		"tunnel_name":   e.tunnelName(),
		"verify_host":   e.verifyHost(),
		"lan_ip":        lanIP,
		"dns_port":      dnsPort,
		"runtime":       rtMode,
		"platform":      e.platformName(),
		"desktop_mode":  desktopMode,
		"state":         snap,
	}
}

// SignHeartbeatHeaders computes X-CF-Hub-* HMAC-SHA256 headers for agent heartbeats.
func (e *OptimizerEngine) SignHeartbeatHeaders(secret, pathWithQuery string, bodyBytes []byte, ts *int64, nonce string) http.Header {
	reqTS := time.Now().Unix()
	if ts != nil {
		reqTS = *ts
	}
	reqNonce := strings.TrimSpace(nonce)
	if reqNonce == "" {
		var b [16]byte
		_, _ = rand.Read(b[:])
		reqNonce = hex.EncodeToString(b[:])
	}
	sum := sha256.Sum256(bodyBytes)
	bodyHash := hex.EncodeToString(sum[:])
	canonical := fmt.Sprintf("%d\n%s\nPOST\n%s\n%s", reqTS, reqNonce, pathWithQuery, bodyHash)
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(canonical))
	sig := hex.EncodeToString(mac.Sum(nil))

	h := make(http.Header)
	h.Set("X-CF-Hub-Ts", strconv.FormatInt(reqTS, 10))
	h.Set("X-CF-Hub-Nonce", reqNonce)
	h.Set("X-CF-Hub-Sig", sig)
	h.Set("X-CF-Hub-Actor", "agent:"+e.NodeID)
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Connection", "close")
	h.Set("User-Agent", "cf-opt-agent/"+config.AppVersion)
	return h
}

// SendHeartbeatOnce sends a single signed heartbeat to the configured Hub.
func (e *OptimizerEngine) SendHeartbeatOnce(timeout time.Duration) (bool, string) {
	if !e.IsHeartbeatEnabled() {
		return false, "heartbeat_disabled"
	}
	secret := e.ResolveHubSecret()
	if secret == "" {
		return false, "missing_hub_secret"
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	targetURL := e.HubURL + "/api/hub/heartbeat"
	parsed, err := url.Parse(targetURL)
	parsedPath := "/api/hub/heartbeat"
	if err == nil && parsed.Path != "" {
		parsedPath = parsed.RequestURI()
	}
	payload := e.BuildHeartbeatPayload()
	bodyBytes, err := config.MarshalJSONNoEscape(payload)
	if err != nil {
		return false, err.Error()
	}
	headers := e.SignHeartbeatHeaders(secret, parsedPath, bodyBytes, nil, "")
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return false, err.Error()
	}
	req.Header = headers
	req.Close = true
	resp, err := e.HeartbeatClient.Do(req)
	if err != nil {
		return false, err.Error()
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return true, "ok"
	}
	return false, fmt.Sprintf("http_%d", resp.StatusCode)
}

// StartSchedulers launches background tunnel, eyeball, and optional heartbeat loops.
func (e *OptimizerEngine) StartSchedulers() {
	e.stopMu.Lock()
	defer e.stopMu.Unlock()
	if e.running {
		return
	}
	e.stopCh = make(chan struct{})
	e.running = true
	stopCh := e.stopCh

	e.wg.Add(2)
	go e.tunnelLoop(stopCh)
	go e.eyeballLoop(stopCh)
	if e.IsHeartbeatEnabled() {
		e.wg.Add(1)
		go e.heartbeatLoop(stopCh)
	}
}

// Stop signals all background scheduler goroutines and waits for them to exit.
func (e *OptimizerEngine) Stop() {
	e.stopMu.Lock()
	if !e.running {
		e.stopMu.Unlock()
		return
	}
	close(e.stopCh)
	e.running = false
	e.stopMu.Unlock()
	e.wg.Wait()
}

// SchedulerThreadNames returns active scheduler names (primarily for diagnostics/tests).
func (e *OptimizerEngine) SchedulerThreadNames() []string {
	e.stopMu.Lock()
	defer e.stopMu.Unlock()
	if !e.running {
		return []string{}
	}
	names := []string{"tunnel-sched", "eyeball-sched"}
	if e.IsHeartbeatEnabled() {
		names = append(names, "hub-heartbeat")
	}
	return names
}

// GetActiveEyeballIP returns the currently selected active eyeball IP.
func (e *OptimizerEngine) GetActiveEyeballIP() string {
	return e.Store.Snapshot().Eyeball.ActiveIP
}

// RefreshLiveMetrics reads cloudflared Prometheus metrics and updates state.json.
func (e *OptimizerEngine) RefreshLiveMetrics() config.TunnelLiveMetrics {
	metrics := e.MetricsReaderFn(context.Background(), e.metricsURL(), 3*time.Second)
	_, _ = e.Store.Update(func(s *config.State) {
		s.Tunnel.LiveMetrics = metrics
	})
	return metrics
}

// ScanTunnel probes Cloudflare Argo edge endpoints and optionally auto-switches tunnel edges.
func (e *OptimizerEngine) ScanTunnel(allowAutoSwitch bool) map[string]any {
	if !e.tunnelLock.TryLock() {
		return map[string]any{"ok": false, "busy": true, "error": "tunnel scan already running"}
	}
	defer e.tunnelLock.Unlock()

	_, _ = e.Store.Update(func(s *config.State) {
		s.Tunnel.Scanning = true
		s.Tunnel.LastError = ""
	})

	var result map[string]any
	func() {
		defer func() {
			if r := recover(); r != nil {
				errStr := fmt.Sprintf("panic: %v", r)
				_, _ = e.Store.Update(func(s *config.State) {
					s.Tunnel.Scanning = false
					s.Tunnel.LastError = errStr
				})
				_ = e.Store.AddHistory("tunnel", "scan_error", errStr, false, "")
				result = map[string]any{"ok": false, "error": errStr}
			}
		}()

		ctx := context.Background()
		candidates := e.TunnelScannerFn(ctx, scanner.TunnelScanOptions{
			Probes:  3,
			Timeout: 2500 * time.Millisecond,
		})
		if candidates == nil {
			candidates = make([]config.TunnelCandidate, 0)
		}
		metrics := e.MetricsReaderFn(ctx, e.metricsURL(), 3*time.Second)
		nowTS := time.Now().Unix()

		snap, _ := e.Store.Update(func(s *config.State) {
			s.Tunnel.Candidates = candidates
			s.Tunnel.LiveMetrics = metrics
			s.Tunnel.LastScanAt = i64Ptr(nowTS)
			s.Tunnel.Scanning = false
		})

		ipVer := snap.Tunnel.IPVersion
		if ipVer == "" {
			ipVer = "auto"
		}
		best := scanner.SelectBestEdges(candidates, ipVer, 4)

		doSwitch := false
		decisionReason := "auto switch disabled for this call"
		var switchResult any
		if allowAutoSwitch {
			doSwitch, decisionReason = scanner.ShouldAutoSwitch(snap.Tunnel, candidates, best, metrics, snap.Settings, nowTS)
			if doSwitch {
				protocol := snap.Tunnel.Protocol
				if protocol == "" {
					protocol = "auto"
				}
				edges := make([]string, 0, len(best))
				for _, c := range best {
					edges = append(edges, c.Endpoint)
				}
				switchResult = e.TunnelMgr.Apply(ctx, e.Store, "auto", protocol, ipVer, edges, decisionReason, "engine")
			}
		}

		_ = e.Store.AddHistory("tunnel", "scan", fmt.Sprintf("探测 %d 节点, %s", len(candidates), decisionReason), true, "")
		result = map[string]any{
			"ok":              true,
			"scanned":         len(candidates),
			"top_edges":       best,
			"decision":        decisionReason,
			"switch_result":   switchResult,
			"metrics":         metrics,
		}
	}()
	return result
}

// ScanEyeball scans eyeball Cloudflare edge IPs via cfst + direct probe and optionally auto-switches.
func (e *OptimizerEngine) ScanEyeball(allowAutoSwitch bool) map[string]any {
	if !e.eyeballLock.TryLock() {
		return map[string]any{"ok": false, "busy": true, "error": "eyeball scan already running"}
	}
	defer e.eyeballLock.Unlock()

	snap, _ := e.Store.Update(func(s *config.State) {
		s.Eyeball.Scanning = true
		s.Eyeball.LastError = ""
	})

	var result map[string]any
	func() {
		defer func() {
			if r := recover(); r != nil {
				errStr := fmt.Sprintf("panic: %v", r)
				_, _ = e.Store.Update(func(s *config.State) {
					s.Eyeball.Scanning = false
					s.Eyeball.LastError = errStr
				})
				_ = e.Store.AddHistory("eyeball", "scan_error", errStr, false, "")
				result = map[string]any{"ok": false, "error": errStr}
			}
		}()

		settings := snap.Settings
		ipVer := settings.EyeballIPVersion
		if ipVer == "" {
			ipVer = "4"
		}
		cfstBin := "/usr/local/bin/cfst"
		cfstDir := "/opt/cfst"
		if e.Config != nil {
			if e.Config.CFSTBin != "" {
				cfstBin = e.Config.CFSTBin
			}
			if e.Config.CFSTDir != "" {
				cfstDir = e.Config.CFSTDir
			}
		}

		ctx := context.Background()
		candidates := e.EyeballScannerFn(ctx, scanner.EyeballScanOptions{
			VerifyHost: e.verifyHost(),
			IPVersion:  ipVer,
			CFSTBin:    cfstBin,
			CFSTDir:    cfstDir,
			SpeedURL:   settings.CFSTSpeedURL,
		})
		if candidates == nil {
			candidates = make([]config.EyeballCandidate, 0)
		}

		var verified []config.EyeballCandidate
		for _, c := range candidates {
			if c.OK {
				verified = append(verified, c)
			}
		}

		nowTS := time.Now().Unix()
		var best *config.EyeballCandidate
		switched := false
		dnsSyncResult := "skipped"

		top20 := candidates
		if len(top20) > 20 {
			top20 = top20[:20]
		}
		if len(verified) > 0 {
			b := verified[0]
			best = &b
		}

		updatedSnap, _ := e.Store.Update(func(s *config.State) {
			eb := &s.Eyeball
			eb.Candidates = top20
			eb.LastScanAt = i64Ptr(nowTS)
			eb.Scanning = false
			if allowAutoSwitch && eb.Mode == "auto" && best != nil {
				prevIP := eb.ActiveIP
				eb.ActiveIP = best.IP
				eb.ActiveColo = best.Colo
				eb.ActiveRTTMS = f64Ptr(best.RTTMS)
				eb.ActiveSpeedMbps = f64Ptr(best.SpeedMbps)
				eb.ActiveTTFBMS = f64Ptr(best.TTFBMS)
				if prevIP != best.IP {
					eb.LastSwitchAt = i64Ptr(nowTS)
				}
				switched = true
			}
		})

		if switched && best != nil {
			_ = e.Store.AddHistory(
				"eyeball",
				"auto_switch",
				fmt.Sprintf("自动切换优选 IP -> %s (%s, TTFB %vms, %.2fMB/s)", best.IP, best.Colo, best.TTFBMS, best.SpeedMbps),
				true,
				"",
			)
			okSync, msgSync := e.DNSSyncFn(ctx, updatedSnap.Settings.DNSSync, e.GetManagedHosts(), best.IP, best.Colo, best.SpeedMbps, best.TTFBMS)
			dnsSyncResult = msgSync
			if msgSync != "disabled" {
				_ = e.Store.AddHistory("dns_sync", "sync", msgSync, okSync, "")
			}
		} else if len(verified) == 0 {
			_ = e.Store.AddHistory("eyeball", "scan_warn", "未找到返回 HTTP 200 的优选节点", false, "")
		}

		result = map[string]any{
			"ok":       true,
			"total":    len(candidates),
			"verified": len(verified),
			"switched": switched,
			"best":     best,
			"dns_sync": dnsSyncResult,
		}
	}()
	return result
}

// SelectEyeball switches eyeball optimization mode (auto/manual) or locks a specific verified IP.
func (e *OptimizerEngine) SelectEyeball(mode, ipStr string) map[string]any {
	m := strings.ToLower(strings.TrimSpace(mode))
	if m != "auto" && m != "manual" {
		return map[string]any{"ok": false, "error": "mode must be 'auto' or 'manual'"}
	}

	e.eyeballLock.Lock()
	defer e.eyeballLock.Unlock()

	snap := e.Store.Snapshot()
	nowTS := time.Now().Unix()

	if m == "manual" {
		parsed := net.ParseIP(strings.TrimSpace(ipStr))
		if parsed == nil {
			return map[string]any{"ok": false, "error": fmt.Sprintf("invalid ip address: %s", ipStr)}
		}
		ipS := parsed.String()
		var cand *config.EyeballCandidate
		for i := range snap.Eyeball.Candidates {
			if snap.Eyeball.Candidates[i].IP == ipS {
				c := snap.Eyeball.Candidates[i]
				cand = &c
				break
			}
		}

		ctx := context.Background()
		var colo string
		var speedMbps, rttMS, ttfbMS float64
		if cand != nil && cand.OK {
			colo = cand.Colo
			if colo == "" {
				colo = "?"
			}
			speedMbps = cand.SpeedMbps
			rttMS = cand.RTTMS
			ttfbMS = cand.TTFBMS
		} else {
			probe := e.EyeballVerifierFn(ctx, ipS, e.verifyHost(), 5500*time.Millisecond)
			if !probe.OK {
				return map[string]any{
					"ok":    false,
					"error": fmt.Sprintf("节点 %s 验活失败 (HTTP %d)，拒绝锁定", ipS, probe.HTTPCode),
				}
			}
			colo = probe.Colo
			if colo == "" {
				colo = "?"
			}
			rttMS = probe.ConnMS
			ttfbMS = probe.TTFBMS
		}

		updatedSnap, _ := e.Store.Update(func(s *config.State) {
			eb := &s.Eyeball
			eb.Mode = "manual"
			eb.LockedIP = ipS
			eb.ActiveIP = ipS
			eb.ActiveColo = colo
			eb.ActiveRTTMS = f64Ptr(rttMS)
			eb.ActiveSpeedMbps = f64Ptr(speedMbps)
			eb.ActiveTTFBMS = f64Ptr(ttfbMS)
			eb.LastSwitchAt = i64Ptr(nowTS)
		})

		_ = e.Store.AddHistory("eyeball", "manual_lock", fmt.Sprintf("手动锁定优选 IP -> %s (%s)", ipS, colo), true, "")
		okSync, msgSync := e.DNSSyncFn(ctx, updatedSnap.Settings.DNSSync, e.GetManagedHosts(), ipS, colo, speedMbps, ttfbMS)
		if msgSync != "disabled" {
			_ = e.Store.AddHistory("dns_sync", "sync", msgSync, okSync, "")
		}
		return map[string]any{
			"ok":         true,
			"mode":       "manual",
			"active_ip":  ipS,
			"colo":       colo,
			"speed_mbps": speedMbps,
			"ttfb_ms":    ttfbMS,
			"dns_sync":   msgSync,
		}
	}

	// Auto mode
	var best *config.EyeballCandidate
	for i := range snap.Eyeball.Candidates {
		if snap.Eyeball.Candidates[i].OK {
			c := snap.Eyeball.Candidates[i]
			best = &c
			break
		}
	}
	if best == nil && len(snap.Eyeball.Candidates) > 0 {
		c := snap.Eyeball.Candidates[0]
		best = &c
	}

	updatedSnap, _ := e.Store.Update(func(s *config.State) {
		eb := &s.Eyeball
		eb.Mode = "auto"
		eb.LockedIP = ""
		if best != nil {
			eb.ActiveIP = best.IP
			eb.ActiveColo = best.Colo
			eb.ActiveRTTMS = f64Ptr(best.RTTMS)
			eb.ActiveSpeedMbps = f64Ptr(best.SpeedMbps)
			eb.ActiveTTFBMS = f64Ptr(best.TTFBMS)
			eb.LastSwitchAt = i64Ptr(nowTS)
		}
	})

	bestDesc := "等待下次测速"
	if best != nil {
		bestDesc = fmt.Sprintf("当前最优 %s (%s)", best.IP, best.Colo)
	}
	_ = e.Store.AddHistory("eyeball", "auto_mode", "恢复自动优选模式 -> "+bestDesc, true, "")
	if best != nil {
		okSync, msgSync := e.DNSSyncFn(context.Background(), updatedSnap.Settings.DNSSync, e.GetManagedHosts(), best.IP, best.Colo, best.SpeedMbps, best.TTFBMS)
		if msgSync != "disabled" {
			_ = e.Store.AddHistory("dns_sync", "sync", msgSync, okSync, "")
		}
	}
	activeIP := ""
	if best != nil {
		activeIP = best.IP
	}
	return map[string]any{
		"ok":        true,
		"mode":      "auto",
		"active_ip": activeIP,
		"best":      best,
	}
}

// PrecheckSelectTunnel validates mode, protocol, ip_version, and edges synchronously before async tunnel apply.
func (e *OptimizerEngine) PrecheckSelectTunnel(mode string, edges []string, protocol, ipVersion string) map[string]any {
	m := strings.ToLower(strings.TrimSpace(mode))
	if m != "cf-default" && m != "auto" && m != "manual" {
		return map[string]any{"ok": false, "error": fmt.Sprintf("invalid mode: %s", m)}
	}
	if protocol != "" {
		pl := strings.ToLower(strings.TrimSpace(protocol))
		if !tunnel.ValidProtocols[pl] {
			return map[string]any{"ok": false, "error": fmt.Sprintf("invalid protocol: %s", protocol)}
		}
	}
	if ipVersion != "" {
		il := strings.ToLower(strings.TrimSpace(ipVersion))
		if !tunnel.ValidIPVersions[il] {
			return map[string]any{"ok": false, "error": fmt.Sprintf("invalid ip_version: %s", ipVersion)}
		}
	}
	if m == "manual" && len(edges) > 0 {
		for _, ep := range edges {
			trimmed := strings.TrimSpace(ep)
			if trimmed == "" {
				continue
			}
			if _, err := tunnel.ValidateEdgeEndpoint(trimmed); err != nil {
				return map[string]any{"ok": false, "error": err.Error()}
			}
		}
	}
	return map[string]any{"ok": true}
}

// SelectTunnel switches cloudflared tunnel mode/protocol/ip_version/edges under tunnel lock.
func (e *OptimizerEngine) SelectTunnel(
	mode string,
	edges []string,
	protocol string,
	ipVersion string,
	verifyTimeout time.Duration,
	actor string,
) tunnel.ApplyResult {
	e.tunnelLock.Lock()
	defer e.tunnelLock.Unlock()

	snap := e.Store.Snapshot()
	tState := snap.Tunnel
	effProto := protocol
	if effProto == "" {
		effProto = tState.Protocol
		if effProto == "" {
			effProto = "auto"
		}
	}
	effIPV := ipVersion
	if effIPV == "" {
		effIPV = tState.IPVersion
		if effIPV == "" {
			effIPV = "auto"
		}
	}

	m := strings.ToLower(strings.TrimSpace(mode))
	var targetEdges []string
	var reason string

	switch m {
	case "cf-default":
		targetEdges = []string{}
		reason = "用户切换回 Cloudflare 默认自动发现"
	case "auto":
		cands := tState.Candidates
		if len(cands) == 0 {
			cands = e.TunnelScannerFn(context.Background(), scanner.TunnelScanOptions{
				Probes:  3,
				Timeout: 2500 * time.Millisecond,
			})
		}
		best := scanner.SelectBestEdges(cands, effIPV, 4)
		for _, c := range best {
			targetEdges = append(targetEdges, c.Endpoint)
		}
		reason = "用户恢复自动择优"
	case "manual":
		for _, ep := range edges {
			if s := strings.TrimSpace(ep); s != "" {
				targetEdges = append(targetEdges, s)
			}
		}
		if len(targetEdges) == 0 {
			targetEdges = append(targetEdges, tState.ActiveEdges...)
		}
		reason = "用户手动锁定 Tunnel Edge / 协议"
	default:
		return tunnel.ApplyResult{OK: false, Error: fmt.Sprintf("invalid mode: %s", m)}
	}

	oldVerifyTimeout := e.TunnelMgr.VerifyTimeout
	if verifyTimeout > 0 {
		e.TunnelMgr.VerifyTimeout = verifyTimeout
	}
	defer func() {
		e.TunnelMgr.VerifyTimeout = oldVerifyTimeout
	}()

	return e.TunnelMgr.Apply(context.Background(), e.Store, m, effProto, effIPV, targetEdges, reason, actor)
}

func toInt(v any) (int, bool) {
	switch x := v.(type) {
	case int:
		return x, true
	case int64:
		return int(x), true
	case float64:
		return int(x), true
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(x))
		return n, err == nil
	default:
		return 0, false
	}
}

func toFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return f, err == nil
	default:
		return 0, false
	}
}

func toBool(v any) (bool, bool) {
	switch x := v.(type) {
	case bool:
		return x, true
	case float64:
		return x != 0, true
	case int:
		return x != 0, true
	case string:
		s := strings.ToLower(strings.TrimSpace(x))
		if s == "true" || s == "1" || s == "yes" || s == "on" {
			return true, true
		}
		if s == "false" || s == "0" || s == "no" || s == "off" || s == "" {
			return false, true
		}
		return false, false
	default:
		return false, false
	}
}

// UpdateSettings updates scheduler intervals, hysteresis thresholds, and dns_sync settings.
func (e *OptimizerEngine) UpdateSettings(patch map[string]any, actor string) map[string]any {
	snap, _ := e.Store.Update(func(s *config.State) {
		st := &s.Settings
		if v, ok := patch["eyeball_interval_min"]; ok {
			if n, okN := toInt(v); okN {
				if n < 10 {
					n = 10
				} else if n > 1440 {
					n = 1440
				}
				st.EyeballIntervalMin = n
			}
		}
		if v, ok := patch["tunnel_interval_min"]; ok {
			if n, okN := toInt(v); okN {
				if n < 5 {
					n = 5
				} else if n > 1440 {
					n = 1440
				}
				st.TunnelIntervalMin = n
			}
		}
		if v, ok := patch["tunnel_cooldown_min"]; ok {
			if n, okN := toInt(v); okN {
				if n < 5 {
					n = 5
				} else if n > 1440 {
					n = 1440
				}
				st.TunnelCooldownMin = n
			}
		}
		if v, ok := patch["tunnel_improve_threshold_ms"]; ok {
			if f, okF := toFloat(v); okF {
				if f < 1.0 {
					f = 1.0
				} else if f > 200.0 {
					f = 200.0
				}
				st.TunnelImproveThresholdMS = f
			}
		}
		if v, ok := patch["tunnel_degraded_rtt_ms"]; ok {
			if f, okF := toFloat(v); okF {
				if f < 100.0 {
					f = 100.0
				} else if f > 2000.0 {
					f = 2000.0
				}
				st.TunnelDegradedRTTMS = f
			}
		}
		if v, ok := patch["eyeball_ip_version"].(string); ok && (v == "4" || v == "6") {
			st.EyeballIPVersion = v
		}
		if v, ok := patch["cfst_speed_url"]; ok && v != nil {
			st.CFSTSpeedURL = strings.TrimSpace(fmt.Sprintf("%v", v))
		}
		if dsPatch, ok := patch["dns_sync"].(map[string]any); ok {
			if v, exists := dsPatch["enabled"]; exists {
				if b, okB := toBool(v); okB {
					st.DNSSync.Enabled = b
				}
			}
			if v, exists := dsPatch["provider"]; exists && v != nil {
				st.DNSSync.Provider = fmt.Sprintf("%v", v)
			}
			if v, exists := dsPatch["webhook_url"]; exists && v != nil {
				st.DNSSync.WebhookURL = fmt.Sprintf("%v", v)
			}
			if v, exists := dsPatch["webhook_secret"]; exists && v != nil {
				st.DNSSync.WebhookSecret = fmt.Sprintf("%v", v)
			}
		}
	})
	_ = e.Store.AddHistory("settings", "update", "更新定时调度与防抖策略", true, actor)
	return map[string]any{"ok": true, "settings": snap.Settings}
}

// ExportClientConfig renders hosts / clash / surge client config snippets.
func (e *OptimizerEngine) ExportClientConfig(format string) string {
	snap := e.Store.Snapshot()
	ip := snap.Eyeball.ActiveIP
	if ip == "" {
		ip = "<待测速生成>"
	}
	colo := snap.Eyeball.ActiveColo
	if colo == "" {
		colo = "?"
	}
	hosts := e.GetManagedHosts()
	lanIP := "192.168.1.100"
	dnsPort := 18053
	if e.Config != nil {
		lanIP = e.Config.LANIP
		dnsPort = e.Config.DNSPort
	}

	switch format {
	case "hosts":
		lines := []string{fmt.Sprintf("# Cloudflare 优选 IP (%s) - 由 cf-optimizer 自动生成", colo)}
		for _, h := range hosts {
			lines = append(lines, fmt.Sprintf("%s %s", ip, h))
		}
		return strings.Join(lines, "\n") + "\n"
	case "clash":
		lines := []string{
			fmt.Sprintf("# Clash / Mihomo 配置片段（当前最优节点: %s / %s）", ip, colo),
			"# 1) 在 rules: 最顶部加入直连规则，避免代理绕路境外节点：",
			"rules:",
		}
		for _, h := range hosts {
			lines = append(lines, fmt.Sprintf("  - DOMAIN,%s,DIRECT", h))
		}
		lines = append(lines,
			"",
			"# 2A) 方式一：固定写入当前优选 IP",
			"hosts:",
		)
		for _, h := range hosts {
			lines = append(lines, fmt.Sprintf("  '%s': '%s'", h, ip))
		}
		lines = append(lines,
			"",
			"# 2B) 方式二（局域网推荐，自动跟随切节点）：用 nameserver-policy 指向 NAS 内置 DNS",
			"dns:",
			"  nameserver-policy:",
		)
		for _, h := range hosts {
			lines = append(lines, fmt.Sprintf("    '%s': '%s:%d'", h, lanIP, dnsPort))
		}
		return strings.Join(lines, "\n") + "\n"
	case "surge":
		lines := []string{
			fmt.Sprintf("# Surge / Shadowrocket 配置片段（当前最优节点: %s / %s）", ip, colo),
			"[Rule]",
		}
		for _, h := range hosts {
			lines = append(lines, fmt.Sprintf("DOMAIN,%s,DIRECT", h))
		}
		lines = append(lines, "", "[Host]")
		for _, h := range hosts {
			lines = append(lines, fmt.Sprintf("%s = %s", h, ip))
		}
		firstHost := ""
		if len(hosts) > 0 {
			firstHost = hosts[0]
		}
		lines = append(lines,
			"",
			fmt.Sprintf("# 局域网自动跟随（可选）：%s = server:%s:%d", firstHost, lanIP, dnsPort),
		)
		return strings.Join(lines, "\n") + "\n"
	default:
		return ""
	}
}

func waitOrStop(stopCh <-chan struct{}, d time.Duration) bool {
	if d <= 0 {
		select {
		case <-stopCh:
			return false
		default:
			return true
		}
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-stopCh:
		return false
	case <-t.C:
		return true
	}
}

func (e *OptimizerEngine) tunnelLoop(stopCh <-chan struct{}) {
	defer e.wg.Done()
	if !waitOrStop(stopCh, 15*time.Second) {
		return
	}
	for {
		snap := e.Store.Snapshot()
		intervalMin := snap.Settings.TunnelIntervalMin
		if intervalMin < 5 {
			intervalMin = 5
		}
		interval := int64(intervalMin) * 60
		var last int64
		if snap.Tunnel.LastScanAt != nil {
			last = *snap.Tunnel.LastScanAt
		}
		if time.Now().Unix()-last >= interval {
			e.ScanTunnel(true)
		} else {
			e.RefreshLiveMetrics()
		}
		if !waitOrStop(stopCh, 60*time.Second) {
			return
		}
	}
}

func (e *OptimizerEngine) eyeballLoop(stopCh <-chan struct{}) {
	defer e.wg.Done()
	if !waitOrStop(stopCh, 25*time.Second) {
		return
	}
	for {
		snap := e.Store.Snapshot()
		intervalMin := snap.Settings.EyeballIntervalMin
		if intervalMin < 10 {
			intervalMin = 10
		}
		interval := int64(intervalMin) * 60
		var last int64
		if snap.Eyeball.LastScanAt != nil {
			last = *snap.Eyeball.LastScanAt
		}
		if time.Now().Unix()-last >= interval {
			e.ScanEyeball(true)
		}
		if !waitOrStop(stopCh, 60*time.Second) {
			return
		}
	}
}

func (e *OptimizerEngine) heartbeatLoop(stopCh <-chan struct{}) {
	defer e.wg.Done()
	if !waitOrStop(stopCh, 1*time.Second) {
		return
	}
	for {
		func() {
			defer func() { _ = recover() }()
			e.SendHeartbeatOnce(5 * time.Second)
		}()
		if !waitOrStop(stopCh, e.HeartbeatInterval) {
			return
		}
	}
}
