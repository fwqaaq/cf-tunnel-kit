package tunnel

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"cf-tunnel-kit/internal/config"
	"cf-tunnel-kit/internal/netutil"
	"cf-tunnel-kit/internal/runtime"
	"cf-tunnel-kit/internal/scanner"
)

var (
	// ValidProtocols enumerates accepted CF_PROTOCOL values.
	ValidProtocols = map[string]bool{"auto": true, "quic": true, "http2": true}
	// ValidIPVersions enumerates accepted CF_EDGE_IP_VERSION values.
	ValidIPVersions = map[string]bool{"auto": true, "4": true, "6": true}
	// ValidModes enumerates accepted tunnel apply modes.
	ValidModes = map[string]bool{"auto": true, "manual": true, "cf-default": true}

	edgeV4RE = regexp.MustCompile(`^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$`)
	edgeV6RE = regexp.MustCompile(`^\[([0-9a-fA-F:]+)\]:(\d{1,5})$`)
)

// ValidateEdgeEndpoint validates and normalizes an IPv4 ip:port or IPv6 [ip]:port endpoint.
func ValidateEdgeEndpoint(ep string) (string, error) {
	ep = strings.TrimSpace(ep)
	if m := edgeV4RE.FindStringSubmatch(ep); len(m) == 3 {
		ip := net.ParseIP(m[1])
		if ip == nil || ip.To4() == nil {
			return "", fmt.Errorf("invalid IPv4 address in %q", ep)
		}
		port, err := strconv.Atoi(m[2])
		if err != nil || port < 1 || port > 65535 {
			return "", fmt.Errorf("invalid port in %q", ep)
		}
		return fmt.Sprintf("%s:%d", ip.To4().String(), port), nil
	}
	if m := edgeV6RE.FindStringSubmatch(ep); len(m) == 3 {
		ip := net.ParseIP(m[1])
		if ip == nil || ip.To4() != nil {
			return "", fmt.Errorf("invalid IPv6 address in %q", ep)
		}
		port, err := strconv.Atoi(m[2])
		if err != nil || port < 1 || port > 65535 {
			return "", fmt.Errorf("invalid port in %q", ep)
		}
		return fmt.Sprintf("[%s]:%d", ip.String(), port), nil
	}
	return "", fmt.Errorf("invalid edge endpoint %q (expected ip:port or [ipv6]:port)", ep)
}

// RenderEdgeEnv renders edge.env contents after validating protocol, ip_version, and edges.
func RenderEdgeEnv(protocol, ipVersion string, edges []string) (string, error) {
	proto := strings.ToLower(strings.TrimSpace(protocol))
	if proto == "" {
		proto = "auto"
	}
	if !ValidProtocols[proto] {
		return "", fmt.Errorf("invalid protocol: %s", protocol)
	}
	ipv := strings.ToLower(strings.TrimSpace(ipVersion))
	if ipv == "" {
		ipv = "auto"
	}
	if !ValidIPVersions[ipv] {
		return "", fmt.Errorf("invalid ip_version: %s", ipVersion)
	}

	validated := make([]string, 0, len(edges))
	for _, raw := range edges {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		norm, err := ValidateEdgeEndpoint(trimmed)
		if err != nil {
			return "", err
		}
		validated = append(validated, norm)
	}

	return fmt.Sprintf(
		"CF_PROTOCOL=%s\nCF_EDGE_IP_VERSION=%s\nCF_EDGES=%s\n",
		proto,
		ipv,
		strings.Join(validated, ","),
	), nil
}

// ApplyResult summarizes a TunnelManager.Apply operation.
type ApplyResult struct {
	OK         bool                     `json:"ok"`
	RolledBack bool                     `json:"rolled_back"`
	Error      string                   `json:"error,omitempty"`
	Metrics    config.TunnelLiveMetrics `json:"metrics,omitempty"`
	HTTPCode   int                      `json:"http_code,omitempty"`
}

// TunnelManager manages edge.env updates, cloudflared restarts, and automatic anti-lockout rollback.
type TunnelManager struct {
	ConfigDir     string
	EdgeEnvPath   string
	EdgeBakPath   string
	ContainerName string
	MetricsURL    string
	VerifyHost    string
	Controller    runtime.Controller
	MetricsReader func(ctx context.Context, metricsURL string, timeout time.Duration) config.TunnelLiveMetrics
	HTTPProber    func(ctx context.Context, host, eyeballIP string, port int) (bool, int)
	VerifyTimeout time.Duration
	SkipHTTPCheck bool
	SleepFn       func(time.Duration)
}

// NewTunnelManager constructs a TunnelManager with production defaults for omitted callbacks.
func NewTunnelManager(cfgDir string, ctrl runtime.Controller, metricsURL, verifyHost, containerName string) *TunnelManager {
	if strings.TrimSpace(containerName) == "" {
		containerName = "cloudflared"
	}
	if strings.TrimSpace(metricsURL) == "" {
		metricsURL = "http://127.0.0.1:20241/metrics"
	}
	if strings.TrimSpace(verifyHost) == "" {
		verifyHost = "nas.example.com"
	}
	return &TunnelManager{
		ConfigDir:     cfgDir,
		EdgeEnvPath:   filepath.Join(cfgDir, "edge.env"),
		EdgeBakPath:   filepath.Join(cfgDir, "edge.env.bak"),
		ContainerName: containerName,
		MetricsURL:    metricsURL,
		VerifyHost:    verifyHost,
		Controller:    ctrl,
		MetricsReader: scanner.ReadCloudflaredMetrics,
		HTTPProber:    scanner.ProbePublicHTTP,
		VerifyTimeout: 15 * time.Second,
		SleepFn:       time.Sleep,
	}
}

func (m *TunnelManager) readMetrics(ctx context.Context) config.TunnelLiveMetrics {
	if m.MetricsReader != nil {
		return m.MetricsReader(ctx, m.MetricsURL, 3*time.Second)
	}
	return scanner.ReadCloudflaredMetrics(ctx, m.MetricsURL, 3*time.Second)
}

func (m *TunnelManager) probeHTTP(ctx context.Context, host, eyeballIP string, port int) (bool, int) {
	if m.HTTPProber != nil {
		return m.HTTPProber(ctx, host, eyeballIP, port)
	}
	return scanner.ProbePublicHTTP(ctx, host, eyeballIP, port)
}

func (m *TunnelManager) sleep(d time.Duration) {
	if m.SleepFn != nil {
		m.SleepFn(d)
		return
	}
	time.Sleep(d)
}

// Apply writes edge.env, restarts cloudflared, verifies HA connections & public HTTPS, and rolls back on failure.
func (m *TunnelManager) Apply(
	ctx context.Context,
	store *config.StateStore,
	mode string,
	protocol string,
	ipVersion string,
	edges []string,
	reason string,
	actor string,
) ApplyResult {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if !ValidModes[mode] {
		return ApplyResult{OK: false, RolledBack: false, Error: fmt.Sprintf("invalid mode: %s", mode)}
	}
	if strings.TrimSpace(actor) == "" {
		actor = "hub-oracle"
	}

	effectiveEdges := make([]string, 0, len(edges))
	if mode != "cf-default" {
		for _, ep := range edges {
			trimmed := strings.TrimSpace(ep)
			if trimmed == "" {
				continue
			}
			norm, err := ValidateEdgeEndpoint(trimmed)
			if err != nil {
				return ApplyResult{OK: false, RolledBack: false, Error: err.Error()}
			}
			effectiveEdges = append(effectiveEdges, norm)
		}
	}

	newContent, err := RenderEdgeEnv(protocol, ipVersion, effectiveEdges)
	if err != nil {
		return ApplyResult{OK: false, RolledBack: false, Error: err.Error()}
	}

	var prevContent string
	hadPrev := false
	if raw, readErr := os.ReadFile(m.EdgeEnvPath); readErr == nil {
		prevContent = string(raw)
		hadPrev = true
	}

	backupContent := prevContent
	if !hadPrev {
		backupContent, _ = RenderEdgeEnv("auto", "auto", nil)
	}
	if err := netutil.AtomicWriteFile(m.EdgeBakPath, []byte(backupContent), 0600); err != nil {
		return ApplyResult{OK: false, RolledBack: false, Error: fmt.Sprintf("backup edge.env failed: %v", err)}
	}
	if err := netutil.AtomicWriteFile(m.EdgeEnvPath, []byte(newContent), 0600); err != nil {
		return ApplyResult{OK: false, RolledBack: false, Error: fmt.Sprintf("write edge.env failed: %v", err)}
	}

	okRestart, msg := m.Controller.RestartContainer(m.ContainerName, 5)
	if !okRestart {
		m.rollback(ctx, store, hadPrev, prevContent, fmt.Sprintf("restart failed: %s", msg), actor)
		return ApplyResult{
			OK:         false,
			RolledBack: true,
			Error:      fmt.Sprintf("cloudflared 重启失败 (%s)，已自动回滚", msg),
		}
	}

	verifyTimeout := m.VerifyTimeout
	if verifyTimeout <= 0 {
		verifyTimeout = 15 * time.Second
	}
	deadline := time.Now().Add(verifyTimeout)
	var lastMetrics config.TunnelLiveMetrics
	connected := false
	httpOK := false
	httpCode := 0

	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			break
		}
		lastMetrics = m.readMetrics(ctx)
		if lastMetrics.Reachable && lastMetrics.HAConnections >= 2 {
			connected = true
			if m.SkipHTTPCheck {
				httpOK = true
				httpCode = 200
			} else {
				snap := store.Snapshot()
				httpOK, httpCode = m.probeHTTP(ctx, m.VerifyHost, snap.Eyeball.ActiveIP, 443)
			}
			if httpOK {
				m.commit(store, mode, protocol, ipVersion, effectiveEdges, reason, actor, lastMetrics)
				return ApplyResult{
					OK:         true,
					RolledBack: false,
					Metrics:    lastMetrics,
					HTTPCode:   httpCode,
				}
			}
		}
		m.sleep(1 * time.Second)
	}

	var failReason string
	if !connected {
		failReason = fmt.Sprintf("ha_connections=%d (<2) after %ds", lastMetrics.HAConnections, int(verifyTimeout.Seconds()))
	} else {
		failReason = fmt.Sprintf("HTTPS probe failed (code=%d) on %s", httpCode, m.VerifyHost)
	}
	m.rollback(ctx, store, hadPrev, prevContent, failReason, actor)
	return ApplyResult{
		OK:         false,
		RolledBack: true,
		Error:      fmt.Sprintf("切换失败 (%s)，已自动回滚至上一次健康配置", failReason),
		Metrics:    lastMetrics,
	}
}

func (m *TunnelManager) commit(
	store *config.StateStore,
	mode string,
	protocol string,
	ipVersion string,
	effectiveEdges []string,
	reason string,
	actor string,
	lastMetrics config.TunnelLiveMetrics,
) {
	nowTS := time.Now().Unix()
	_, _ = store.Update(func(s *config.State) {
		s.Tunnel.Mode = mode
		s.Tunnel.Protocol = protocol
		s.Tunnel.IPVersion = ipVersion
		s.Tunnel.ActiveEdges = append([]string{}, effectiveEdges...)
		if mode == "manual" {
			s.Tunnel.LockedEdges = append([]string{}, effectiveEdges...)
		} else {
			s.Tunnel.LockedEdges = []string{}
		}
		s.Tunnel.LastSwitchAt = &nowTS
		s.Tunnel.LastError = ""
		s.Tunnel.LiveMetrics = lastMetrics
	})
	edgeDesc := strings.Join(effectiveEdges, ",")
	if edgeDesc == "" {
		edgeDesc = "cloudflared 默认自动发现"
	}
	_ = store.AddHistory("tunnel", "switch", fmt.Sprintf("[%s] proto=%s ip=%s edges=%s (%s)", mode, protocol, ipVersion, edgeDesc, reason), true, actor)
}

func (m *TunnelManager) rollback(ctx context.Context, store *config.StateStore, hadPrev bool, prevContent, reason, actor string) {
	if hadPrev {
		_ = netutil.AtomicWriteFile(m.EdgeEnvPath, []byte(prevContent), 0600)
	} else {
		_ = os.Remove(m.EdgeEnvPath)
	}
	_, _ = m.Controller.RestartContainer(m.ContainerName, 5)
	nowTS := time.Now().Unix()
	_, _ = store.Update(func(s *config.State) {
		s.Tunnel.LastRollbackAt = &nowTS
		s.Tunnel.LastError = reason
	})
	_ = store.AddHistory("tunnel", "rollback", fmt.Sprintf("自动回滚: %s", reason), false, actor)
}
