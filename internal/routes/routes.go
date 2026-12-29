package routes

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"cf-tunnel-kit/internal/config"
	"cf-tunnel-kit/internal/netutil"
	"cf-tunnel-kit/internal/runtime"
	"cf-tunnel-kit/internal/scanner"
	"cf-tunnel-kit/internal/tunnel"
)

// RouteItem is an ingress rule enriched with its protection status.
type RouteItem struct {
	Hostname       string `json:"hostname"`
	Service        string `json:"service"`
	NoTLSVerify    bool   `json:"no_tls_verify"`
	HTTPHostHeader string `json:"http_host_header"`
	Protected      bool   `json:"protected"`
}

// ListRoutesResult is returned by RoutesManager.ListRoutes.
type ListRoutesResult struct {
	OK         bool        `json:"ok"`
	Routes     []RouteItem `json:"routes"`
	Tunnel     string      `json:"tunnel"`
	BaseDomain string      `json:"base_domain"`
}

// PrepareResult holds validated candidate config.yml data before applying changes.
type PrepareResult struct {
	OK              bool             `json:"ok"`
	NeedsConfirm    bool             `json:"needs_confirm,omitempty"`
	Error           string           `json:"error,omitempty"`
	Hostname        string           `json:"hostname,omitempty"`
	Service         string           `json:"service,omitempty"`
	Warning         string           `json:"warning,omitempty"`
	IsNewHostname   bool             `json:"is_new_hostname,omitempty"`
	PrevRaw         string           `json:"-"`
	CandidateYML    string           `json:"-"`
	CandidateParsed tunnel.ConfigYML `json:"-"`
}

// RouteOpResult summarizes UpsertRoute or DeleteRoute execution.
type RouteOpResult struct {
	OK           bool                     `json:"ok"`
	NeedsConfirm bool                     `json:"needs_confirm,omitempty"`
	RolledBack   bool                     `json:"rolled_back,omitempty"`
	Error        string                   `json:"error,omitempty"`
	Hostname     string                   `json:"hostname,omitempty"`
	Service      string                   `json:"service,omitempty"`
	Warning      string                   `json:"warning,omitempty"`
	DNS          string                   `json:"dns,omitempty"`
	Sync         string                   `json:"sync,omitempty"`
	Metrics      config.TunnelLiveMetrics `json:"metrics,omitempty"`
}

// RoutesManagerOptions configures RoutesManager.
type RoutesManagerOptions struct {
	ConfigDir      string
	BaseDomain     string
	TunnelName     string
	CloudflaredBin string
	ContainerName  string
	MetricsURL     string
	ProtectedHosts []string
	AppPort        int
	Controller     runtime.Controller
	MetricsReader  func(ctx context.Context, metricsURL string, timeout time.Duration) config.TunnelLiveMetrics
	Validator      func(ctx context.Context, cloudflaredBin, ymlPath string) (bool, string)
	DNSRouter      func(ctx context.Context, cloudflaredBin, tunnelName, hostname string, overwriteDNS bool) (bool, string)
	RemoteSyncer   func(ctx context.Context, certPath string, parsed tunnel.ConfigYML) (bool, string)
	SleepFn        func(time.Duration)
}

// RoutesManager manages cloudflared config.yml ingress routes with protected-host guard and rollback.
type RoutesManager struct {
	ConfigDir      string
	ConfigPath     string
	BackupPath     string
	CertPath       string
	BaseDomain     string
	TunnelName     string
	CloudflaredBin string
	ContainerName  string
	MetricsURL     string
	AppPort        int
	ProtectedHosts map[string]struct{}
	Controller     runtime.Controller
	MetricsReader  func(ctx context.Context, metricsURL string, timeout time.Duration) config.TunnelLiveMetrics
	Validator      func(ctx context.Context, cloudflaredBin, ymlPath string) (bool, string)
	DNSRouter      func(ctx context.Context, cloudflaredBin, tunnelName, hostname string, overwriteDNS bool) (bool, string)
	RemoteSyncer   func(ctx context.Context, certPath string, parsed tunnel.ConfigYML) (bool, string)
	SleepFn        func(time.Duration)
}

// NewRoutesManager constructs a RoutesManager with production defaults.
func NewRoutesManager(opts RoutesManagerOptions) *RoutesManager {
	bd := strings.Trim(strings.ToLower(strings.TrimSpace(opts.BaseDomain)), ".")
	if bd == "" {
		bd = "example.com"
	}
	tn := strings.TrimSpace(opts.TunnelName)
	if tn == "" {
		tn = "nas-tunnel"
	}
	cfBin := strings.TrimSpace(opts.CloudflaredBin)
	if cfBin == "" {
		cfBin = "/usr/local/bin/cloudflared"
	}
	cName := strings.TrimSpace(opts.ContainerName)
	if cName == "" {
		cName = "cloudflared"
	}
	mURL := strings.TrimSpace(opts.MetricsURL)
	if mURL == "" {
		mURL = "http://127.0.0.1:20241/metrics"
	}
	appPort := opts.AppPort
	if appPort <= 0 {
		appPort = 18099
	}

	prot := make(map[string]struct{})
	if len(opts.ProtectedHosts) > 0 {
		for _, h := range opts.ProtectedHosts {
			hl := strings.ToLower(strings.TrimSpace(h))
			if hl != "" {
				prot[hl] = struct{}{}
			}
		}
	} else {
		prot["cf-opt."+bd] = struct{}{}
		prot["ssh."+bd] = struct{}{}
	}

	m := &RoutesManager{
		ConfigDir:      opts.ConfigDir,
		ConfigPath:     filepath.Join(opts.ConfigDir, "config.yml"),
		BackupPath:     filepath.Join(opts.ConfigDir, "config.yml.bak"),
		CertPath:       filepath.Join(opts.ConfigDir, "cert.pem"),
		BaseDomain:     bd,
		TunnelName:     tn,
		CloudflaredBin: cfBin,
		ContainerName:  cName,
		MetricsURL:     mURL,
		AppPort:        appPort,
		ProtectedHosts: prot,
		Controller:     opts.Controller,
		MetricsReader:  opts.MetricsReader,
		Validator:      opts.Validator,
		DNSRouter:      opts.DNSRouter,
		RemoteSyncer:   opts.RemoteSyncer,
		SleepFn:        opts.SleepFn,
	}
	if m.MetricsReader == nil {
		m.MetricsReader = scanner.ReadCloudflaredMetrics
	}
	if m.Validator == nil {
		m.Validator = tunnel.DefaultValidateYAML
	}
	if m.DNSRouter == nil {
		m.DNSRouter = m.defaultDNSRouteWithCertCheck
	}
	if m.RemoteSyncer == nil {
		m.RemoteSyncer = tunnel.DefaultSyncRemoteConfig
	}
	if m.SleepFn == nil {
		m.SleepFn = time.Sleep
	}
	return m
}

func (m *RoutesManager) defaultDNSRouteWithCertCheck(ctx context.Context, cloudflaredBin, tunnelName, hostname string, overwriteDNS bool) (bool, string) {
	if _, err := os.Stat(m.CertPath); err != nil {
		return false, fmt.Sprintf("未找到 %s，无法自动绑定 DNS", m.CertPath)
	}
	return tunnel.DefaultRouteDNS(ctx, cloudflaredBin, tunnelName, hostname, overwriteDNS)
}

func (m *RoutesManager) readParsed() (tunnel.ConfigYML, string) {
	rawBytes, err := os.ReadFile(m.ConfigPath)
	if err != nil {
		return tunnel.ConfigYML{
			ExtraTop: make([]string, 0),
			Routes:   make([]tunnel.IngressRule, 0),
		}, ""
	}
	raw := string(rawBytes)
	return tunnel.ParseConfigYML(raw), raw
}

// GetHostnames returns all configured ingress hostnames.
func (m *RoutesManager) GetHostnames() []string {
	parsed, _ := m.readParsed()
	out := make([]string, 0, len(parsed.Routes))
	for _, r := range parsed.Routes {
		if r.Hostname != "" {
			out = append(out, r.Hostname)
		}
	}
	return out
}

// GetProtectedHosts computes the set of protected hostnames for the given routes.
func (m *RoutesManager) GetProtectedHosts(routes []tunnel.IngressRule) map[string]struct{} {
	prot := make(map[string]struct{}, len(m.ProtectedHosts)+2)
	for h := range m.ProtectedHosts {
		prot[h] = struct{}{}
	}
	if len(routes) == 0 {
		parsed, _ := m.readParsed()
		routes = parsed.Routes
	}
	portSuffix := fmt.Sprintf(":%d", m.AppPort)
	for _, r := range routes {
		h := strings.ToLower(strings.TrimSpace(r.Hostname))
		svc := strings.ToLower(strings.TrimSpace(r.Service))
		if strings.HasSuffix(svc, portSuffix) &&
			(strings.Contains(svc, "127.0.0.1") || strings.Contains(svc, "localhost") || strings.Contains(svc, "host.docker.internal")) {
			prot[h] = struct{}{}
		} else if h == "cf-opt."+m.BaseDomain || h == "ssh."+m.BaseDomain {
			prot[h] = struct{}{}
		}
	}
	return prot
}

// ListRoutes returns all ingress routes with protected flags.
func (m *RoutesManager) ListRoutes() ListRoutesResult {
	parsed, _ := m.readParsed()
	prot := m.GetProtectedHosts(parsed.Routes)
	items := make([]RouteItem, 0, len(parsed.Routes))
	for _, r := range parsed.Routes {
		_, isProt := prot[r.Hostname]
		items = append(items, RouteItem{
			Hostname:       r.Hostname,
			Service:        r.Service,
			NoTLSVerify:    r.NoTLSVerify,
			HTTPHostHeader: r.HTTPHostHeader,
			Protected:      isProt,
		})
	}
	return ListRoutesResult{
		OK:         true,
		Routes:     items,
		Tunnel:     parsed.Tunnel,
		BaseDomain: m.BaseDomain,
	}
}

func (m *RoutesManager) validateCandidateYAML(ctx context.Context, candidateYML string) (bool, string) {
	tmpFile, err := os.CreateTemp("", "cf_config_validate_*.yml")
	if err != nil {
		return false, fmt.Sprintf("创建临时校验文件失败: %v", err)
	}
	tmpPath := tmpFile.Name()
	_, wErr := tmpFile.WriteString(candidateYML)
	_ = tmpFile.Close()
	defer func() { _ = os.Remove(tmpPath) }()
	if wErr != nil {
		return false, fmt.Sprintf("写入临时校验文件失败: %v", wErr)
	}
	return m.Validator(ctx, m.CloudflaredBin, tmpPath)
}

// PrepareUpsert validates inputs, protected-domain policy, and candidate YAML without mutating config.yml.
func (m *RoutesManager) PrepareUpsert(
	ctx context.Context,
	hostnameRaw string,
	serviceRaw string,
	origHostname string,
	noTLSVerify bool,
	httpHostHeader string,
	confirmProtected bool,
) PrepareResult {
	hostname, warning, err := tunnel.NormalizeHostname(hostnameRaw, m.BaseDomain)
	if err != nil {
		return PrepareResult{OK: false, Error: err.Error()}
	}
	service, err := tunnel.ValidateServiceURL(serviceRaw)
	if err != nil {
		return PrepareResult{OK: false, Error: err.Error()}
	}
	hostHdr := strings.TrimSpace(httpHostHeader)
	if hostHdr != "" && !tunnel.ValidHTTPHostHeader(hostHdr) {
		return PrepareResult{OK: false, Error: fmt.Sprintf("非法 httpHostHeader: %s", hostHdr)}
	}

	parsed, prevRaw := m.readParsed()
	prot := m.GetProtectedHosts(parsed.Routes)
	orig := strings.ToLower(strings.TrimSpace(origHostname))
	_, origProt := prot[orig]
	_, targetProt := prot[hostname]
	if (origProt || targetProt) && !confirmProtected {
		return PrepareResult{
			OK:           false,
			NeedsConfirm: true,
			Error:        fmt.Sprintf("%s 为核心管理/SSH 保护路由，修改前请勾选二次确认", hostname),
		}
	}

	routes := append([]tunnel.IngressRule{}, parsed.Routes...)
	existingIdx := -1
	if orig != "" {
		for i, r := range routes {
			if r.Hostname == orig {
				existingIdx = i
				break
			}
		}
		if existingIdx == -1 {
			return PrepareResult{OK: false, Error: fmt.Sprintf("未找到原路由: %s", orig)}
		}
		for i, r := range routes {
			if i != existingIdx && r.Hostname == hostname {
				return PrepareResult{OK: false, Error: fmt.Sprintf("目标域名 %s 已存在，请勿重复绑定", hostname)}
			}
		}
	} else {
		for i, r := range routes {
			if r.Hostname == hostname {
				existingIdx = i
				break
			}
		}
	}

	newEntry := tunnel.IngressRule{
		Hostname:       hostname,
		Service:        service,
		NoTLSVerify:    noTLSVerify,
		HTTPHostHeader: hostHdr,
	}
	isNewHostname := existingIdx == -1 || (orig != "" && orig != hostname)
	if existingIdx != -1 {
		routes[existingIdx] = newEntry
	} else {
		routes = append(routes, newEntry)
	}
	parsed.Routes = routes
	candidateYML := tunnel.RenderConfigYML(parsed)

	valOK, valMsg := m.validateCandidateYAML(ctx, candidateYML)
	if !valOK {
		return PrepareResult{OK: false, Error: fmt.Sprintf("config.yml 语法校验失败: %s", valMsg)}
	}

	return PrepareResult{
		OK:              true,
		Hostname:        hostname,
		Service:         service,
		Warning:         warning,
		IsNewHostname:   isNewHostname,
		PrevRaw:         prevRaw,
		CandidateYML:    candidateYML,
		CandidateParsed: parsed,
	}
}

// PrecheckUpsert runs synchronous preflight checks for async route upsert endpoints.
func (m *RoutesManager) PrecheckUpsert(
	ctx context.Context,
	hostnameRaw, serviceRaw, origHostname string,
	noTLSVerify bool,
	httpHostHeader string,
	confirmProtected bool,
) PrepareResult {
	return m.PrepareUpsert(ctx, hostnameRaw, serviceRaw, origHostname, noTLSVerify, httpHostHeader, confirmProtected)
}

// UpsertRoute adds or updates an ingress route, optionally binds DNS, syncs remote config, restarts cloudflared, and rolls back on failure.
func (m *RoutesManager) UpsertRoute(
	ctx context.Context,
	store *config.StateStore,
	hostnameRaw string,
	serviceRaw string,
	origHostname string,
	noTLSVerify bool,
	httpHostHeader string,
	confirmProtected bool,
	bindDNS bool,
	overwriteDNS bool,
	syncRemote bool,
	verifyTimeout time.Duration,
	actor string,
) RouteOpResult {
	prep := m.PrepareUpsert(ctx, hostnameRaw, serviceRaw, origHostname, noTLSVerify, httpHostHeader, confirmProtected)
	if !prep.OK {
		return RouteOpResult{
			OK:           false,
			NeedsConfirm: prep.NeedsConfirm,
			Error:        prep.Error,
		}
	}

	dnsMsg := "skipped"
	if bindDNS && (prep.IsNewHostname || overwriteDNS) {
		dnsOK, dMsg := m.DNSRouter(ctx, m.CloudflaredBin, m.TunnelName, prep.Hostname, overwriteDNS)
		dnsMsg = dMsg
		if !dnsOK && !strings.Contains(strings.ToLower(dMsg), "already exists") {
			return RouteOpResult{
				OK:    false,
				Error: fmt.Sprintf("DNS 绑定失败: %s", dMsg),
			}
		}
	}

	hint := ""
	if !dnsOKHintNeeded(bindDNS, dnsMsg) {
		hint = fmt.Sprintf(" (DNS: %s)", truncateStr(dnsMsg, 60))
	} else if !bindDNS {
		hint = " (仅本地配置)"
	}
	res := m.applyWithRollback(
		ctx,
		store,
		prep.PrevRaw,
		prep.CandidateYML,
		prep.CandidateParsed,
		"upsert",
		fmt.Sprintf("%s -> %s%s", prep.Hostname, prep.Service, hint),
		syncRemote,
		verifyTimeout,
		actor,
	)
	if !res.OK {
		return res
	}
	res.Hostname = prep.Hostname
	res.Service = prep.Service
	res.Warning = prep.Warning
	res.DNS = dnsMsg
	return res
}

func dnsOKHintNeeded(bindDNS bool, dnsMsg string) bool {
	return !bindDNS || dnsMsg == "" || dnsMsg == "skipped"
}

func truncateStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}

// PrepareDelete validates route deletion against protected-domain policy and produces candidate config.yml.
func (m *RoutesManager) PrepareDelete(ctx context.Context, hostnameRaw string, confirmProtected bool) PrepareResult {
	hostname := strings.ToLower(strings.TrimSpace(hostnameRaw))
	parsed, prevRaw := m.readParsed()
	prot := m.GetProtectedHosts(parsed.Routes)
	if _, isProt := prot[hostname]; isProt && !confirmProtected {
		return PrepareResult{
			OK:           false,
			NeedsConfirm: true,
			Error:        fmt.Sprintf("%s 为核心保护路由，删除会导致面板或 SSH 失联！请先二次确认", hostname),
		}
	}

	newRoutes := make([]tunnel.IngressRule, 0, len(parsed.Routes))
	found := false
	for _, r := range parsed.Routes {
		if r.Hostname == hostname {
			found = true
			continue
		}
		newRoutes = append(newRoutes, r)
	}
	if !found {
		return PrepareResult{OK: false, Error: fmt.Sprintf("未找到路由: %s", hostname)}
	}

	parsed.Routes = newRoutes
	candidateYML := tunnel.RenderConfigYML(parsed)
	valOK, valMsg := m.validateCandidateYAML(ctx, candidateYML)
	if !valOK {
		return PrepareResult{OK: false, Error: fmt.Sprintf("config.yml 校验失败: %s", valMsg)}
	}

	return PrepareResult{
		OK:              true,
		Hostname:        hostname,
		PrevRaw:         prevRaw,
		CandidateYML:    candidateYML,
		CandidateParsed: parsed,
	}
}

// PrecheckDelete runs synchronous preflight checks for async route delete endpoints.
func (m *RoutesManager) PrecheckDelete(ctx context.Context, hostnameRaw string, confirmProtected bool) PrepareResult {
	return m.PrepareDelete(ctx, hostnameRaw, confirmProtected)
}

// DeleteRoute deletes an ingress route, syncs remote config, restarts cloudflared, and rolls back on failure.
func (m *RoutesManager) DeleteRoute(
	ctx context.Context,
	store *config.StateStore,
	hostnameRaw string,
	confirmProtected bool,
	syncRemote bool,
	verifyTimeout time.Duration,
	actor string,
) RouteOpResult {
	prep := m.PrepareDelete(ctx, hostnameRaw, confirmProtected)
	if !prep.OK {
		return RouteOpResult{
			OK:           false,
			NeedsConfirm: prep.NeedsConfirm,
			Error:        prep.Error,
		}
	}

	res := m.applyWithRollback(
		ctx,
		store,
		prep.PrevRaw,
		prep.CandidateYML,
		prep.CandidateParsed,
		"delete",
		fmt.Sprintf("删除 %s (公共 DNS 记录保留)", prep.Hostname),
		syncRemote,
		verifyTimeout,
		actor,
	)
	if res.OK {
		res.Hostname = prep.Hostname
	}
	return res
}

func (m *RoutesManager) applyWithRollback(
	ctx context.Context,
	store *config.StateStore,
	prevRaw string,
	newRaw string,
	newParsed tunnel.ConfigYML,
	action string,
	detail string,
	syncRemote bool,
	verifyTimeout time.Duration,
	actor string,
) RouteOpResult {
	if strings.TrimSpace(actor) == "" {
		actor = "hub-oracle"
	}
	if verifyTimeout <= 0 {
		verifyTimeout = 15 * time.Second
	}

	if err := netutil.AtomicWriteFile(m.BackupPath, []byte(prevRaw), 0600); err != nil {
		return RouteOpResult{OK: false, Error: fmt.Sprintf("备份 config.yml 失败: %v", err)}
	}
	if err := netutil.AtomicWriteFile(m.ConfigPath, []byte(newRaw), 0600); err != nil {
		return RouteOpResult{OK: false, Error: fmt.Sprintf("写入 config.yml 失败: %v", err)}
	}

	syncMsg := "skipped"
	if syncRemote {
		syncOK, sMsg := m.RemoteSyncer(ctx, m.CertPath, newParsed)
		syncMsg = sMsg
		if !syncOK {
			_ = netutil.AtomicWriteFile(m.ConfigPath, []byte(prevRaw), 0600)
			if store != nil {
				_ = store.AddHistory("routes", "rollback", fmt.Sprintf("%s 云端同步失败(%s)，已还原 config.yml", action, sMsg), false, actor)
			}
			return RouteOpResult{OK: false, RolledBack: true, Error: sMsg}
		}
	}

	okRestart, msg := m.Controller.RestartContainer(m.ContainerName, 5)
	if !okRestart {
		_ = netutil.AtomicWriteFile(m.ConfigPath, []byte(prevRaw), 0600)
		if syncRemote {
			_, _ = m.RemoteSyncer(ctx, m.CertPath, tunnel.ParseConfigYML(prevRaw))
		}
		if store != nil {
			_ = store.AddHistory("routes", "rollback", fmt.Sprintf("%s 重启失败(%s)，已还原 config.yml", action, msg), false, actor)
		}
		return RouteOpResult{OK: false, RolledBack: true, Error: msg}
	}

	deadline := time.Now().Add(verifyTimeout)
	var lastMetrics config.TunnelLiveMetrics
	connected := false
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			break
		}
		lastMetrics = m.MetricsReader(ctx, m.MetricsURL, 3*time.Second)
		if lastMetrics.Reachable && lastMetrics.HAConnections >= 2 {
			connected = true
			break
		}
		m.SleepFn(1 * time.Second)
	}

	if !connected {
		_ = netutil.AtomicWriteFile(m.ConfigPath, []byte(prevRaw), 0600)
		if syncRemote {
			_, _ = m.RemoteSyncer(ctx, m.CertPath, tunnel.ParseConfigYML(prevRaw))
		}
		_, _ = m.Controller.RestartContainer(m.ContainerName, 5)
		if store != nil {
			_ = store.AddHistory("routes", "rollback", fmt.Sprintf("%s 后 cloudflared 失联(ha=%d)，已自动回滚", action, lastMetrics.HAConnections), false, actor)
		}
		return RouteOpResult{
			OK:         false,
			RolledBack: true,
			Error:      "config.yml 更新后 cloudflared 失联，已自动回滚",
			Metrics:    lastMetrics,
		}
	}

	if store != nil {
		_ = store.AddHistory("routes", action, detail, true, actor)
	}
	return RouteOpResult{
		OK:      true,
		Sync:    syncMsg,
		Metrics: lastMetrics,
	}
}
