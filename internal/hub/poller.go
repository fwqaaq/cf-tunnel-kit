package hub

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"

	"cf-tunnel-kit/internal/config"
)

type cacheEntry struct {
	Online              bool
	HTTPStatus          int
	Error               string
	MgmtRTTMS           *float64
	LastPollAt          *int64
	LastPollMono        float64
	HasPolled           bool
	LastSeenAt          *int64
	LastHeartbeatAt     *int64
	LastHeartbeatMono   *float64
	HeartbeatSentAt     *int64
	ConsecutiveFailures int
	Status              map[string]any
}

// OverviewSummary represents a node summary card in /api/hub/overview.
type OverviewSummary struct {
	HAConnections    *int     `json:"ha_connections"`
	TunnelRTTMS      *float64 `json:"tunnel_rtt_ms"`
	ProtocolDetected string   `json:"protocol_detected"`
	TunnelMode       string   `json:"tunnel_mode"`
	TunnelScanning   bool     `json:"tunnel_scanning"`
	EyeballIP        string   `json:"eyeball_ip"`
	EyeballColo      string   `json:"eyeball_colo"`
	EyeballSpeedMbps *float64 `json:"eyeball_speed_mbps"`
	EyeballTTFBMS    *float64 `json:"eyeball_ttfb_ms"`
	EyeballMode      string   `json:"eyeball_mode"`
	EyeballScanning  bool     `json:"eyeball_scanning"`
	Scanning         bool     `json:"scanning"`
	RoutesCount      int      `json:"routes_count"`
	Platform         string   `json:"platform"`
	Runtime          string   `json:"runtime"`
	DesktopMode      bool     `json:"desktop_mode"`
	BaseDomain       string   `json:"base_domain"`
	TunnelName       string   `json:"tunnel_name"`
}

// OverviewNode represents one node entry in /api/hub/overview.
type OverviewNode struct {
	ID               string          `json:"id"`
	Name             string          `json:"name"`
	Mode             string          `json:"mode"`
	PublicURL        string          `json:"public_url"`
	Platform         string          `json:"platform"`
	CFAccessClientID string          `json:"cf_access_client_id"`
	Enabled          bool            `json:"enabled"`
	ManagementHosts  []string        `json:"management_hosts"`
	HasSecret        bool            `json:"has_secret"`
	HasCFAccess      bool            `json:"has_cf_access"`
	Online           bool            `json:"online"`
	ProcessOnline    bool            `json:"process_online"`
	HeartbeatFresh   bool            `json:"heartbeat_fresh"`
	Health           string          `json:"health"`
	MgmtRTTMS        *float64        `json:"mgmt_rtt_ms"`
	LastSeenAt       *int64          `json:"last_seen_at"`
	LastPollAt       *int64          `json:"last_poll_at"`
	LastHeartbeatAt  *int64          `json:"last_heartbeat_at"`
	HeartbeatSentAt  *int64          `json:"heartbeat_sent_at"`
	AppVersion       *string         `json:"app_version"`
	APIVersion       *int            `json:"api_version"`
	VersionOK        bool            `json:"version_ok"`
	Error            string          `json:"error"`
	Summary          OverviewSummary `json:"summary"`
}

// OverviewCounts summarizes node counts by health status.
type OverviewCounts struct {
	Total      int `json:"total"`
	Online     int `json:"online"`
	Healthy    int `json:"healthy"`
	Degraded   int `json:"degraded"`
	TunnelDown int `json:"tunnel_down"`
	Offline    int `json:"offline"`
}

// OverviewResponse is the DTO for /api/hub/overview.
type OverviewResponse struct {
	OK          bool           `json:"ok"`
	GeneratedAt int64          `json:"generated_at"`
	Counts      OverviewCounts `json:"counts"`
	Nodes       []OverviewNode `json:"nodes"`
}

// HubPoller polls managed nodes on a 10s/30s cadence and tracks agent heartbeats.
type HubPoller struct {
	registry           *NodeRegistry
	proxy              *HubProxyClient
	localDispatch      LocalDispatchFn
	localBaseDomain    string
	pollIntervalSec    float64
	offlineIntervalSec float64
	maxWorkers         int
	heartbeatTTLSec    float64

	bootTime  time.Time
	nowMonoFn func() float64
	nowTSFn   func() int64

	mu      sync.RWMutex
	cache   map[string]*cacheEntry
	stopMu  sync.Mutex
	stopCh  chan struct{}
	doneCh  chan struct{}
	running bool
}

// PollerOptions configures HubPoller.
type PollerOptions struct {
	Registry           *NodeRegistry
	Proxy              *HubProxyClient
	LocalDispatch      LocalDispatchFn
	LocalBaseDomain    string
	PollIntervalSec    float64
	OfflineIntervalSec float64
	MaxWorkers         int
	HeartbeatTTLSec    float64
	NowMonoFn          func() float64
	NowTSFn            func() int64
}

// NewHubPoller constructs a HubPoller with production defaults.
func NewHubPoller(opts PollerOptions) *HubPoller {
	pollSec := opts.PollIntervalSec
	if pollSec <= 0 {
		pollSec = 10.0
	}
	offSec := opts.OfflineIntervalSec
	if offSec <= 0 {
		offSec = 30.0
	}
	workers := opts.MaxWorkers
	if workers < 1 {
		workers = 8
	}
	hbTTL := opts.HeartbeatTTLSec
	if hbTTL < 1 {
		hbTTL = 90.0
	}
	boot := time.Now()
	p := &HubPoller{
		registry:           opts.Registry,
		proxy:              opts.Proxy,
		localDispatch:      opts.LocalDispatch,
		localBaseDomain:    strings.TrimSpace(strings.ToLower(opts.LocalBaseDomain)),
		pollIntervalSec:    pollSec,
		offlineIntervalSec: offSec,
		maxWorkers:         workers,
		heartbeatTTLSec:    hbTTL,
		bootTime:           boot,
		nowMonoFn:          opts.NowMonoFn,
		nowTSFn:            opts.NowTSFn,
		cache:              make(map[string]*cacheEntry),
	}
	if p.nowMonoFn == nil {
		p.nowMonoFn = func() float64 {
			return time.Since(boot).Seconds()
		}
	}
	if p.nowTSFn == nil {
		p.nowTSFn = func() int64 {
			return time.Now().Unix()
		}
	}
	return p
}

// SetLocalDispatch updates the in-process dispatcher for local-mode nodes.
func (p *HubPoller) SetLocalDispatch(fn LocalDispatchFn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.localDispatch = fn
}

// IsRunning reports whether the background poll loop is active.
func (p *HubPoller) IsRunning() bool {
	p.stopMu.Lock()
	defer p.stopMu.Unlock()
	return p.running
}

// Start launches the background polling goroutine if not already running.
func (p *HubPoller) Start() {
	p.stopMu.Lock()
	defer p.stopMu.Unlock()
	if p.running {
		return
	}
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	p.stopCh = stopCh
	p.doneCh = doneCh
	p.running = true
	go p.loop(stopCh, doneCh)
}

// Stop stops the background polling goroutine and waits for exit.
func (p *HubPoller) Stop(timeout time.Duration) {
	p.stopMu.Lock()
	if !p.running {
		p.stopMu.Unlock()
		return
	}
	stopCh := p.stopCh
	doneCh := p.doneCh
	p.stopCh = nil
	p.doneCh = nil
	p.running = false
	close(stopCh)
	p.stopMu.Unlock()

	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	select {
	case <-doneCh:
	case <-time.After(timeout):
	}
}

func (p *HubPoller) loop(stopCh <-chan struct{}, doneCh chan struct{}) {
	defer close(doneCh)
	waitSec := math.Min(1.0, p.pollIntervalSec)
	waitDur := time.Duration(waitSec * float64(time.Second))
	if waitDur <= 0 {
		waitDur = 100 * time.Millisecond
	}
	for {
		p.PollOnce(false)
		select {
		case <-stopCh:
			return
		case <-time.After(waitDur):
		}
	}
}

func cloneMap(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	raw, err := json.Marshal(src)
	if err != nil {
		return nil
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil
	}
	return out
}

func cloneCacheEntry(c *cacheEntry) *cacheEntry {
	if c == nil {
		return nil
	}
	cp := *c
	if c.MgmtRTTMS != nil {
		v := *c.MgmtRTTMS
		cp.MgmtRTTMS = &v
	}
	if c.LastPollAt != nil {
		v := *c.LastPollAt
		cp.LastPollAt = &v
	}
	if c.LastSeenAt != nil {
		v := *c.LastSeenAt
		cp.LastSeenAt = &v
	}
	if c.LastHeartbeatAt != nil {
		v := *c.LastHeartbeatAt
		cp.LastHeartbeatAt = &v
	}
	if c.LastHeartbeatMono != nil {
		v := *c.LastHeartbeatMono
		cp.LastHeartbeatMono = &v
	}
	if c.HeartbeatSentAt != nil {
		v := *c.HeartbeatSentAt
		cp.HeartbeatSentAt = &v
	}
	if c.Status != nil {
		cp.Status = cloneMap(c.Status)
	}
	return &cp
}

func (p *HubPoller) pollNode(node config.NodeConfig) *cacheEntry {
	t0 := p.nowMonoFn()
	nowTS := p.nowTSFn()

	var statusCode int
	var respBytes []byte

	if node.Mode == "local" {
		p.mu.RLock()
		ld := p.localDispatch
		p.mu.RUnlock()
		if ld == nil {
			statusCode = 500
			respBytes = jsonBytes(map[string]any{"ok": false, "error": "local_dispatch not configured"})
		} else {
			statusCode, _, respBytes = ld("GET", "/api/status", nil, "hub-poller")
		}
	} else {
		statusCode, _, respBytes = p.proxy.Forward(context.Background(), node, "GET", "/api/status", "", nil, "hub", 5*time.Second)
	}

	elapsedMS := math.Round((p.nowMonoFn()-t0)*1000.0*100.0) / 100.0
	if elapsedMS < 0 {
		elapsedMS = 0
	}
	parsed := tryParseJSON(respBytes)

	p.mu.Lock()
	defer p.mu.Unlock()
	prev := p.cache[node.ID]
	var prevLastSeen *int64
	var prevFailures int
	var prevHBAt *int64
	var prevHBMono *float64
	var prevHBSent *int64
	var prevStatus map[string]any
	if prev != nil {
		prevLastSeen = prev.LastSeenAt
		prevFailures = prev.ConsecutiveFailures
		prevHBAt = prev.LastHeartbeatAt
		prevHBMono = prev.LastHeartbeatMono
		prevHBSent = prev.HeartbeatSentAt
		prevStatus = prev.Status
	}

	pollTS := nowTS
	var entry *cacheEntry
	if statusCode == 200 && parsed != nil && asBool(parsed["ok"], false) {
		if _, hasState := parsed["state"]; hasState {
			seenTS := nowTS
			rtt := elapsedMS
			entry = &cacheEntry{
				Online:              true,
				HTTPStatus:          200,
				Error:               "",
				MgmtRTTMS:           &rtt,
				LastPollAt:          &pollTS,
				LastPollMono:        t0,
				HasPolled:           true,
				LastSeenAt:          &seenTS,
				LastHeartbeatAt:     prevHBAt,
				LastHeartbeatMono:   prevHBMono,
				HeartbeatSentAt:     prevHBSent,
				ConsecutiveFailures: 0,
				Status:              parsed,
			}
			p.cache[node.ID] = entry
			return cloneCacheEntry(entry)
		}
	}

	errCode := ""
	if parsed != nil {
		errCode = asString(parsed["error"])
	} else if statusCode != 0 {
		errCode = fmt.Sprintf("http_%d", statusCode)
	} else {
		errCode = "poll_failed"
	}
	if errCode == "" {
		errCode = fmt.Sprintf("http_%d", statusCode)
	}
	var mgmtRTT *float64
	if statusCode == 401 || statusCode == 403 {
		rtt := elapsedMS
		mgmtRTT = &rtt
	}
	entry = &cacheEntry{
		Online:              false,
		HTTPStatus:          statusCode,
		Error:               errCode,
		MgmtRTTMS:           mgmtRTT,
		LastPollAt:          &pollTS,
		LastPollMono:        t0,
		HasPolled:           true,
		LastSeenAt:          prevLastSeen,
		LastHeartbeatAt:     prevHBAt,
		LastHeartbeatMono:   prevHBMono,
		HeartbeatSentAt:     prevHBSent,
		ConsecutiveFailures: prevFailures + 1,
		Status:              prevStatus,
	}
	p.cache[node.ID] = entry
	return cloneCacheEntry(entry)
}

// RecordHeartbeat updates the cached health/status snapshot from a node's signed heartbeat.
func (p *HubPoller) RecordHeartbeat(nodeID string, payload map[string]any, nowTS *int64, nowMono *float64) map[string]any {
	ts := p.nowTSFn()
	if nowTS != nil {
		ts = *nowTS
	}
	mono := p.nowMonoFn()
	if nowMono != nil {
		mono = *nowMono
	}

	var managedHosts []any
	if mh, ok := payload["managed_hosts"].([]any); ok {
		managedHosts = mh
	} else {
		managedHosts = make([]any, 0)
	}
	var stateMap map[string]any
	if st, ok := payload["state"].(map[string]any); ok && st != nil {
		stateMap = cloneMap(st)
	} else {
		stateMap = make(map[string]any)
	}

	hbStatus := map[string]any{
		"ok":            true,
		"app_version":   payload["app_version"],
		"api_version":   payload["api_version"],
		"managed_hosts": managedHosts,
		"base_domain":   asString(payload["base_domain"]),
		"tunnel_name":   asString(payload["tunnel_name"]),
		"verify_host":   asString(payload["verify_host"]),
		"lan_ip":        asString(payload["lan_ip"]),
		"dns_port":      payload["dns_port"],
		"runtime":       asString(payload["runtime"]),
		"platform":      asString(payload["platform"]),
		"desktop_mode":  asBool(payload["desktop_mode"], false),
		"state":         stateMap,
	}

	var sentAtPtr *int64
	if rawSent, has := payload["sent_at"]; has && rawSent != nil {
		if sv, ok := toInt64Val(rawSent); ok {
			sentAtPtr = &sv
		}
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	prev := cloneCacheEntry(p.cache[nodeID])
	prevOnline := prev != nil && prev.Online
	httpStatus := 0
	if prevOnline {
		httpStatus = 200
	}
	if prev != nil && prev.HTTPStatus != 0 {
		httpStatus = prev.HTTPStatus
	}
	var prevErr string
	var prevRTT *float64
	var prevPollAt *int64
	var prevPollMono float64
	var prevHasPolled bool
	var prevFailures int
	var prevStatus map[string]any
	if prev != nil {
		prevErr = prev.Error
		prevRTT = prev.MgmtRTTMS
		prevPollAt = prev.LastPollAt
		prevPollMono = prev.LastPollMono
		prevHasPolled = prev.HasPolled
		prevFailures = prev.ConsecutiveFailures
		prevStatus = prev.Status
	}

	chosenStatus := hbStatus
	if prevOnline && len(stateMap) == 0 && prevStatus != nil {
		chosenStatus = prevStatus
	}

	seenTS := ts
	hbTS := ts
	hbMono := mono
	p.cache[nodeID] = &cacheEntry{
		Online:              prevOnline,
		HTTPStatus:          httpStatus,
		Error:               prevErr,
		MgmtRTTMS:           prevRTT,
		LastPollAt:          prevPollAt,
		LastPollMono:        prevPollMono,
		HasPolled:           prevHasPolled,
		LastSeenAt:          &seenTS,
		LastHeartbeatAt:     &hbTS,
		LastHeartbeatMono:   &hbMono,
		HeartbeatSentAt:     sentAtPtr,
		ConsecutiveFailures: prevFailures,
		Status:              chosenStatus,
	}

	var sentOut any
	if sentAtPtr != nil {
		sentOut = *sentAtPtr
	}
	return map[string]any{
		"node_id":           nodeID,
		"received_at":       ts,
		"heartbeat_sent_at": sentOut,
	}
}

func (p *HubPoller) isHeartbeatFresh(cached *cacheEntry, nowMono float64, nowTS int64) bool {
	if cached == nil || cached.LastHeartbeatAt == nil {
		return false
	}
	if cached.LastHeartbeatMono != nil {
		return (nowMono - *cached.LastHeartbeatMono) <= p.heartbeatTTLSec
	}
	return float64(nowTS-*cached.LastHeartbeatAt) <= p.heartbeatTTLSec
}

// PollOnce polls due enabled nodes concurrently. If force is true, all enabled nodes are polled.
func (p *HubPoller) PollOnce(force bool) {
	nodes := p.registry.ListNodes()
	activeIDs := make(map[string]struct{}, len(nodes))
	for _, n := range nodes {
		activeIDs[n.ID] = struct{}{}
	}
	nowMono := p.nowMonoFn()

	p.mu.Lock()
	for k := range p.cache {
		if _, ok := activeIDs[k]; !ok {
			delete(p.cache, k)
		}
	}
	due := make([]config.NodeConfig, 0, len(nodes))
	for _, n := range nodes {
		if !n.Enabled {
			continue
		}
		if force {
			due = append(due, n)
			continue
		}
		cached := p.cache[n.ID]
		if cached == nil || !cached.HasPolled {
			due = append(due, n)
			continue
		}
		elapsed := nowMono - cached.LastPollMono
		interval := p.pollIntervalSec
		if cached.ConsecutiveFailures > 0 {
			interval = p.offlineIntervalSec
		}
		if elapsed >= interval {
			due = append(due, n)
		}
	}
	p.mu.Unlock()

	if len(due) == 0 {
		return
	}
	workers := p.maxWorkers
	if len(due) < workers {
		workers = len(due)
	}
	ch := make(chan config.NodeConfig, len(due))
	for _, n := range due {
		ch <- n
	}
	close(ch)

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := range ch {
				p.pollNode(n)
			}
		}()
	}
	wg.Wait()
}

// ProbeNode immediately polls a single registered node.
func (p *HubPoller) ProbeNode(nodeID string) bool {
	node, ok := p.registry.GetNode(nodeID)
	if !ok {
		return false
	}
	p.pollNode(node)
	return true
}

// RemoveCached removes any cached poll/heartbeat data for nodeID.
func (p *HubPoller) RemoveCached(nodeID string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.cache, nodeID)
}

// GetNodeBaseDomain returns the node's cached base_domain (or localBaseDomain for local nodes).
func (p *HubPoller) GetNodeBaseDomain(nodeID string) string {
	p.mu.RLock()
	cached := p.cache[nodeID]
	if cached != nil && cached.Status != nil {
		if bd := strings.TrimRight(strings.ToLower(strings.TrimSpace(asString(cached.Status["base_domain"]))), "."); bd != "" {
			p.mu.RUnlock()
			return bd
		}
	}
	p.mu.RUnlock()

	if node, ok := p.registry.GetNode(nodeID); ok && node.Mode == "local" {
		return p.localBaseDomain
	}
	return ""
}

// IsNodeOnline returns (online, lastPollAt) for nodeID.
func (p *HubPoller) IsNodeOnline(nodeID string) (bool, int64) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	cached := p.cache[nodeID]
	if cached == nil {
		return false, 0
	}
	var lastPoll int64
	if cached.LastPollAt != nil {
		lastPoll = *cached.LastPollAt
	}
	return cached.Online, lastPoll
}

func deriveHealth(node config.NodeConfig, cached *cacheEntry, heartbeatFresh bool) string {
	if !node.Enabled {
		return "offline"
	}
	if cached == nil || (cached.LastPollAt == nil && cached.LastHeartbeatAt == nil) {
		return "offline"
	}
	if !cached.Online {
		if cached.HTTPStatus == 401 && cached.Error == "clock_skew" {
			return "clock_skew"
		}
		if cached.HTTPStatus == 401 {
			return "auth_error"
		}
		if heartbeatFresh {
			return "tunnel_down"
		}
		return "offline"
	}

	status := cached.Status
	state, _ := status["state"].(map[string]any)
	tunnel, _ := state["tunnel"].(map[string]any)
	live, _ := tunnel["live_metrics"].(map[string]any)
	settings, _ := state["settings"].(map[string]any)

	degradedRTT := 280.0
	if settings != nil {
		if v, ok := toFloatVal(settings["tunnel_degraded_rtt_ms"]); ok && v > 0 {
			degradedRTT = v
		}
	}

	reachable := true
	if live != nil {
		if r, has := live["reachable"]; has && r != nil {
			reachable = asBool(r, true)
		}
	}
	haVal, hasHA := toIntVal(mapVal(live, "ha_connections"))
	avgRTT, hasAvg := toFloatVal(mapVal(live, "avg_smoothed_rtt_ms"))

	if !reachable || (hasHA && haVal == 0) {
		return "tunnel_down"
	}
	if (hasHA && haVal < 2) || (hasAvg && avgRTT > degradedRTT) {
		return "degraded"
	}
	return "healthy"
}

// GetOverview computes the fleet overview DTO across all registered nodes.
func (p *HubPoller) GetOverview() OverviewResponse {
	nodes := p.registry.ListNodes()

	p.mu.RLock()
	cacheSnap := make(map[string]*cacheEntry, len(p.cache))
	for k, v := range p.cache {
		cacheSnap[k] = cloneCacheEntry(v)
	}
	p.mu.RUnlock()

	nowMono := p.nowMonoFn()
	nowTS := p.nowTSFn()

	items := make([]OverviewNode, 0, len(nodes))
	var onlineCnt, healthyCnt, degradedCnt, tunnelDownCnt, offlineCnt int

	for _, node := range nodes {
		cached := cacheSnap[node.ID]
		online := cached != nil && cached.Online
		hbFresh := node.Enabled && p.isHeartbeatFresh(cached, nowMono, nowTS)
		processOnline := online || hbFresh
		health := deriveHealth(node, cached, hbFresh)

		if online {
			onlineCnt++
		} else if !hbFresh {
			offlineCnt++
		}
		switch health {
		case "healthy":
			healthyCnt++
		case "degraded":
			degradedCnt++
		case "tunnel_down":
			tunnelDownCnt++
		}

		var status map[string]any
		if cached != nil {
			status = cached.Status
		}
		state, _ := status["state"].(map[string]any)
		tunnel, _ := state["tunnel"].(map[string]any)
		eyeball, _ := state["eyeball"].(map[string]any)
		live, _ := tunnel["live_metrics"].(map[string]any)

		var appVerPtr *string
		if v, ok := status["app_version"]; ok && v != nil {
			s := asString(v)
			appVerPtr = &s
		}
		var apiVerPtr *int
		if v, ok := status["api_version"]; ok && v != nil {
			if iv, ok := toIntVal(v); ok {
				apiVerPtr = &iv
			}
		}
		versionOK := processOnline && apiVerPtr != nil && *apiVerPtr == config.APIVersion

		var haPtr *int
		if iv, ok := toIntVal(mapVal(live, "ha_connections")); ok {
			haPtr = &iv
		}
		var tunnelRTTPtr *float64
		if fv, ok := toFloatVal(mapVal(live, "avg_smoothed_rtt_ms")); ok {
			tunnelRTTPtr = &fv
		}
		protoDet := asString(mapVal(live, "protocol_detected"))
		if protoDet == "" {
			protoDet = asString(mapVal(tunnel, "protocol"))
		}
		var ebSpeedPtr *float64
		if fv, ok := toFloatVal(mapVal(eyeball, "active_speed_mbps")); ok {
			ebSpeedPtr = &fv
		}
		var ebTTFBPtr *float64
		if fv, ok := toFloatVal(mapVal(eyeball, "active_ttfb_ms")); ok {
			ebTTFBPtr = &fv
		}
		tunnelScanning := asBool(mapVal(tunnel, "scanning"), false)
		eyeballScanning := asBool(mapVal(eyeball, "scanning"), false)
		routesCount := 0
		if mh, ok := status["managed_hosts"].([]any); ok {
			routesCount = len(mh)
		}
		plat := node.Platform
		if plat == "" {
			plat = asString(status["platform"])
		}

		summary := OverviewSummary{
			HAConnections:    haPtr,
			TunnelRTTMS:      tunnelRTTPtr,
			ProtocolDetected: protoDet,
			TunnelMode:       asString(mapVal(tunnel, "mode")),
			TunnelScanning:   tunnelScanning,
			EyeballIP:        asString(mapVal(eyeball, "active_ip")),
			EyeballColo:      asString(mapVal(eyeball, "active_colo")),
			EyeballSpeedMbps: ebSpeedPtr,
			EyeballTTFBMS:    ebTTFBPtr,
			EyeballMode:      asString(mapVal(eyeball, "mode")),
			EyeballScanning:  eyeballScanning,
			Scanning:         tunnelScanning || eyeballScanning,
			RoutesCount:      routesCount,
			Platform:         plat,
			Runtime:          asString(status["runtime"]),
			DesktopMode:      asBool(status["desktop_mode"], false),
			BaseDomain:       asString(status["base_domain"]),
			TunnelName:       asString(status["tunnel_name"]),
		}

		san := SanitizeNode(node)
		var mgmtRTTPtr *float64
		var lastSeenPtr, lastPollPtr, lastHBAtPtr, hbSentPtr *int64
		errStr := ""
		if cached != nil {
			mgmtRTTPtr = cached.MgmtRTTMS
			lastSeenPtr = cached.LastSeenAt
			lastPollPtr = cached.LastPollAt
			lastHBAtPtr = cached.LastHeartbeatAt
			hbSentPtr = cached.HeartbeatSentAt
			if !online {
				errStr = cached.Error
			}
		}

		items = append(items, OverviewNode{
			ID:               san.ID,
			Name:             san.Name,
			Mode:             san.Mode,
			PublicURL:        san.PublicURL,
			Platform:         san.Platform,
			CFAccessClientID: san.CFAccessClientID,
			Enabled:          san.Enabled,
			ManagementHosts:  san.ManagementHosts,
			HasSecret:        san.HasSecret,
			HasCFAccess:      san.HasCFAccess,
			Online:           online,
			ProcessOnline:    processOnline,
			HeartbeatFresh:   hbFresh,
			Health:           health,
			MgmtRTTMS:        mgmtRTTPtr,
			LastSeenAt:       lastSeenPtr,
			LastPollAt:       lastPollPtr,
			LastHeartbeatAt:  lastHBAtPtr,
			HeartbeatSentAt:  hbSentPtr,
			AppVersion:       appVerPtr,
			APIVersion:       apiVerPtr,
			VersionOK:        versionOK,
			Error:            errStr,
			Summary:          summary,
		})
	}

	return OverviewResponse{
		OK:          true,
		GeneratedAt: nowTS,
		Counts: OverviewCounts{
			Total:      len(items),
			Online:     onlineCnt,
			Healthy:    healthyCnt,
			Degraded:   degradedCnt,
			TunnelDown: tunnelDownCnt,
			Offline:    offlineCnt,
		},
		Nodes: items,
	}
}

func mapVal(m map[string]any, key string) any {
	if m == nil {
		return nil
	}
	return m[key]
}

func toIntVal(v any) (int, bool) {
	if v == nil {
		return 0, false
	}
	switch x := v.(type) {
	case int:
		return x, true
	case int64:
		return int(x), true
	case float64:
		return int(x), true
	default:
		return 0, false
	}
}

func toInt64Val(v any) (int64, bool) {
	if v == nil {
		return 0, false
	}
	switch x := v.(type) {
	case int:
		return int64(x), true
	case int64:
		return x, true
	case float64:
		return int64(x), true
	default:
		return 0, false
	}
}

func toFloatVal(v any) (float64, bool) {
	if v == nil {
		return 0, false
	}
	switch x := v.(type) {
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case float64:
		return x, true
	default:
		return 0, false
	}
}
