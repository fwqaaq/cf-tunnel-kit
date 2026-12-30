package hub

import (
	"context"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"

	"cf-tunnel-kit/internal/config"
)

// HubManager coordinates node registry, proxy forwarding, background polling,
// node diagnostics, and fleet scan_all.
type HubManager struct {
	Registry      *NodeRegistry
	Proxy         *HubProxyClient
	Poller        *HubPoller
	localDispatch LocalDispatchFn
	hubEnabledCfg bool
	enabledSet    bool
	enabledVal    bool
	mu            sync.RWMutex
}

// ManagerOptions configures HubManager.
type ManagerOptions struct {
	NodesPath          string
	LocalDispatch      LocalDispatchFn
	LocalBaseDomain    string
	HubEnabledConfig   bool
	EnabledOverride    *bool
	PollIntervalSec    float64
	OfflineIntervalSec float64
	HeartbeatTTLSec    float64
	NowMonoFn          func() float64
	NowTSFn            func() int64
}

// NewHubManager constructs a HubManager.
func NewHubManager(opts ManagerOptions) *HubManager {
	reg := NewNodeRegistry(opts.NodesPath)
	proxy := NewHubProxyClient()
	poller := NewHubPoller(PollerOptions{
		Registry:           reg,
		Proxy:              proxy,
		LocalDispatch:      opts.LocalDispatch,
		LocalBaseDomain:    opts.LocalBaseDomain,
		PollIntervalSec:    opts.PollIntervalSec,
		OfflineIntervalSec: opts.OfflineIntervalSec,
		HeartbeatTTLSec:    opts.HeartbeatTTLSec,
		NowMonoFn:          opts.NowMonoFn,
		NowTSFn:            opts.NowTSFn,
	})
	m := &HubManager{
		Registry:      reg,
		Proxy:         proxy,
		Poller:        poller,
		localDispatch: opts.LocalDispatch,
		hubEnabledCfg: opts.HubEnabledConfig,
	}
	if opts.EnabledOverride != nil {
		m.enabledSet = true
		m.enabledVal = *opts.EnabledOverride
	}
	return m
}

// SetLocalDispatch wires the in-process HTTP dispatcher for local nodes.
func (m *HubManager) SetLocalDispatch(fn LocalDispatchFn) {
	m.mu.Lock()
	m.localDispatch = fn
	m.mu.Unlock()
	m.Poller.SetLocalDispatch(fn)
}

// IsEnabled reports whether Hub mode is active.
func (m *HubManager) IsEnabled() bool {
	if m.enabledSet {
		return m.enabledVal
	}
	return m.hubEnabledCfg || m.Registry.ExistsOnDisk() || len(m.Registry.ListNodes()) > 0
}

// Start starts the background HubPoller if Hub mode is enabled.
func (m *HubManager) Start() {
	if m.IsEnabled() {
		m.Poller.Start()
	}
}

// EnsureStarted starts the HubPoller if Hub mode is enabled and not yet running.
func (m *HubManager) EnsureStarted() {
	if m.IsEnabled() && !m.Poller.IsRunning() {
		m.Poller.Start()
	}
}

// Stop stops the background HubPoller.
func (m *HubManager) Stop() {
	m.Poller.Stop(3 * time.Second)
}

// RecordHeartbeat records a signed heartbeat payload from a managed node.
func (m *HubManager) RecordHeartbeat(nodeID string, payload map[string]any) map[string]any {
	return m.Poller.RecordHeartbeat(nodeID, payload, nil, nil)
}

// UpsertNode registers or updates a managed node and ensures the poller is running.
func (m *HubManager) UpsertNode(spec map[string]any) (SanitizedNode, error) {
	node, err := m.Registry.UpsertNode(spec)
	if err != nil {
		return SanitizedNode{}, err
	}
	m.EnsureStarted()
	return node, nil
}

// DeleteNode deletes a node and removes its cached poll/heartbeat data.
func (m *HubManager) DeleteNode(nodeID string) bool {
	deleted := m.Registry.DeleteNode(nodeID)
	if deleted {
		m.Poller.RemoveCached(nodeID)
	}
	return deleted
}

// GetOverview returns the fleet overview response.
func (m *HubManager) GetOverview() OverviewResponse {
	return m.Poller.GetOverview()
}

// TestNode tests connectivity, HMAC signature, and API version compatibility for a node.
func (m *HubManager) TestNode(spec map[string]any) (map[string]any, error) {
	if spec == nil {
		return nil, fmt.Errorf("body must be a JSON object")
	}
	nid := strings.TrimSpace(asString(spec["id"]))
	var existing config.NodeConfig
	var hasExisting bool
	if nid != "" {
		existing, hasExisting = m.Registry.GetNode(nid)
	}

	mode := strings.ToLower(strings.TrimSpace(asString(spec["mode"])))
	if mode == "" && hasExisting {
		mode = existing.Mode
	}
	if mode != "local" && mode != "remote" {
		mode = "remote"
	}

	t0 := m.Poller.nowMonoFn()
	var statusCode int
	var respBytes []byte

	if mode == "local" {
		m.mu.RLock()
		ld := m.localDispatch
		m.mu.RUnlock()
		if ld == nil {
			return map[string]any{
				"ok":          false,
				"online":      false,
				"http_status": 500,
				"error":       "local_dispatch_missing",
				"diagnosis":   "本地进程直调未初始化",
			}, nil
		}
		statusCode, _, respBytes = ld("GET", "/api/status", nil, "hub-test")
	} else {
		rawURL := strings.TrimSpace(asString(spec["public_url"]))
		if rawURL == "" && hasExisting {
			rawURL = existing.PublicURL
		}
		if rawURL == "" {
			return nil, fmt.Errorf("请提供 public_url 或已存在的节点 id")
		}
		publicURL, err := NormalizePublicURL(rawURL)
		if err != nil {
			return nil, err
		}
		secret := asString(spec["secret"])
		if secret == "" && hasExisting {
			secret = existing.Secret
		}
		if secret == "" {
			return nil, fmt.Errorf("请提供 Hub Secret")
		}
		cfID := ""
		if _, has := spec["cf_access_client_id"]; has {
			cfID = strings.TrimSpace(asString(spec["cf_access_client_id"]))
		} else if hasExisting {
			cfID = existing.CFAccessClientID
		}
		cfSec := asString(spec["cf_access_client_secret"])
		if cfSec == "" && hasExisting {
			cfSec = existing.CFAccessSecret
		}
		tempID := nid
		if tempID == "" {
			tempID = "test"
		}
		tempNode := config.NodeConfig{
			ID:               tempID,
			Mode:             "remote",
			PublicURL:        publicURL,
			Secret:           secret,
			CFAccessClientID: cfID,
			CFAccessSecret:   cfSec,
		}
		statusCode, _, respBytes = m.Proxy.Forward(context.Background(), tempNode, "GET", "/api/status", "", nil, "hub-test", 5*time.Second)
	}

	rttMS := math.Round((m.Poller.nowMonoFn()-t0)*1000.0*100.0) / 100.0
	if rttMS < 0 {
		rttMS = 0
	}
	parsed := tryParseJSON(respBytes)

	if statusCode == 200 && parsed != nil && asBool(parsed["ok"], false) {
		if _, hasState := parsed["state"]; hasState {
			apiVer := parsed["api_version"]
			appVer := parsed["app_version"]
			apiInt, okInt := toIntVal(apiVer)
			verOK := okInt && apiInt == config.APIVersion
			diag := "连接与 HMAC 鉴权成功"
			if !verOK {
				diag = fmt.Sprintf("连接成功，但远端 api_version=%v（当前 Hub 为 %d），建议升级", apiVer, config.APIVersion)
			}
			return map[string]any{
				"ok":          true,
				"online":      true,
				"http_status": 200,
				"rtt_ms":      rttMS,
				"app_version": appVer,
				"api_version": apiVer,
				"version_ok":  verOK,
				"base_domain": asString(parsed["base_domain"]),
				"tunnel_name": asString(parsed["tunnel_name"]),
				"diagnosis":   diag,
			}, nil
		}
	}

	if statusCode == 401 {
		errStr := "unauthorized"
		if parsed != nil && asString(parsed["error"]) != "" {
			errStr = asString(parsed["error"])
		}
		diag := "HMAC 签名校验失败，请核对 CF_OPT_HUB_SECRET 是否一致"
		switch errStr {
		case "clock_skew":
			diag = "时钟偏移超过 60 秒，请检查本机与目标节点 NTP 时间同步"
		case "replay_detected":
			diag = "请求 Nonce 重放被拒，请重试"
		}
		return map[string]any{
			"ok":          false,
			"online":      false,
			"http_status": 401,
			"rtt_ms":      rttMS,
			"error":       errStr,
			"diagnosis":   diag,
		}, nil
	}

	if parsed != nil && asBool(parsed["gateway_error"], false) {
		errStr := asString(parsed["error"])
		if errStr == "" {
			errStr = fmt.Sprintf("HTTP %d", statusCode)
		}
		return map[string]any{
			"ok":            false,
			"online":        false,
			"gateway_error": true,
			"http_status":   statusCode,
			"rtt_ms":        rttMS,
			"error":         errStr,
			"diagnosis":     fmt.Sprintf("目标节点不可达或 Cloudflare 隧道未通 (HTTP %d): %s", statusCode, errStr),
		}, nil
	}

	errStr := "unexpected_response"
	if parsed != nil && asString(parsed["error"]) != "" {
		errStr = asString(parsed["error"])
	}
	return map[string]any{
		"ok":          false,
		"online":      false,
		"http_status": statusCode,
		"rtt_ms":      rttMS,
		"error":       errStr,
		"diagnosis":   "目标返回非 cf-optimizer JSON（可能被 Cloudflare Access 拦截或 URL 配置有误）",
	}, nil
}

// ScanAll triggers /api/scan across all online enabled nodes concurrently.
func (m *HubManager) ScanAll(target string, autoSwitch bool, actor string) (map[string]any, error) {
	t := strings.ToLower(strings.TrimSpace(target))
	if t == "" {
		t = "all"
	}
	if t != "all" && t != "eyeball" && t != "tunnel" {
		return nil, fmt.Errorf("target must be all|eyeball|tunnel")
	}
	if actor == "" {
		actor = "hub"
	}

	nodes := m.Registry.ListNodes()
	payload := jsonBytes(map[string]any{
		"target":      t,
		"auto_switch": autoSwitch,
		"sync":        false,
	})

	results := make(map[string]map[string]any, len(nodes))
	toTrigger := make([]config.NodeConfig, 0, len(nodes))

	for _, n := range nodes {
		if !n.Enabled {
			results[n.ID] = map[string]any{"ok": false, "skipped": true, "error": "node disabled"}
			continue
		}
		online, lastPollAt := m.Poller.IsNodeOnline(n.ID)
		if lastPollAt > 0 && !online {
			results[n.ID] = map[string]any{"ok": false, "skipped": true, "error": "node offline"}
			continue
		}
		toTrigger = append(toTrigger, n)
	}

	if len(toTrigger) > 0 {
		var resMu sync.Mutex
		workers := 8
		if len(toTrigger) < workers {
			workers = len(toTrigger)
		}
		ch := make(chan config.NodeConfig, len(toTrigger))
		for _, n := range toTrigger {
			ch <- n
		}
		close(ch)

		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for n := range ch {
					var st int
					var raw []byte
					if n.Mode == "local" {
						m.mu.RLock()
						ld := m.localDispatch
						m.mu.RUnlock()
						if ld == nil {
							resMu.Lock()
							results[n.ID] = map[string]any{"ok": false, "error": "local_dispatch not configured"}
							resMu.Unlock()
							continue
						}
						st, _, raw = ld("POST", "/api/scan", payload, actor)
					} else {
						st, _, raw = m.Proxy.Forward(context.Background(), n, "POST", "/api/scan", "", payload, actor, 10*time.Second)
					}
					parsed := tryParseJSON(raw)
					ok := st >= 200 && st < 300
					if parsed != nil {
						if _, hasOK := parsed["ok"]; hasOK {
							ok = ok && asBool(parsed["ok"], true)
						}
					}
					entry := make(map[string]any)
					for k, v := range parsed {
						entry[k] = v
					}
					entry["ok"] = ok
					entry["http_status"] = st
					resMu.Lock()
					results[n.ID] = entry
					resMu.Unlock()
				}
			}()
		}
		wg.Wait()
	}

	return map[string]any{
		"ok":          true,
		"target":      t,
		"auto_switch": autoSwitch,
		"triggered":   len(toTrigger),
		"results":     results,
	}, nil
}
