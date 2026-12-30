package hub

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"cf-tunnel-kit/internal/auth"
	"cf-tunnel-kit/internal/config"
)

func freeUnusedPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestNodeRegistryAtomicChmodSanitizeAndMgmtHosts(t *testing.T) {
	nodesPath := filepath.Join(t.TempDir(), "nodes.json")
	reg := NewNodeRegistry(nodesPath)

	n1, err := reg.UpsertNode(map[string]any{
		"id":               "local",
		"name":             "Oracle Hub",
		"mode":             "local",
		"public_url":       "https://cf-opt.example.com/",
		"management_hosts": []any{"ssh-oracle.example.com"},
	})
	if err != nil {
		t.Fatalf("upsert local: %v", err)
	}
	if n1.ID != "local" || n1.HasSecret || n1.PublicURL != "https://cf-opt.example.com" {
		t.Fatalf("unexpected n1: %+v", n1)
	}

	n2, err := reg.UpsertNode(map[string]any{
		"id":                      "nas",
		"name":                    "Home NAS",
		"mode":                    "remote",
		"public_url":              "https://cf-opt-nas.example.com",
		"secret":                  "sec-nas-123",
		"cf_access_client_id":     "cid-1",
		"cf_access_client_secret": "csec-1",
		"management_hosts":        []any{"ssh.example.com"},
	})
	if err != nil {
		t.Fatalf("upsert remote: %v", err)
	}
	if !n2.HasSecret || !n2.HasCFAccess {
		t.Fatalf("expected secrets masked flags true: %+v", n2)
	}

	if runtime.GOOS != "windows" {
		st, err := os.Stat(nodesPath)
		if err != nil {
			t.Fatalf("stat nodes.json: %v", err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("expected mode 0600, got %o", st.Mode().Perm())
		}
	}

	// Updating without secret preserves existing secret.
	n2Upd, err := reg.UpsertNode(map[string]any{
		"id":         "nas",
		"name":       "Home NAS v2",
		"mode":       "remote",
		"public_url": "https://cf-opt-nas.example.com",
	})
	if err != nil {
		t.Fatalf("update nas: %v", err)
	}
	if !n2Upd.HasSecret {
		t.Fatalf("expected secret preserved on update")
	}
	gotNas, ok := reg.GetNode("nas")
	if !ok || gotNas.Secret != "sec-nas-123" || gotNas.CFAccessClientID != "cid-1" {
		t.Fatalf("expected preserved nas secret & cf_access_client_id, got %+v", gotNas)
	}

	// Reload from disk
	reg2 := NewNodeRegistry(nodesPath)
	sanitized := reg2.ListSanitizedNodes()
	if len(sanitized) != 2 {
		t.Fatalf("expected 2 nodes after reload, got %d", len(sanitized))
	}
	if reg2.IsOtherNodeMgmtHost("nas", "cf-opt.example.com") != "local" {
		t.Fatalf("expected cf-opt.example.com owned by local")
	}
	if reg2.IsOtherNodeMgmtHost("nas", "ssh-oracle.example.com") != "local" {
		t.Fatalf("expected ssh-oracle.example.com owned by local")
	}
	if reg2.IsOtherNodeMgmtHost("nas", "app.example.com") != "" {
		t.Fatalf("expected app.example.com unowned")
	}

	if !reg2.DeleteNode("nas") {
		t.Fatalf("expected delete nas true")
	}
	if reg2.DeleteNode("nas") {
		t.Fatalf("expected second delete nas false")
	}
}

func TestGatewayErrorWrapping530(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(530)
		_, _ = io.WriteString(w, "<html><body>Error 530 Origin DNS Error</body></html>")
	}))
	defer srv.Close()

	proxy := NewHubProxyClient()
	st, ct, raw := proxy.Forward(context.Background(), config.NodeConfig{
		ID:        "broken",
		PublicURL: srv.URL,
		Secret:    "s1",
	}, "GET", "/api/status", "", nil, "hub", 5*time.Second)
	if st != 530 || !strings.Contains(ct, "application/json") {
		t.Fatalf("expected 530 json, got %d %s", st, ct)
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if asBool(payload["ok"], true) || !asBool(payload["gateway_error"], false) || !strings.Contains(asString(payload["error"]), "530") {
		t.Fatalf("unexpected gateway payload: %+v", payload)
	}
}

func TestPollerOverviewHeartbeatAndScanAll(t *testing.T) {
	// Fake remote agent verifying HMAC signatures
	agentSecret := "agent-hmac-secret-999"
	agentAuth := auth.New(auth.Options{
		Password:       "pw",
		Token:          "tok",
		CookieSecret:   "cs",
		HubSecret:      agentSecret,
		LocalTokenOnly: boolPtr(true),
	})
	var scanCalled atomic.Int32
	agentSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ok, errCode := agentAuth.VerifyRequest(r.Method, r.URL.RequestURI(), body, r.Header)
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"ok":false,"error":"`+errCode+`"}`)
			return
		}
		if r.URL.Path == "/api/status" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{
				"ok": true,
				"app_version": "2.0.0",
				"api_version": 2,
				"base_domain": "remote.example.com",
				"tunnel_name": "nas-tunnel",
				"managed_hosts": ["app.remote.example.com"],
				"platform": "Linux",
				"runtime": "docker",
				"desktop_mode": false,
				"state": {
					"settings": {"tunnel_degraded_rtt_ms": 280},
					"tunnel": {"mode": "auto", "protocol": "quic", "scanning": false, "live_metrics": {"reachable": true, "ha_connections": 4, "avg_smoothed_rtt_ms": 45.2, "protocol_detected": "quic"}},
					"eyeball": {"mode": "auto", "active_ip": "104.16.1.1", "active_colo": "SJC", "active_speed_mbps": 18.5, "active_ttfb_ms": 40.0, "scanning": false}
				}
			}`)
			return
		}
		if r.URL.Path == "/api/scan" {
			scanCalled.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusAccepted)
			_, _ = io.WriteString(w, `{"ok":true,"started":"all"}`)
			return
		}
		w.WriteHeader(404)
	}))
	defer agentSrv.Close()

	var monoNow atomic.Int64
	monoNow.Store(1000)
	var tsNow atomic.Int64
	tsNow.Store(1700000000)

	dir := t.TempDir()
	unusedPort := freeUnusedPort(t)
	mgr := NewHubManager(ManagerOptions{
		NodesPath:        filepath.Join(dir, "nodes.json"),
		LocalBaseDomain:  "hub.example.com",
		HubEnabledConfig: true,
		HeartbeatTTLSec:  60,
		NowMonoFn:        func() float64 { return float64(monoNow.Load()) },
		NowTSFn:          func() int64 { return tsNow.Load() },
		LocalDispatch: func(method, pathWithQuery string, rawBody []byte, actor string) (int, string, []byte) {
			if method == "GET" && pathWithQuery == "/api/status" {
				return 200, "application/json; charset=utf-8", []byte(`{
					"ok": true,
					"app_version": "2.0.0",
					"api_version": 2,
					"base_domain": "hub.example.com",
					"tunnel_name": "oracle-tunnel",
					"managed_hosts": [],
					"state": {"tunnel": {"live_metrics": {"reachable": true, "ha_connections": 4}}}
				}`)
			}
			if method == "POST" && pathWithQuery == "/api/scan" {
				return 202, "application/json; charset=utf-8", []byte(`{"ok":true,"started":"all"}`)
			}
			return 404, "application/json", []byte(`{"ok":false}`)
		},
	})

	if _, err := mgr.UpsertNode(map[string]any{
		"id":         "oracle",
		"name":       "Oracle Hub",
		"mode":       "local",
		"public_url": "https://cf-opt.hub.example.com",
	}); err != nil {
		t.Fatalf("upsert oracle: %v", err)
	}
	if _, err := mgr.UpsertNode(map[string]any{
		"id":         "nas",
		"name":       "Home NAS",
		"mode":       "remote",
		"public_url": agentSrv.URL,
		"secret":     agentSecret,
	}); err != nil {
		t.Fatalf("upsert nas: %v", err)
	}
	if _, err := mgr.UpsertNode(map[string]any{
		"id":         "badauth",
		"name":       "Bad Secret",
		"mode":       "remote",
		"public_url": agentSrv.URL,
		"secret":     "wrong-secret",
	}); err != nil {
		t.Fatalf("upsert badauth: %v", err)
	}
	if _, err := mgr.UpsertNode(map[string]any{
		"id":         "win",
		"name":       "Windows",
		"mode":       "remote",
		"public_url": "http://127.0.0.1:" + itoa(unusedPort),
		"secret":     "win-secret",
	}); err != nil {
		t.Fatalf("upsert win: %v", err)
	}

	mgr.Poller.PollOnce(true)
	ov := mgr.GetOverview()
	if ov.Counts.Total != 4 || ov.Counts.Online != 2 || ov.Counts.Healthy != 2 || ov.Counts.Offline != 2 {
		t.Fatalf("unexpected overview counts: %+v nodes=%+v", ov.Counts, ov.Nodes)
	}
	byID := make(map[string]OverviewNode)
	for _, n := range ov.Nodes {
		byID[n.ID] = n
	}
	if byID["badauth"].Health != "auth_error" || byID["win"].Health != "offline" {
		t.Fatalf("unexpected badauth/win health: badauth=%s win=%s", byID["badauth"].Health, byID["win"].Health)
	}
	if !byID["nas"].VersionOK || byID["nas"].Summary.EyeballIP != "104.16.1.1" {
		t.Fatalf("unexpected nas overview: %+v", byID["nas"])
	}

	// Offline backoff: immediate pollOnce(false) skips win/badauth (consecutive_failures remains 1)
	mgr.Poller.PollOnce(false)
	mgr.Poller.mu.RLock()
	winFailures := mgr.Poller.cache["win"].ConsecutiveFailures
	mgr.Poller.mu.RUnlock()
	if winFailures != 1 {
		t.Fatalf("expected win consecutive_failures=1 due to 30s backoff, got %d", winFailures)
	}

	// Heartbeat from win -> poll fails, heartbeat fresh => tunnel_down & process_online=true
	mgr.RecordHeartbeat("win", map[string]any{
		"app_version":  "2.0.0",
		"api_version":  2,
		"base_domain":  "example.com",
		"tunnel_name":  "win-tunnel",
		"managed_hosts": []any{"rdp.example.com", "vnc.example.com"},
		"sent_at":      tsNow.Load(),
		"state": map[string]any{
			"eyeball": map[string]any{"active_ip": "104.16.2.2", "active_colo": "SJC"},
		},
	})
	ov2 := mgr.GetOverview()
	byID2 := make(map[string]OverviewNode)
	for _, n := range ov2.Nodes {
		byID2[n.ID] = n
	}
	if byID2["win"].Health != "tunnel_down" || !byID2["win"].ProcessOnline || !byID2["win"].HeartbeatFresh {
		t.Fatalf("expected win tunnel_down + process_online, got %+v", byID2["win"])
	}
	if ov2.Counts.TunnelDown != 1 || ov2.Counts.Offline != 1 {
		t.Fatalf("expected tunnel_down=1 offline=1, got %+v", ov2.Counts)
	}

	// Advance monotonic clock past 60s TTL -> win becomes offline again
	monoNow.Add(120)
	tsNow.Add(120)
	ov3 := mgr.GetOverview()
	byID3 := make(map[string]OverviewNode)
	for _, n := range ov3.Nodes {
		byID3[n.ID] = n
	}
	if byID3["win"].Health != "offline" || byID3["win"].ProcessOnline || byID3["win"].HeartbeatFresh {
		t.Fatalf("expected win offline after heartbeat TTL expiry, got %+v", byID3["win"])
	}

	// TestNode diagnostics (success & 401)
	testOK, err := mgr.TestNode(map[string]any{"id": "nas"})
	if err != nil || !asBool(testOK["ok"], false) || !asBool(testOK["version_ok"], false) {
		t.Fatalf("expected TestNode nas ok, got %+v err=%v", testOK, err)
	}
	testBad, err := mgr.TestNode(map[string]any{"id": "badauth"})
	if err != nil || asBool(testBad["ok"], true) || testBad["http_status"] != 401 {
		t.Fatalf("expected TestNode badauth 401, got %+v err=%v", testBad, err)
	}

	// ScanAll skips offline nodes (win, badauth) and triggers online nodes (oracle, nas)
	sa, err := mgr.ScanAll("all", true, "hub")
	if err != nil {
		t.Fatalf("scan_all: %v", err)
	}
	results := sa["results"].(map[string]map[string]any)
	if !asBool(results["oracle"]["ok"], false) || !asBool(results["nas"]["ok"], false) {
		t.Fatalf("expected oracle and nas triggered ok, got %+v", results)
	}
	if !asBool(results["win"]["skipped"], false) || !asBool(results["badauth"]["skipped"], false) {
		t.Fatalf("expected win and badauth skipped, got %+v", results)
	}
	if scanCalled.Load() != 1 {
		t.Fatalf("expected nas /api/scan called once, got %d", scanCalled.Load())
	}
}

func boolPtr(b bool) *bool { return &b }

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
