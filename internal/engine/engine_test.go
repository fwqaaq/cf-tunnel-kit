package engine

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cf-tunnel-kit/internal/auth"
	"cf-tunnel-kit/internal/config"
	"cf-tunnel-kit/internal/netutil"
	"cf-tunnel-kit/internal/routes"
	rt "cf-tunnel-kit/internal/runtime"
	"cf-tunnel-kit/internal/scanner"
	"cf-tunnel-kit/internal/tunnel"
)

type fakeController struct {
	restarts int
}

func (f *fakeController) Mode() string                      { return "docker" }
func (f *fakeController) Start() (bool, string)               { return true, "ok" }
func (f *fakeController) Stop()                               {}
func (f *fakeController) ListContainers() []rt.ContainerInfo  { return nil }
func (f *fakeController) RestartContainer(_ string, _ int) (bool, string) {
	f.restarts++
	return true, "restarted"
}

func makeTestEngine(t *testing.T, opts EngineOptions) (*OptimizerEngine, *config.StateStore, string) {
	t.Helper()
	dir := t.TempDir()
	cfgDir := filepath.Join(dir, "config")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	yml := "tunnel: test-tunnel\ncredentials-file: /etc/cloudflared/test.json\ningress:\n  - hostname: nas.example.com\n    service: http://127.0.0.1:8099\n  - service: http_status:404\n"
	if err := os.WriteFile(filepath.Join(cfgDir, "config.yml"), []byte(yml), 0o644); err != nil {
		t.Fatal(err)
	}
	store, err := config.NewStateStore(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	ctrl := &fakeController{}
	cfg := &config.Config{
		BaseDomain:           "example.com",
		TunnelName:           "test-tunnel",
		VerifyHost:           "nas.example.com",
		LANIP:                "192.168.1.50",
		DNSPort:              18053,
		AppPort:              18099,
		ConfigDir:            cfgDir,
		DataDir:              dir,
		RuntimeMode:          "docker",
		MetricsURL:           "http://127.0.0.1:20241/metrics",
		CFSTBin:              "/usr/local/bin/cfst",
		CFSTDir:              "/opt/cfst",
		ProtectedHosts:       []string{"cf-opt.example.com"},
		ManagedHosts:         []string{"extra.example.com"},
		CloudflaredContainer: "cloudflared",
	}
	tm := tunnel.NewTunnelManager(cfgDir, ctrl, "cloudflared", cfg.MetricsURL, cfg.VerifyHost)
	rtt := 120.0
	tm.MetricsReader = func(_ context.Context, _ string, _ time.Duration) config.TunnelLiveMetrics {
		return config.TunnelLiveMetrics{Populated: true, Reachable: true, HAConnections: 4, AvgSmoothedRTTMS: &rtt}
	}
	tm.HTTPProber = func(_ context.Context, _, _ string, _ int) (bool, int) {
		return true, 200
	}
	rm := routes.NewRoutesManager(routes.RoutesManagerOptions{
		ConfigDir:      cfgDir,
		BaseDomain:     "example.com",
		TunnelName:     "test-tunnel",
		Controller:     ctrl,
		ProtectedHosts: []string{"cf-opt.example.com"},
		MetricsReader:  tm.MetricsReader,
		Validator:      func(_ context.Context, _, _ string) (bool, string) { return true, "" },
		DNSRouter:      func(_ context.Context, _, _, _ string, _ bool) (bool, string) { return true, "CNAME ok" },
		RemoteSyncer:   func(_ context.Context, _ string, _ tunnel.ConfigYML) (bool, string) { return true, "synced" },
	})
	if opts.Config == nil {
		opts.Config = cfg
	}
	if opts.Store == nil {
		opts.Store = store
	}
	if opts.TunnelMgr == nil {
		opts.TunnelMgr = tm
	}
	if opts.RoutesMgr == nil {
		opts.RoutesMgr = rm
	}
	if opts.MetricsReaderFn == nil {
		opts.MetricsReaderFn = tm.MetricsReader
	}
	return NewOptimizerEngine(opts), store, dir
}

func TestOperationTrackerLifecycleAndPruning(t *testing.T) {
	tracker := NewOperationTracker(3, 60*time.Second)
	op1 := tracker.Submit("upsert", func() any {
		return map[string]any{"ok": false, "error": "boom"}
	}, 10*time.Millisecond, "hub-oracle")
	if op1.Status != "running" {
		t.Fatalf("expected running, got %q", op1.Status)
	}
	if op1.Actor != "hub-oracle" {
		t.Fatalf("expected actor hub-oracle, got %q", op1.Actor)
	}

	deadline := time.Now().Add(2 * time.Second)
	var got Operation
	for time.Now().Before(deadline) {
		var ok bool
		got, ok = tracker.GetOp(op1.OpID)
		if ok && got.Status != "running" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got.Status != "failed" || got.Error != "boom" {
		t.Fatalf("expected failed/boom, got status=%q err=%q", got.Status, got.Error)
	}

	op2 := tracker.Submit("op2", func() any { return map[string]any{"ok": true} }, 0, "")
	op3 := tracker.Submit("op3", func() any { return map[string]any{"ok": true} }, 0, "")
	op4 := tracker.Submit("op4", func() any { return map[string]any{"ok": true} }, 0, "")
	time.Sleep(30 * time.Millisecond)
	present := 0
	for _, id := range []string{op1.OpID, op2.OpID, op3.OpID, op4.OpID} {
		if _, ok := tracker.GetOp(id); ok {
			present++
		}
	}
	if present != 3 {
		t.Fatalf("expected max 3 retained ops, got %d", present)
	}
}

func TestScanEyeballAndSelectEyeballAndExport(t *testing.T) {
	var syncCalls int
	var lastSyncIP string
	eng, store, _ := makeTestEngine(t, EngineOptions{
		EyeballScannerFn: func(_ context.Context, _ scanner.EyeballScanOptions) []config.EyeballCandidate {
			return []config.EyeballCandidate{
				{IP: "104.16.1.1", Colo: "SJC", RTTMS: 45.2, TTFBMS: 80.1, SpeedMbps: 22.5, OK: true, HTTPCode: 200},
				{IP: "104.16.1.2", Colo: "LAX", RTTMS: 55.0, TTFBMS: 100.0, SpeedMbps: 10.0, OK: false, HTTPCode: 403},
			}
		},
		EyeballVerifierFn: func(_ context.Context, ip, _ string, _ time.Duration) netutil.ProbeResult {
			if ip == "104.16.1.1" {
				return netutil.ProbeResult{OK: true, HTTPCode: 200, Colo: "SJC", ConnMS: 40.0, TTFBMS: 75.0}
			}
			return netutil.ProbeResult{OK: false, HTTPCode: 403}
		},
		DNSSyncFn: func(_ context.Context, _ config.DNSSyncConfig, hosts []string, ip, _ string, _, _ float64) (bool, string) {
			syncCalls++
			lastSyncIP = ip
			if len(hosts) < 2 {
				t.Fatalf("expected managed hosts from config + env, got %v", hosts)
			}
			return true, "synced"
		},
	})

	res := eng.ScanEyeball(true)
	if res["ok"] != true || res["switched"] != true {
		t.Fatalf("unexpected ScanEyeball result: %+v", res)
	}
	if syncCalls != 1 || lastSyncIP != "104.16.1.1" {
		t.Fatalf("expected 1 dns sync to 104.16.1.1, got %d (%s)", syncCalls, lastSyncIP)
	}
	snap := store.Snapshot()
	if snap.Eyeball.ActiveIP != "104.16.1.1" || snap.Eyeball.ActiveColo != "SJC" {
		t.Fatalf("unexpected active eyeball state: %+v", snap.Eyeball)
	}

	badLock := eng.SelectEyeball("manual", "104.16.1.2")
	if badLock["ok"] != false {
		t.Fatalf("expected manual lock on bad IP to fail, got %+v", badLock)
	}
	goodLock := eng.SelectEyeball("manual", "104.16.1.1")
	if goodLock["ok"] != true || goodLock["mode"] != "manual" {
		t.Fatalf("expected manual lock to succeed, got %+v", goodLock)
	}
	autoRes := eng.SelectEyeball("auto", "")
	if autoRes["ok"] != true || autoRes["mode"] != "auto" {
		t.Fatalf("expected auto restore to succeed, got %+v", autoRes)
	}

	hostsTxt := eng.ExportClientConfig("hosts")
	if !strings.Contains(hostsTxt, "104.16.1.1 nas.example.com") || !strings.Contains(hostsTxt, "104.16.1.1 extra.example.com") {
		t.Fatalf("unexpected hosts export: %s", hostsTxt)
	}
	clashTxt := eng.ExportClientConfig("clash")
	if !strings.Contains(clashTxt, "192.168.1.50:18053") {
		t.Fatalf("unexpected clash export: %s", clashTxt)
	}
	surgeTxt := eng.ExportClientConfig("surge")
	if !strings.Contains(surgeTxt, "server:192.168.1.50:18053") {
		t.Fatalf("unexpected surge export: %s", surgeTxt)
	}
}

func TestScanTunnelSelectTunnelAndSettings(t *testing.T) {
	eng, store, _ := makeTestEngine(t, EngineOptions{
		TunnelScannerFn: func(_ context.Context, _ scanner.TunnelScanOptions) []config.TunnelCandidate {
			return []config.TunnelCandidate{
				{Endpoint: "198.41.200.33:7844", Region: "region1", Family: "v4", AvgMS: 45, LossPct: 0, OK: true},
				{Endpoint: "198.41.200.44:7844", Region: "region2", Family: "v4", AvgMS: 50, LossPct: 0, OK: true},
			}
		},
	})

	scanRes := eng.ScanTunnel(true)
	if scanRes["ok"] != true {
		t.Fatalf("expected ScanTunnel ok, got %+v", scanRes)
	}
	snap := store.Snapshot()
	if snap.Tunnel.Mode != "auto" || len(snap.Tunnel.ActiveEdges) == 0 {
		t.Fatalf("expected tunnel auto switch, got %+v", snap.Tunnel)
	}

	if pre := eng.PrecheckSelectTunnel("invalid", nil, "", ""); pre["ok"] != false {
		t.Fatalf("expected invalid mode rejected")
	}
	sel := eng.SelectTunnel("cf-default", nil, "http2", "4", 1*time.Second, "tester")
	if !sel.OK {
		t.Fatalf("expected cf-default select ok, got %+v", sel)
	}
	if store.Snapshot().Tunnel.Mode != "cf-default" {
		t.Fatalf("expected cf-default mode persisted")
	}

	upd := eng.UpdateSettings(map[string]any{
		"eyeball_interval_min":        2,
		"tunnel_interval_min":         9999,
		"tunnel_improve_threshold_ms": 0.1,
		"tunnel_degraded_rtt_ms":      5000.0,
		"eyeball_ip_version":          "6",
		"dns_sync": map[string]any{
			"enabled":        true,
			"provider":       "webhook",
			"webhook_url":    "https://hook.example.com",
			"webhook_secret": "s3cr3t",
		},
	}, "admin")
	if upd["ok"] != true {
		t.Fatalf("unexpected UpdateSettings response: %+v", upd)
	}
	st := store.Snapshot().Settings
	if st.EyeballIntervalMin != 10 || st.TunnelIntervalMin != 1440 || st.TunnelImproveThresholdMS != 1.0 || st.TunnelDegradedRTTMS != 2000.0 || st.EyeballIPVersion != "6" {
		t.Fatalf("clamping mismatch: %+v", st)
	}
	if !st.DNSSync.Enabled || st.DNSSync.WebhookSecret != "s3cr3t" {
		t.Fatalf("dns_sync mismatch: %+v", st.DNSSync)
	}
}

func TestHeartbeatPayloadMaskingAndHMACSignAndSchedulers(t *testing.T) {
	var gotPath string
	var gotActor string
	var gotBody []byte
	var gotHdr http.Header
	authMgr := auth.New(auth.Options{HubSecret: "hub-secret-123"})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.RequestURI()
		gotActor = r.Header.Get("X-CF-Hub-Actor")
		gotHdr = r.Header.Clone()
		b, _ := io.ReadAll(r.Body)
		gotBody = b
		if ok, reason := authMgr.VerifyHubSignature(r.Header, r.Method, gotPath, b, nil); !ok {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(reason))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	eng, _, _ := makeTestEngine(t, EngineOptions{
		HubURL:    srv.URL,
		NodeID:    "win-agent",
		HubSecret: "hub-secret-123",
	})
	eng.UpdateSettings(map[string]any{
		"dns_sync": map[string]any{"webhook_secret": "real-secret"},
	}, "")

	if !eng.IsHeartbeatEnabled() {
		t.Fatalf("expected heartbeat enabled")
	}
	ok, msg := eng.SendHeartbeatOnce(2 * time.Second)
	if !ok || msg != "ok" {
		t.Fatalf("SendHeartbeatOnce failed: ok=%v msg=%s", ok, msg)
	}
	if gotActor != "agent:win-agent" || gotHdr.Get("X-CF-Hub-Sig") == "" {
		t.Fatalf("unexpected heartbeat headers: actor=%q", gotActor)
	}
	var payload map[string]any
	if err := json.Unmarshal(gotBody, &payload); err != nil {
		t.Fatal(err)
	}
	stateMap := payload["state"].(map[string]any)
	settingsMap := stateMap["settings"].(map[string]any)
	dsMap := settingsMap["dns_sync"].(map[string]any)
	if dsMap["webhook_secret"] != "***" {
		t.Fatalf("expected webhook_secret masked to ***, got %v", dsMap["webhook_secret"])
	}

	eng.StartSchedulers()
	names := eng.SchedulerThreadNames()
	if len(names) != 3 {
		t.Fatalf("expected 3 schedulers with heartbeat enabled, got %v", names)
	}
	eng.Stop()
	if len(eng.SchedulerThreadNames()) != 0 {
		t.Fatalf("expected 0 schedulers after Stop")
	}
}
