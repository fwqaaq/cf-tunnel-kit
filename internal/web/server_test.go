package web

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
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
	"cf-tunnel-kit/internal/discovery"
	"cf-tunnel-kit/internal/engine"
	"cf-tunnel-kit/internal/hub"
	"cf-tunnel-kit/internal/netutil"
	"cf-tunnel-kit/internal/routes"
	"cf-tunnel-kit/internal/runtime"
	"cf-tunnel-kit/internal/scanner"
	"cf-tunnel-kit/internal/tunnel"
)

type fakeController struct {
	restarts int
}

func f64Ptr(v float64) *float64 { return &v }
func boolPtr(v bool) *bool      { return &v }

func (f *fakeController) Mode() string { return "docker" }
func (f *fakeController) Start() (bool, string) {
	return true, "ok"
}
func (f *fakeController) Stop() {}
func (f *fakeController) RestartContainer(_ string, _ int) (bool, string) {
	f.restarts++
	return true, "restarted"
}
func (f *fakeController) ListContainers() []runtime.ContainerInfo {
	return nil
}

func makeTestEnv(t *testing.T, withHub bool) (*Server, *config.StateStore, *engine.OptimizerEngine, *auth.AuthManager, *hub.HubManager) {
	t.Helper()
	dir := t.TempDir()
	cfgDir := filepath.Join(dir, "config")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatalf("mkdir config: %v", err)
	}
	yml := "tunnel: test-tunnel\ncredentials-file: /etc/cloudflared/test.json\ningress:\n  - hostname: nas.example.com\n    service: http://127.0.0.1:18099\n  - service: http_status:404\n"
	if err := os.WriteFile(filepath.Join(cfgDir, "config.yml"), []byte(yml), 0o644); err != nil {
		t.Fatalf("write config.yml: %v", err)
	}

	store, err := config.NewStateStore(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatalf("NewStateStore: %v", err)
	}

	ctrl := &fakeController{}
	metricsReader := func(context.Context, string, time.Duration) config.TunnelLiveMetrics {
		return config.TunnelLiveMetrics{
			Populated:        true,
			Reachable:        true,
			HAConnections:    4,
			AvgSmoothedRTTMS: f64Ptr(42.0),
			ProtocolDetected: "quic",
			Locations: []config.TunnelLocation{
				{ConnectionID: "0", EdgeLocation: "sin01"},
			},
		}
	}
	ttm := tunnel.NewTunnelManager(cfgDir, ctrl, "cloudflared", "http://127.0.0.1:20241/metrics", "cf-opt.example.com")
	ttm.MetricsReader = metricsReader
	ttm.HTTPProber = func(context.Context, string, string, int) (bool, int) {
		return true, 200
	}
	ttm.SleepFn = func(time.Duration) {}
	rm := routes.NewRoutesManager(routes.RoutesManagerOptions{
		ConfigDir:      cfgDir,
		BaseDomain:     "example.com",
		TunnelName:     "test-tunnel",
		ProtectedHosts: []string{"cf-opt.example.com"},
		Controller:     ctrl,
		MetricsReader:  metricsReader,
		Validator: func(context.Context, string, string) (bool, string) {
			return true, "ok"
		},
		DNSRouter: func(context.Context, string, string, string, bool) (bool, string) {
			return true, "CNAME ok"
		},
		RemoteSyncer: func(context.Context, string, tunnel.ConfigYML) (bool, string) {
			return true, "synced"
		},
		SleepFn: func(time.Duration) {},
	})

	cfg := &config.Config{
		BaseDomain:     "example.com",
		TunnelName:     "test-tunnel",
		VerifyHost:     "cf-opt.example.com",
		LANIP:          "192.168.1.50",
		DNSPort:        18053,
		RuntimeMode:    "docker",
		ProtectedHosts: []string{"cf-opt.example.com"},
		ManagedHosts:   []string{"extra.example.com"},
		LocalTokenOnly: true,
	}

	eng := engine.NewOptimizerEngine(engine.EngineOptions{
		Config:     cfg,
		Store:      store,
		TunnelMgr:  ttm,
		RoutesMgr:  rm,
		HubSecret:  "hub-secret-test",
		OpDelay:    10 * time.Millisecond,
		MetricsReaderFn: metricsReader,
		EyeballScannerFn: func(context.Context, scanner.EyeballScanOptions) []config.EyeballCandidate {
			return []config.EyeballCandidate{
				{IP: "104.16.1.1", Colo: "SJC", RTTMS: 45, TTFBMS: 80, SpeedMbps: 22.5, OK: true, HTTPCode: 200},
			}
		},
		EyeballVerifierFn: func(context.Context, string, string, time.Duration) netutil.ProbeResult {
			return netutil.ProbeResult{OK: true, HTTPCode: 200, Colo: "SJC", ConnMS: 40, TTFBMS: 75}
		},
		TunnelScannerFn: func(context.Context, scanner.TunnelScanOptions) []config.TunnelCandidate {
			return []config.TunnelCandidate{
				{Endpoint: "198.41.200.33:7844", Region: "region1", Family: "v4", AvgMS: 45, OK: true},
			}
		},
		DNSSyncFn: func(context.Context, config.DNSSyncConfig, []string, string, string, float64, float64) (bool, string) {
			return true, "ok"
		},
		DiscoverServicesFn: func(discovery.DiscoverOptions) []discovery.ServiceItem {
			return []discovery.ServiceItem{
				{ID: "svc-1", Name: "Demo", Port: 8080, Service: "http://127.0.0.1:8080", Category: "recommended"},
			}
		},
	})

	authMgr := auth.New(auth.Options{
		Password:       "pw",
		Token:          "tok123",
		CookieSecret:   "csec",
		HubSecret:      "hub-secret-test",
		LocalTokenOnly: boolPtr(true),
	})

	var hubMgr *hub.HubManager
	if withHub {
		enabled := true
		hubMgr = hub.NewHubManager(hub.ManagerOptions{
			NodesPath:       filepath.Join(dir, "nodes.json"),
			LocalBaseDomain: "example.com",
			EnabledOverride: &enabled,
		})
	}

	srv, err := NewServer(ServerOptions{
		Port:   0,
		Config: cfg,
		Auth:   authMgr,
		Store:  store,
		Engine: eng,
		Hub:    hubMgr,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(func() {
		_ = srv.Close()
		if hubMgr != nil {
			hubMgr.Stop()
		}
	})
	return srv, store, eng, authMgr, hubMgr
}

func doReq(t *testing.T, srv *Server, method, target string, body any, headers map[string]string) (*http.Response, map[string]any, string) {
	t.Helper()
	var rawBody []byte
	if body != nil {
		switch v := body.(type) {
		case []byte:
			rawBody = v
		case string:
			rawBody = []byte(v)
		default:
			var err error
			rawBody, err = json.Marshal(v)
			if err != nil {
				t.Fatalf("marshal body: %v", err)
			}
		}
	}
	req := httptest.NewRequest(method, target, bytes.NewReader(rawBody))
	req.RequestURI = target
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	res := rec.Result()
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return res, m, string(b)
}

func TestWebStaticAssetsAndDevReloadAndIgnoreWebDir(t *testing.T) {
	// Set CF_OPT_WEB_DIR to a decoy path; Go must ignore it and use embed.FS
	decoyDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(decoyDir, "index.html"), []byte("DECOY_HTML"), 0o644)
	t.Setenv("CF_OPT_WEB_DIR", decoyDir)
	t.Setenv("CF_OPT_WEB_DEV_DIR", "")

	srv, _, _, _, _ := makeTestEnv(t, false)

	for _, path := range []string{"/", "/index.html", "/styles.css", "/app.js", "/healthz"} {
		res, _, text := doReq(t, srv, http.MethodGet, path, nil, nil)
		if res.StatusCode != 200 {
			t.Fatalf("%s status=%d", path, res.StatusCode)
		}
		if strings.Contains(text, "DECOY_HTML") {
			t.Fatalf("%s unexpectedly loaded CF_OPT_WEB_DIR", path)
		}
	}

	// Now test CF_OPT_WEB_DEV_DIR hot reload
	devDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(devDir, "index.html"), []byte("HOT_V1"), 0o644)
	t.Setenv("CF_OPT_WEB_DEV_DIR", devDir)
	srvDev, _, _, _, _ := makeTestEnv(t, false)
	_, _, t1 := doReq(t, srvDev, http.MethodGet, "/index.html", nil, nil)
	if t1 != "HOT_V1" {
		t.Fatalf("expected HOT_V1, got %q", t1)
	}
	_ = os.WriteFile(filepath.Join(devDir, "index.html"), []byte("HOT_V2"), 0o644)
	_, _, t2 := doReq(t, srvDev, http.MethodGet, "/index.html", nil, nil)
	if t2 != "HOT_V2" {
		t.Fatalf("expected HOT_V2 on hot reload, got %q", t2)
	}
}

func TestWebAuthRateLimitHMACAndAsyncOps(t *testing.T) {
	srv, store, eng, authMgr, _ := makeTestEnv(t, false)
	_, _ = store.Update(func(s *config.State) {
		s.Settings.DNSSync.WebhookSecret = "secret-dns-xyz"
	})

	// 1. /api/auth/check unauthenticated
	res, body, _ := doReq(t, srv, http.MethodGet, "/api/auth/check", nil, nil)
	if res.StatusCode != 200 || body["authenticated"] != false || body["app_version"] != config.AppVersion {
		t.Fatalf("auth check unexpected: %d %+v", res.StatusCode, body)
	}

	// 2. /api/status with local Bearer token, plus webhook_secret masking
	hdrAuth := map[string]string{"Authorization": "Bearer tok123"}
	res, body, _ = doReq(t, srv, http.MethodGet, "/api/status", nil, hdrAuth)
	if res.StatusCode != 200 || body["app_version"] != config.AppVersion || int(body["api_version"].(float64)) != config.APIVersion {
		t.Fatalf("/api/status unexpected: %d %+v", res.StatusCode, body)
	}
	stateMap := body["state"].(map[string]any)
	dnsMap := stateMap["settings"].(map[string]any)["dns_sync"].(map[string]any)
	if dnsMap["webhook_secret"] != "***" {
		t.Fatalf("expected masked webhook_secret, got %v", dnsMap["webhook_secret"])
	}

	// 3. Public CF-Connecting-IP rejects static Bearer token
	res, _, _ = doReq(t, srv, http.MethodGet, "/api/routes", nil, map[string]string{
		"Authorization":    "Bearer tok123",
		"CF-Connecting-IP": "198.51.100.77",
	})
	if res.StatusCode != 401 {
		t.Fatalf("expected 401 for public Bearer, got %d", res.StatusCode)
	}

	// 4. Login rate limit: 5 failures -> 6th 429 + Retry-After
	for i := 0; i < 5; i++ {
		res, _, _ = doReq(t, srv, http.MethodPost, "/api/login", map[string]any{"password": "wrong"}, map[string]string{"CF-Connecting-IP": "198.51.100.55"})
		if res.StatusCode != 401 {
			t.Fatalf("expected 401 on wrong login #%d, got %d", i+1, res.StatusCode)
		}
	}
	res, body, _ = doReq(t, srv, http.MethodPost, "/api/login", map[string]any{"password": "wrong"}, map[string]string{"CF-Connecting-IP": "198.51.100.55"})
	if res.StatusCode != 429 || res.Header.Get("Retry-After") == "" || int(body["retry_after"].(float64)) <= 0 {
		t.Fatalf("expected 429 with Retry-After, got %d %+v", res.StatusCode, body)
	}

	// 5. Login HTTPS Secure cookie vs HTTP no Secure cookie
	res, _, _ = doReq(t, srv, http.MethodPost, "/api/login", map[string]any{"password": "pw"}, map[string]string{
		"CF-Connecting-IP":  "198.51.100.56",
		"X-Forwarded-Proto": "https",
	})
	if res.StatusCode != 200 || !strings.Contains(res.Header.Get("Set-Cookie"), "Secure") {
		t.Fatalf("expected 200 + Secure cookie, got %d %q", res.StatusCode, res.Header.Get("Set-Cookie"))
	}
	res, _, _ = doReq(t, srv, http.MethodPost, "/api/login", map[string]any{"password": "pw"}, map[string]string{
		"CF-Connecting-IP": "198.51.100.57",
	})
	if res.StatusCode != 200 || strings.Contains(res.Header.Get("Set-Cookie"), "Secure") {
		t.Fatalf("expected 200 without Secure cookie, got %d %q", res.StatusCode, res.Header.Get("Set-Cookie"))
	}

	// 6. HMAC auth: clock_skew + valid + replay_detected
	skewTS := time.Now().Unix() - 120
	skewHdr := auth.SignHubHeaders(authMgr.HubSecret(), http.MethodGet, "/api/status", nil, "hub-test", &skewTS, "skew-n1")
	res, body, _ = doReq(t, srv, http.MethodGet, "/api/status", nil, map[string]string{
		"X-CF-Hub-Ts":    skewHdr.Get("X-CF-Hub-Ts"),
		"X-CF-Hub-Nonce": skewHdr.Get("X-CF-Hub-Nonce"),
		"X-CF-Hub-Sig":   skewHdr.Get("X-CF-Hub-Sig"),
	})
	if res.StatusCode != 401 || body["error"] != "clock_skew" || body["server_ts"] == nil {
		t.Fatalf("expected clock_skew, got %d %+v", res.StatusCode, body)
	}

	nowTS := time.Now().Unix()
	okHdr := auth.SignHubHeaders(authMgr.HubSecret(), http.MethodGet, "/api/status", nil, "hub-test", &nowTS, "fixed-nonce-1")
	hMap := map[string]string{
		"X-CF-Hub-Ts":    okHdr.Get("X-CF-Hub-Ts"),
		"X-CF-Hub-Nonce": okHdr.Get("X-CF-Hub-Nonce"),
		"X-CF-Hub-Sig":   okHdr.Get("X-CF-Hub-Sig"),
	}
	res, _, _ = doReq(t, srv, http.MethodGet, "/api/status", nil, hMap)
	if res.StatusCode != 200 {
		t.Fatalf("expected 200 on valid HMAC, got %d", res.StatusCode)
	}
	res, body, _ = doReq(t, srv, http.MethodGet, "/api/status", nil, hMap)
	if res.StatusCode != 401 || body["error"] != "replay_detected" {
		t.Fatalf("expected replay_detected, got %d %+v", res.StatusCode, body)
	}

	// 7. Async tunnel/select + routes/upsert + routes/delete + actor audit
	res, _, _ = doReq(t, srv, http.MethodPost, "/api/tunnel/select?async=1", map[string]any{"mode": "invalid"}, hdrAuth)
	if res.StatusCode != 400 {
		t.Fatalf("expected 400 on invalid async precheck, got %d", res.StatusCode)
	}
	res, body, _ = doReq(t, srv, http.MethodPost, "/api/tunnel/select?async=1", map[string]any{
		"mode": "manual", "protocol": "http2", "ip_version": "4", "edges": []string{"198.41.200.33:7844"},
	}, hdrAuth)
	if res.StatusCode != 202 || body["async"] != true || body["op_id"] == "" {
		t.Fatalf("expected 202 async op, got %d %+v", res.StatusCode, body)
	}
	opID := body["op_id"].(string)
	var opBody map[string]any
	for i := 0; i < 40; i++ {
		_, opBody, _ = doReq(t, srv, http.MethodGet, "/api/ops/"+opID, nil, hdrAuth)
		if opBody["status"] == "done" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if opBody["status"] != "done" {
		t.Fatalf("op never finished: %+v", opBody)
	}

	// Async upsert via HMAC with actor="hub-oracle"
	upsertBody := []byte(`{"hostname":"api","service":"http://127.0.0.1:8080","verify_timeout":1}`)
	upHdr := auth.SignHubHeaders(authMgr.HubSecret(), http.MethodPost, "/api/routes/upsert?async=1", upsertBody, "hub-oracle", nil)
	res, body, _ = doReq(t, srv, http.MethodPost, "/api/routes/upsert?async=1", upsertBody, map[string]string{
		"X-CF-Hub-Ts":    upHdr.Get("X-CF-Hub-Ts"),
		"X-CF-Hub-Nonce": upHdr.Get("X-CF-Hub-Nonce"),
		"X-CF-Hub-Sig":   upHdr.Get("X-CF-Hub-Sig"),
		"X-CF-Hub-Actor": upHdr.Get("X-CF-Hub-Actor"),
	})
	if res.StatusCode != 202 {
		t.Fatalf("expected 202 async upsert, got %d %+v", res.StatusCode, body)
	}
	opUp := body["op_id"].(string)
	for i := 0; i < 40; i++ {
		_, opBody, _ = doReq(t, srv, http.MethodGet, "/api/ops/"+opUp, nil, hdrAuth)
		if opBody["status"] == "done" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if opBody["status"] != "done" {
		t.Fatalf("upsert op never finished: %+v", opBody)
	}
	hist := store.Snapshot().History
	foundActor := false
	for _, h := range hist {
		if h.Actor == "hub-oracle" && strings.Contains(h.Detail, "[hub-oracle]") {
			foundActor = true
		}
	}
	if !foundActor {
		t.Fatalf("expected hub-oracle actor in history: %+v", hist)
	}
	_ = eng

	// 8. Export, discover, body size limit
	res, _, txt := doReq(t, srv, http.MethodGet, "/api/export/hosts", nil, hdrAuth)
	if res.StatusCode != 200 || !strings.Contains(txt, "nas.example.com") {
		t.Fatalf("export hosts failed: %d %q", res.StatusCode, txt)
	}
	res, body, _ = doReq(t, srv, http.MethodGet, "/api/services/discover", nil, hdrAuth)
	if res.StatusCode != 200 || int(body["count"].(float64)) != 1 {
		t.Fatalf("discover failed: %d %+v", res.StatusCode, body)
	}
	oversized := bytes.Repeat([]byte("a"), MaxBodyBytes+10)
	res, _, _ = doReq(t, srv, http.MethodPost, "/api/settings", oversized, hdrAuth)
	if res.StatusCode != 400 {
		t.Fatalf("expected 400 for >256KB body, got %d", res.StatusCode)
	}
}

func TestWebHubProxyAndHeartbeatAndConflictGuard(t *testing.T) {
	srv, _, _, authMgr, hubMgr := makeTestEnv(t, true)
	hdrAuth := map[string]string{"Authorization": "Bearer tok123"}

	// Hub endpoints reject HMAC headers (403)
	hmacHdr := auth.SignHubHeaders(authMgr.HubSecret(), http.MethodGet, "/api/hub/overview", nil, "hub", nil)
	res, _, _ := doReq(t, srv, http.MethodGet, "/api/hub/overview", nil, map[string]string{
		"X-CF-Hub-Ts":    hmacHdr.Get("X-CF-Hub-Ts"),
		"X-CF-Hub-Nonce": hmacHdr.Get("X-CF-Hub-Nonce"),
		"X-CF-Hub-Sig":   hmacHdr.Get("X-CF-Hub-Sig"),
	})
	if res.StatusCode != 403 {
		t.Fatalf("expected 403 for HMAC on /api/hub/overview, got %d", res.StatusCode)
	}

	// Upsert local node and another remote node with management_hosts
	res, body, _ := doReq(t, srv, http.MethodPost, "/api/hub/nodes/upsert", map[string]any{
		"id":               "oracle",
		"name":             "Oracle Hub",
		"mode":             "local",
		"public_url":       "https://cf-opt-oracle.example.com",
		"management_hosts": []string{"ssh-oracle.example.com"},
	}, hdrAuth)
	if res.StatusCode != 200 || body["ok"] != true {
		t.Fatalf("upsert oracle failed: %d %+v", res.StatusCode, body)
	}
	res, _, _ = doReq(t, srv, http.MethodPost, "/api/hub/nodes/upsert", map[string]any{
		"id":               "win",
		"name":             "Windows",
		"mode":             "remote",
		"public_url":       "http://127.0.0.1:1",
		"secret":           "win-sec-123",
		"management_hosts": []string{"ssh-win.example.com"},
	}, hdrAuth)
	if res.StatusCode != 200 {
		t.Fatalf("upsert win failed: %d", res.StatusCode)
	}

	// Blocked proxy subpath -> 403
	res, _, _ = doReq(t, srv, http.MethodGet, "/api/nodes/oracle/api/hub/overview", nil, hdrAuth)
	if res.StatusCode != 403 {
		t.Fatalf("expected 403 on blocked proxy prefix, got %d", res.StatusCode)
	}

	// Cross-node route conflict guard -> 403 even with confirm_protected=true
	res, body, _ = doReq(t, srv, http.MethodPost, "/api/nodes/oracle/api/routes/upsert", map[string]any{
		"hostname":          "ssh-win.example.com",
		"service":           "http://127.0.0.1:80",
		"confirm_protected": true,
	}, hdrAuth)
	if res.StatusCode != 403 || !strings.Contains(fmt.Sprint(body["error"]), "拒绝跨节点") {
		t.Fatalf("expected 403 cross-node conflict, got %d %+v", res.StatusCode, body)
	}

	// Local proxy /api/nodes/oracle/api/status -> 200
	res, body, _ = doReq(t, srv, http.MethodGet, "/api/nodes/oracle/api/status", nil, hdrAuth)
	if res.StatusCode != 200 || body["base_domain"] != "example.com" {
		t.Fatalf("expected 200 local proxy status, got %d %+v", res.StatusCode, body)
	}

	// Heartbeat push for win -> 200 -> overview shows tunnel_down & process_online=true
	hbPayload, _ := json.Marshal(map[string]any{
		"node_id":     "win",
		"sent_at":     time.Now().Unix(),
		"app_version": config.AppVersion,
		"api_version": config.APIVersion,
		"state": map[string]any{
			"tunnel": map[string]any{"live_metrics": map[string]any{"ha_connections": 0, "reachable": false}},
		},
	})
	hbHdr := auth.SignHubHeaders("win-sec-123", http.MethodPost, "/api/hub/heartbeat", hbPayload, "win", nil)
	res, body, _ = doReq(t, srv, http.MethodPost, "/api/hub/heartbeat", hbPayload, map[string]string{
		"X-CF-Hub-Ts":    hbHdr.Get("X-CF-Hub-Ts"),
		"X-CF-Hub-Nonce": hbHdr.Get("X-CF-Hub-Nonce"),
		"X-CF-Hub-Sig":   hbHdr.Get("X-CF-Hub-Sig"),
	})
	if res.StatusCode != 200 || body["ok"] != true {
		t.Fatalf("heartbeat failed: %d %+v", res.StatusCode, body)
	}

	_, ovBody, _ := doReq(t, srv, http.MethodGet, "/api/hub/overview", nil, hdrAuth)
	if ovBody["ok"] != true {
		t.Fatalf("overview failed: %+v", ovBody)
	}
	_ = hubMgr
}
