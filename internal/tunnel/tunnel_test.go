package tunnel

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cf-tunnel-kit/internal/config"
	"cf-tunnel-kit/internal/runtime"
)

type fakeController struct {
	restarts      int
	failRestartAt int // 1-based; 0 means never fail
	lastTarget    string
}

func (f *fakeController) Mode() string          { return "docker" }
func (f *fakeController) Start() (bool, string) { return true, "ok" }
func (f *fakeController) Stop()                 {}
func (f *fakeController) ListContainers() []runtime.ContainerInfo {
	return nil
}
func (f *fakeController) RestartContainer(name string, _ int) (bool, string) {
	f.restarts++
	f.lastTarget = name
	if f.failRestartAt > 0 && f.restarts == f.failRestartAt {
		return false, "mock restart error"
	}
	return true, "restarted"
}

func TestRenderEdgeEnvValidation(t *testing.T) {
	out, err := RenderEdgeEnv("http2", "4", []string{"198.41.200.33:7844", "[2606:4700:a8::1]:7844"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := "CF_PROTOCOL=http2\nCF_EDGE_IP_VERSION=4\nCF_EDGES=198.41.200.33:7844,[2606:4700:a8::1]:7844\n"
	if out != want {
		t.Fatalf("got:\n%s\nwant:\n%s", out, want)
	}

	if _, err := RenderEdgeEnv("grpc", "4", nil); err == nil {
		t.Fatalf("expected error for invalid protocol")
	}
	if _, err := RenderEdgeEnv("auto", "5", nil); err == nil {
		t.Fatalf("expected error for invalid ip_version")
	}
	if _, err := RenderEdgeEnv("auto", "auto", []string{"not-an-endpoint"}); err == nil {
		t.Fatalf("expected error for invalid endpoint")
	}
}

func TestTunnelManagerSuccessAndRollback(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := config.NewStateStore(filepath.Join(tmpDir, "state.json"))
	if err != nil {
		t.Fatalf("NewStateStore failed: %v", err)
	}

	ctrl := &fakeController{}
	mgr := NewTunnelManager(tmpDir, ctrl, "http://127.0.0.1:20241/metrics", "nas.example.com", "cloudflared")
	mgr.VerifyTimeout = 2 * time.Second
	mgr.SleepFn = func(time.Duration) {}
	mgr.MetricsReader = func(context.Context, string, time.Duration) config.TunnelLiveMetrics {
		return config.TunnelLiveMetrics{Populated: true, Reachable: true, HAConnections: 4}
	}
	mgr.HTTPProber = func(context.Context, string, string, int) (bool, int) {
		return true, 200
	}

	res := mgr.Apply(context.Background(), store, "manual", "quic", "4", []string{"198.41.200.33:7844"}, "test-apply", "hub")
	if !res.OK || res.RolledBack {
		t.Fatalf("expected apply success, got %+v", res)
	}
	raw, err := os.ReadFile(mgr.EdgeEnvPath)
	if err != nil {
		t.Fatalf("read edge.env failed: %v", err)
	}
	if !strings.Contains(string(raw), "CF_EDGES=198.41.200.33:7844") {
		t.Fatalf("unexpected edge.env: %s", string(raw))
	}

	// Now apply bad config that fails HTTPS probe -> must roll back to previous 198.41.200.33:7844
	ctrl2 := &fakeController{}
	mgrFail := NewTunnelManager(tmpDir, ctrl2, "http://127.0.0.1:20241/metrics", "nas.example.com", "cloudflared")
	mgrFail.VerifyTimeout = 40 * time.Millisecond
	mgrFail.SleepFn = func(time.Duration) { time.Sleep(10 * time.Millisecond) }
	mgrFail.MetricsReader = func(context.Context, string, time.Duration) config.TunnelLiveMetrics {
		return config.TunnelLiveMetrics{Populated: true, Reachable: true, HAConnections: 4}
	}
	mgrFail.HTTPProber = func(context.Context, string, string, int) (bool, int) {
		return false, 0
	}

	res2 := mgrFail.Apply(context.Background(), store, "manual", "http2", "4", []string{"198.51.100.1:7844"}, "bad-apply", "hub")
	if res2.OK || !res2.RolledBack {
		t.Fatalf("expected rollback, got %+v", res2)
	}
	if ctrl2.restarts != 2 {
		t.Fatalf("expected 2 restarts (apply + rollback), got %d", ctrl2.restarts)
	}
	restored, err := os.ReadFile(mgrFail.EdgeEnvPath)
	if err != nil {
		t.Fatalf("read restored edge.env failed: %v", err)
	}
	if !strings.Contains(string(restored), "CF_PROTOCOL=quic") || !strings.Contains(string(restored), "198.41.200.33:7844") {
		t.Fatalf("edge.env not restored to previous config: %s", string(restored))
	}
	snap := store.Snapshot()
	if snap.Tunnel.LastRollbackAt == nil {
		t.Fatalf("expected LastRollbackAt populated")
	}
}

func TestConfigYMLFidelityAndValidators(t *testing.T) {
	h1, w1, err := NormalizeHostname("sub", "example.com")
	if err != nil || h1 != "sub.example.com" || w1 != "" {
		t.Fatalf("unexpected normalize result: h=%s w=%s err=%v", h1, w1, err)
	}
	h2, w2, err := NormalizeHostname("a.b.example.com", "example.com")
	if err != nil || h2 != "a.b.example.com" || !strings.Contains(w2, "Universal SSL") {
		t.Fatalf("expected multi-level SSL warning, got h=%s w=%s err=%v", h2, w2, err)
	}
	if _, _, err := NormalizeHostname("foo.other.com", "example.com"); err == nil {
		t.Fatalf("expected error for wrong base domain")
	}

	svc, err := ValidateServiceURL("https://127.0.0.1:5667")
	if err != nil || svc != "https://127.0.0.1:5667" {
		t.Fatalf("unexpected ValidateServiceURL: %s err=%v", svc, err)
	}
	if _, err := ValidateServiceURL("ssh://127.0.0.1"); err == nil {
		t.Fatalf("expected error for ssh without port")
	}
	if _, err := ValidateServiceURL("ftp://127.0.0.1:21"); err == nil {
		t.Fatalf("expected error for disallowed scheme")
	}

	sampleYML := strings.Join([]string{
		"tunnel: 00000000-0000-0000-0000-000000000000",
		"credentials-file: /etc/cloudflared/00000000-0000-0000-0000-000000000000.json",
		"warp-routing:",
		"  enabled: true",
		"ingress:",
		"  - hostname: nas.example.com",
		"    service: http://127.0.0.1:5666",
		"  - hostname: tls.example.com",
		"    service: https://127.0.0.1:5667",
		"    originRequest:",
		"      noTLSVerify: true",
		"      httpHostHeader: nas.local",
		"  - service: http_status:404",
	}, "\n")

	parsed := ParseConfigYML(sampleYML)
	if parsed.Tunnel != "00000000-0000-0000-0000-000000000000" {
		t.Fatalf("unexpected tunnel: %s", parsed.Tunnel)
	}
	if len(parsed.ExtraTop) != 2 || parsed.ExtraTop[0] != "warp-routing:" {
		t.Fatalf("extra_top not preserved: %+v", parsed.ExtraTop)
	}
	if len(parsed.Routes) != 2 || !parsed.Routes[1].NoTLSVerify || parsed.Routes[1].HTTPHostHeader != "nas.local" {
		t.Fatalf("routes not parsed accurately: %+v", parsed.Routes)
	}
	rendered := RenderConfigYML(parsed)
	if !strings.Contains(rendered, "warp-routing:") || !strings.Contains(rendered, "http_status:404") {
		t.Fatalf("rendered yaml missing preserved sections:\n%s", rendered)
	}
	reparsed := ParseConfigYML(rendered)
	if len(reparsed.Routes) != 2 || reparsed.Routes[1].HTTPHostHeader != "nas.local" {
		t.Fatalf("round-trip failed: %+v", reparsed)
	}
}

func TestParseArgoCertAndRemotePayloadAndProbeService(t *testing.T) {
	tmpDir := t.TempDir()
	certPath := filepath.Join(tmpDir, "cert.pem")
	tokenJSON, _ := json.Marshal(map[string]string{
		"accountID": "acc123",
		"tunnelID":  "11111111-1111-1111-1111-111111111111",
		"apiToken":  "tok456",
		"zoneID":    "z789",
	})
	pem := "-----BEGIN ARGO TUNNEL TOKEN-----\n" + base64.StdEncoding.EncodeToString(tokenJSON) + "\n-----END ARGO TUNNEL TOKEN-----\n"
	if err := os.WriteFile(certPath, []byte(pem), 0600); err != nil {
		t.Fatalf("write cert.pem failed: %v", err)
	}

	info := ParseArgoCertToken(certPath)
	if info == nil || info.AccountTag != "acc123" || info.APIToken != "tok456" {
		t.Fatalf("unexpected ParseArgoCertToken: %+v", info)
	}

	parsed := ConfigYML{
		Routes: []IngressRule{
			{Hostname: "app.example.com", Service: "https://127.0.0.1:8443", NoTLSVerify: true, HTTPHostHeader: "app.local"},
		},
	}
	payload := BuildRemoteIngressPayload(parsed, map[string]any{"warp-routing": map[string]any{"enabled": true}})
	cfgMap := payload["config"].(map[string]any)
	if cfgMap["warp-routing"] == nil {
		t.Fatalf("expected warp-routing preserved in remote payload")
	}
	ingress := cfgMap["ingress"].([]map[string]any)
	if len(ingress) != 2 || ingress[1]["service"] != "http_status:404" {
		t.Fatalf("unexpected ingress payload: %+v", ingress)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	probe := ProbeService(context.Background(), srv.URL, 2*time.Second)
	if !probe.OK || !probe.TCP || probe.HTTPCode != http.StatusOK {
		t.Fatalf("unexpected ProbeService result: %+v", probe)
	}
}
