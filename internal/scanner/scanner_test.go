package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cf-tunnel-kit/internal/config"
	"cf-tunnel-kit/internal/netutil"
)

func TestParsePrometheusMetricsQUICAndHTTP2(t *testing.T) {
	quicSample := `
# HELP cloudflared_tunnel_ha_connections Count of active HA connections
cloudflared_tunnel_ha_connections 4
cloudflared_tunnel_total_requests 42
cloudflared_tunnel_request_errors 1
cloudflared_tunnel_server_locations{connection_id="1",edge_location="lax13"} 1
cloudflared_tunnel_server_locations{connection_id="0",edge_location="lax07"} 1
quic_client_smoothed_rtt{conn_index="0"} 180
quic_client_smoothed_rtt{conn_index="1"} 200
quic_client_min_rtt{conn_index="0"} 150.2
`
	m := ParsePrometheusMetrics(quicSample)
	if !m.Reachable || m.HAConnections != 4 {
		t.Fatalf("unexpected reachable/ha: %+v", m)
	}
	if m.TotalRequests != 42 || m.RequestErrors != 1 {
		t.Fatalf("unexpected request counts: %+v", m)
	}
	if m.ProtocolDetected != "quic" {
		t.Fatalf("expected quic, got %s", m.ProtocolDetected)
	}
	if m.AvgSmoothedRTTMS == nil || *m.AvgSmoothedRTTMS != 190.0 {
		t.Fatalf("expected avg_smoothed_rtt_ms=190.0, got %v", m.AvgSmoothedRTTMS)
	}
	if len(m.Locations) != 2 || m.Locations[0].ConnectionID != "0" || m.Locations[1].ConnectionID != "1" {
		t.Fatalf("locations not sorted/parsed properly: %+v", m.Locations)
	}

	// HTTP/2 case: no QUIC RTT metrics -> protocol=http2, avg_smoothed_rtt_ms=nil -> JSON null
	http2Sample := `
cloudflared_tunnel_ha_connections 4
cloudflared_tunnel_server_locations{connection_id="0",edge_location="hkg01"} 1
`
	m2 := ParsePrometheusMetrics(http2Sample)
	if m2.ProtocolDetected != "http2" {
		t.Fatalf("expected http2, got %s", m2.ProtocolDetected)
	}
	if m2.AvgSmoothedRTTMS != nil {
		t.Fatalf("expected nil AvgSmoothedRTTMS for http2, got %v", *m2.AvgSmoothedRTTMS)
	}
	raw, err := json.Marshal(m2)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	if !strings.Contains(string(raw), `"avg_smoothed_rtt_ms":null`) {
		t.Fatalf("expected avg_smoothed_rtt_ms:null in JSON, got %s", string(raw))
	}
}

func TestReadCloudflaredMetrics(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("cloudflared_tunnel_ha_connections 3\nquic_client_smoothed_rtt{conn_index=\"0\"} 120\n"))
	}))
	defer srv.Close()

	m := ReadCloudflaredMetrics(context.Background(), srv.URL, 2*time.Second)
	if !m.Reachable || m.HAConnections != 3 || m.AvgSmoothedRTTMS == nil || *m.AvgSmoothedRTTMS != 120.0 {
		t.Fatalf("unexpected ReadCloudflaredMetrics result: %+v", m)
	}

	srv.Close()
	mErr := ReadCloudflaredMetrics(context.Background(), srv.URL, 500*time.Millisecond)
	if mErr.Reachable || mErr.Error == "" {
		t.Fatalf("expected unreachable metrics after server close, got %+v", mErr)
	}
}

func TestSelectBestEdgesAndHysteresis(t *testing.T) {
	cands := []config.TunnelCandidate{
		{Region: "region1", Family: "v4", Endpoint: "198.41.192.1:7844", AvgMS: 170, JitterMS: 1, LossPct: 0, OK: true},
		{Region: "region1", Family: "v4", Endpoint: "198.41.192.2:7844", AvgMS: 175, JitterMS: 2, LossPct: 0, OK: true},
		{Region: "region2", Family: "v4", Endpoint: "198.41.200.1:7844", AvgMS: 172, JitterMS: 1, LossPct: 0, OK: true},
		{Region: "region2", Family: "v4", Endpoint: "198.41.200.2:7844", AvgMS: 180, JitterMS: 1, LossPct: 0, OK: true},
	}

	best := SelectBestEdges(cands, "4", 2)
	if len(best) != 2 || best[0].Region != "region1" || best[1].Region != "region2" {
		t.Fatalf("expected region1+region2 diversity, got %+v", best)
	}

	settings := config.Settings{
		TunnelImproveThresholdMS: 15.0,
		TunnelCooldownMin:        30,
		TunnelDegradedRTTMS:      280.0,
	}
	avg210 := 210.0
	liveOK := config.TunnelLiveMetrics{
		Populated:        true,
		Reachable:        true,
		HAConnections:    4,
		AvgSmoothedRTTMS: &avg210,
	}

	// Manual mode -> skip
	ok, _ := ShouldAutoSwitch(config.TunnelState{Mode: "manual", ActiveEdges: []string{"198.41.192.2:7844"}}, cands, best, liveOK, settings, 10000)
	if ok {
		t.Fatalf("expected manual mode to skip auto switch")
	}

	// Cooldown active -> skip
	lastSwitch := int64(9900)
	ok, reason := ShouldAutoSwitch(config.TunnelState{Mode: "auto", ActiveEdges: []string{"198.41.192.2:7844"}, LastSwitchAt: &lastSwitch}, cands, best, liveOK, settings, 10000)
	if ok || !strings.Contains(reason, "cooldown") {
		t.Fatalf("expected cooldown block, got ok=%v reason=%s", ok, reason)
	}

	// Cooldown expired, gain=4ms < threshold=15ms -> skip
	oldSwitch := int64(5000)
	ok, reason = ShouldAutoSwitch(config.TunnelState{Mode: "auto", ActiveEdges: []string{"198.41.192.2:7844"}, LastSwitchAt: &oldSwitch}, cands, best, liveOK, settings, 10000)
	if ok || !strings.Contains(reason, "threshold") {
		t.Fatalf("expected threshold block, got ok=%v reason=%s", ok, reason)
	}

	// Degraded live RTT overrides cooldown -> switch
	avg350 := 350.0
	liveDegRTT := config.TunnelLiveMetrics{Populated: true, Reachable: true, HAConnections: 4, AvgSmoothedRTTMS: &avg350}
	ok, _ = ShouldAutoSwitch(config.TunnelState{Mode: "auto", ActiveEdges: []string{"198.41.192.2:7844"}, LastSwitchAt: &lastSwitch}, cands, best, liveDegRTT, settings, 10000)
	if !ok {
		t.Fatalf("expected degraded live RTT to trigger switch")
	}

	// Degraded HA connections -> switch
	liveDegHA := config.TunnelLiveMetrics{Populated: true, Reachable: true, HAConnections: 1}
	ok, _ = ShouldAutoSwitch(config.TunnelState{Mode: "auto", ActiveEdges: []string{"198.41.192.2:7844"}, LastSwitchAt: &lastSwitch}, cands, best, liveDegHA, settings, 10000)
	if !ok {
		t.Fatalf("expected degraded HA connections to trigger switch")
	}
}

func TestRunEyeballScanWithFallbackAndScoring(t *testing.T) {
	tmpDir := t.TempDir()
	calls := 0
	runCFST := func(ctx context.Context, bin string, args []string, env []string) error {
		calls++
		// Verify proxy vars were stripped
		for _, kv := range env {
			if strings.HasPrefix(strings.ToUpper(kv), "HTTP_PROXY=") {
				t.Fatalf("expected HTTP_PROXY stripped from cfst env, got %s", kv)
			}
		}
		var outPath string
		for i := 0; i < len(args)-1; i++ {
			if args[i] == "-o" {
				outPath = args[i+1]
				break
			}
		}
		if calls == 1 {
			// Primary yields only 1 row -> triggers -dd fallback
			return os.WriteFile(outPath, []byte("IP 地址,已发送,已接收,丢包率,平均延迟,下载速度 (MB/s),地区码\n1.1.1.1,4,4,0.00%,45.2,0.00,N/A\n"), 0600)
		}
		// Fallback yields 3 rows
		csv := strings.Join([]string{
			"IP 地址,已发送,已接收,丢包率,平均延迟,下载速度 (MB/s),地区码",
			"104.16.1.1,4,4,0%,30.0,20.00,SJC",
			"104.16.1.2,4,4,25.0%,40.0,10.00,LAX",
			"104.16.1.3,4,4,0.00,50.0,60.00,HKG",
		}, "\n")
		return os.WriteFile(outPath, []byte(csv), 0600)
	}

	probeFn := func(ctx context.Context, ip, verifyHost string, timeout time.Duration, fallbackColo string) netutil.ProbeResult {
		switch ip {
		case "104.16.1.1":
			return netutil.ProbeResult{IP: ip, Family: "v4", OK: true, HTTPCode: 200, Colo: "SJC", ConnMS: 25, TLSMS: 45, TTFBMS: 200}
		case "104.16.1.2":
			return netutil.ProbeResult{IP: ip, Family: "v4", OK: false, HTTPCode: 0, Colo: fallbackColo, ConnMS: 9999, TLSMS: 9999, TTFBMS: 9999}
		case "104.16.1.3":
			// Speed 60 Mbps capped at 50*12=600 -> score = 300 - 600 = -300
			return netutil.ProbeResult{IP: ip, Family: "v4", OK: true, HTTPCode: 200, Colo: "HKG", ConnMS: 30, TLSMS: 55, TTFBMS: 300}
		default:
			return netutil.ProbeResult{IP: ip, Family: "v4", OK: true, HTTPCode: 200, Colo: "LAX", ConnMS: 50, TLSMS: 80, TTFBMS: 400}
		}
	}

	t.Setenv("HTTP_PROXY", "http://127.0.0.1:7890")
	cands := RunEyeballScan(context.Background(), EyeballScanOptions{
		VerifyHost: "nas.example.com",
		IPVersion:  "4",
		CFSTDir:    tmpDir,
		RunCFSTFn:  runCFST,
		ProbeFn:    probeFn,
		NowFn:      func() int64 { return 1700000000 },
	})

	if calls != 2 {
		t.Fatalf("expected 2 cfst calls (primary + -dd fallback), got %d", calls)
	}
	if len(cands) == 0 {
		t.Fatalf("expected non-empty candidates")
	}
	// 104.16.1.3 has score 300 - 600 = -300 -> must rank #1
	if cands[0].IP != "104.16.1.3" || cands[0].Score != -300.0 {
		t.Fatalf("expected 104.16.1.3 first with score -300.0, got %+v", cands[0])
	}
	// 104.16.1.2 failed -> must rank last with score 99999.0
	last := cands[len(cands)-1]
	if last.IP != "104.16.1.2" || last.OK || last.Score != 99999.0 {
		t.Fatalf("expected failed candidate last with score 99999.0, got %+v", last)
	}
	// SeedIPsV4 should be merged
	if len(cands) != 3+len(SeedIPsV4) {
		t.Fatalf("expected %d candidates (3 + %d seeds), got %d", 3+len(SeedIPsV4), len(SeedIPsV4), len(cands))
	}
	_ = filepath.Join(tmpDir, "ip.txt")
}

func TestScanTunnelEdgesWithMockDialAndLookup(t *testing.T) {
	lookupFn := func(ctx context.Context, host string) ([]net.IPAddr, error) {
		if strings.HasPrefix(host, "region1") {
			return []net.IPAddr{{IP: net.ParseIP("198.41.192.1")}, {IP: net.ParseIP("2606:4700:a8::1")}}, nil
		}
		return []net.IPAddr{{IP: net.ParseIP("198.41.200.1")}}, nil
	}

	dialFn := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if strings.HasPrefix(addr, "[2606:") {
			return nil, fmt.Errorf("v6 unreachable")
		}
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}

	cands := ScanTunnelEdges(context.Background(), TunnelScanOptions{
		Probes:   2,
		Timeout:  200 * time.Millisecond,
		LookupFn: lookupFn,
		DialFn:   dialFn,
	})
	if len(cands) != 3 {
		t.Fatalf("expected 3 unique candidates, got %d", len(cands))
	}
	// Last candidate should be the failed v6 one
	if cands[2].Family != "v6" || cands[2].OK || cands[2].LossPct != 100.0 {
		t.Fatalf("expected failed v6 candidate at end, got %+v", cands[2])
	}
	if FormatEdgeEndpoint("2606:4700:a8::1", 7844) != "[2606:4700:a8::1]:7844" {
		t.Fatalf("unexpected v6 endpoint formatting")
	}
}
