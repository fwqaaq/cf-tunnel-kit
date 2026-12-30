package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveAPIPathAndLoadToken(t *testing.T) {
	if got := ResolveAPIPath("/api/status", ""); got != "/api/status" {
		t.Fatalf("unexpected path: %q", got)
	}
	if got := ResolveAPIPath("/api/status", "nas"); got != "/api/nodes/nas/api/status" {
		t.Fatalf("unexpected node path: %q", got)
	}
	if got := ResolveAPIPath("/api/hub/overview", "nas"); got != "/api/hub/overview" {
		t.Fatalf("hub path should not be rewritten: %q", got)
	}
	if got := ResolveAPIPath("/api/nodes/x/api/status", "nas"); got != "/api/nodes/x/api/status" {
		t.Fatalf("nodes path should not be rewritten: %q", got)
	}

	tmp := t.TempDir()
	authPath := filepath.Join(tmp, "auth.env")
	if err := os.WriteFile(authPath, []byte("CF_OPT_TOKEN=filetok123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CF_OPT_TOKEN", "")
	if tok := LoadToken(authPath); tok != "filetok123" {
		t.Fatalf("expected filetok123, got %q", tok)
	}
	t.Setenv("CF_OPT_TOKEN", "envtok456")
	if tok := LoadToken(authPath); tok != "envtok456" {
		t.Fatalf("expected envtok456, got %q", tok)
	}
}

func TestCLISubcommandsEndToEnd(t *testing.T) {
	type recordedReq struct {
		Method string
		Path   string
		Auth   string
		Body   map[string]any
	}
	var last recordedReq

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		if len(raw) > 0 {
			_ = json.Unmarshal(raw, &body)
		}
		last = recordedReq{
			Method: r.Method,
			Path:   r.URL.Path,
			Auth:   r.Header.Get("Authorization"),
			Body:   body,
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/status" || r.URL.Path == "/api/nodes/nas/api/status":
			_, _ = w.Write([]byte(`{
				"lan_ip":"192.168.1.100",
				"dns_port":18053,
				"state":{
					"eyeball":{
						"mode":"auto","active_ip":"104.16.1.1","active_colo":"SJC","active_rtt_ms":42.5,"active_speed_mbps":22.5,
						"candidates":[{"ip":"104.16.1.1","colo":"SJC","ok":true,"http_code":200,"ttfb_ms":42.5,"speed_mbps":22.5}]
					},
					"tunnel":{
						"mode":"manual","protocol":"quic","ip_version":"4","active_edges":["198.41.200.33:7844"],
						"live_metrics":{"protocol_detected":"quic","locations":[{"location":"sin01"}],"ha_connections":4,"avg_smoothed_rtt_ms":38.2}
					}
				}
			}`))
		case r.URL.Path == "/api/scan":
			_, _ = w.Write([]byte(`{
				"tunnel":{"ok":true,"scanned":40,"decision":"hold","top_edges":[{"region":"region1","endpoint":"198.41.200.33:7844","avg_ms":35.1,"loss_pct":0}]},
				"eyeball":{"ok":true,"verified":10,"total":12,"switched":false}
			}`))
		case r.URL.Path == "/api/eyeball/select",
			r.URL.Path == "/api/tunnel/select",
			r.URL.Path == "/api/routes/upsert",
			r.URL.Path == "/api/nodes/nas/api/routes/upsert",
			r.URL.Path == "/api/routes/delete",
			r.URL.Path == "/api/hub/scan_all":
			_, _ = w.Write([]byte(`{"ok":true,"triggered":2}`))
		case r.URL.Path == "/api/export/clash":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("hosts:\n  'nas.example.com': 104.16.1.1\n"))
		case r.URL.Path == "/api/routes":
			_, _ = w.Write([]byte(`{"tunnel_name":"nas-tunnel","base_domain":"example.com","routes":[{"hostname":"cf-opt.example.com","service":"http://127.0.0.1:18099","protected":true,"no_tls_verify":true,"http_host_header":"cf-opt.local"}]}`))
		case r.URL.Path == "/api/services/discover":
			_, _ = w.Write([]byte(`{"count":2,"services":[{"category":"recommended","name":"fnOS","service":"http://127.0.0.1:5666","exposed_hostnames":["nas.example.com"]},{"category":"sensitive","name":"SSH","service":"ssh://127.0.0.1:22","exposed_hostnames":[]}]}`))
		case r.URL.Path == "/api/hub/overview":
			_, _ = w.Write([]byte(`{
				"counts":{"total":2,"online":1,"healthy":1,"degraded":0,"tunnel_down":1,"offline":0},
				"nodes":[
					{"id":"oracle","name":"Oracle","online":true,"heartbeat_fresh":true,"health":"healthy","app_version":"2.0.0","summary":{"ha_connections":4,"tunnel_rtt_ms":45.2,"eyeball_ip":"104.16.1.1","eyeball_speed_mbps":18.5}},
					{"id":"win","name":"Windows PC","online":false,"heartbeat_fresh":true,"health":"tunnel_down","app_version":"2.0.0","summary":{"ha_connections":0,"tunnel_rtt_ms":null,"eyeball_ip":null,"eyeball_speed_mbps":null}}
				]
			}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"ok":false,"error":"not found"}`))
		}
	}))
	defer srv.Close()

	cli := &Client{BaseURL: srv.URL, Token: "tok-test"}

	t.Run("status with --node after subcommand", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		rc := RunWithIO([]string{"status", "--node", "nas"}, &out, &errBuf, cli)
		if rc != 0 {
			t.Fatalf("expected rc=0, got %d stderr=%s", rc, errBuf.String())
		}
		if last.Path != "/api/nodes/nas/api/status" || last.Auth != "Bearer tok-test" {
			t.Fatalf("unexpected request: %+v", last)
		}
		if !strings.Contains(out.String(), "[Node: nas]") || !strings.Contains(out.String(), "104.16.1.1") || !strings.Contains(out.String(), "sin01") {
			t.Fatalf("unexpected status output:\n%s", out.String())
		}
	})

	t.Run("scan --no-switch", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		rc := RunWithIO([]string{"scan", "eyeball", "--no-switch"}, &out, &errBuf, cli)
		if rc != 0 {
			t.Fatalf("expected rc=0, got %d stderr=%s", rc, errBuf.String())
		}
		if last.Method != http.MethodGet {
			// scan calls POST /api/scan then GET /api/status for eyeball candidates
			t.Fatalf("expected GET /api/status follow-up, got %+v", last)
		}
		if !strings.Contains(out.String(), "[Eyeball IP]") || !strings.Contains(out.String(), "104.16.1.1") {
			t.Fatalf("unexpected scan output:\n%s", out.String())
		}
	})

	t.Run("use-eyeball and use-tunnel", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		if rc := RunWithIO([]string{"use-eyeball", "auto"}, &out, &errBuf, cli); rc != 0 {
			t.Fatalf("use-eyeball auto failed: %d %s", rc, errBuf.String())
		}
		if last.Body["mode"] != "auto" {
			t.Fatalf("expected mode=auto, got %+v", last.Body)
		}

		out.Reset()
		if rc := RunWithIO([]string{"use-tunnel", "198.41.200.33:7844", "--protocol", "quic", "--ip-version", "4"}, &out, &errBuf, cli); rc != 0 {
			t.Fatalf("use-tunnel failed: %d %s", rc, errBuf.String())
		}
		if last.Body["mode"] != "manual" || last.Body["protocol"] != "quic" || last.Body["ip_version"] != "4" {
			t.Fatalf("unexpected use-tunnel payload: %+v", last.Body)
		}
	})

	t.Run("export clash", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		if rc := RunWithIO([]string{"export", "clash"}, &out, &errBuf, cli); rc != 0 {
			t.Fatalf("export failed: %d %s", rc, errBuf.String())
		}
		if !strings.Contains(out.String(), "nas.example.com") {
			t.Fatalf("unexpected export output: %s", out.String())
		}
	})

	t.Run("routes list discover set delete", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		if rc := RunWithIO([]string{"routes", "list"}, &out, &errBuf, cli); rc != 0 {
			t.Fatalf("routes list failed: %d", rc)
		}
		if !strings.Contains(out.String(), "PROTECTED") || !strings.Contains(out.String(), "noTLSVerify") {
			t.Fatalf("unexpected routes list: %s", out.String())
		}

		out.Reset()
		if rc := RunWithIO([]string{"routes", "discover"}, &out, &errBuf, cli); rc != 0 {
			t.Fatalf("routes discover failed: %d", rc)
		}
		if strings.Contains(out.String(), "SSH") {
			t.Fatalf("default discover should hide sensitive services: %s", out.String())
		}

		out.Reset()
		if rc := RunWithIO([]string{"routes", "discover", "--all"}, &out, &errBuf, cli); rc != 0 {
			t.Fatalf("routes discover --all failed: %d", rc)
		}
		if !strings.Contains(out.String(), "SSH") {
			t.Fatalf("discover --all should show sensitive services: %s", out.String())
		}

		out.Reset()
		if rc := RunWithIO([]string{"--node", "nas", "routes", "set", "app.example.com", "http://127.0.0.1:8080", "--no-dns", "--overwrite-dns", "--no-tls-verify", "--host-header", "app.local", "--yes"}, &out, &errBuf, cli); rc != 0 {
			t.Fatalf("routes set failed: %d %s", rc, errBuf.String())
		}
		if last.Path != "/api/nodes/nas/api/routes/upsert" || last.Body["bind_dns"] != false || last.Body["confirm_protected"] != true {
			t.Fatalf("unexpected routes set req: %+v", last)
		}

		out.Reset()
		if rc := RunWithIO([]string{"routes", "delete", "app.example.com", "--yes"}, &out, &errBuf, cli); rc != 0 {
			t.Fatalf("routes delete failed: %d %s", rc, errBuf.String())
		}
		if last.Path != "/api/routes/delete" || last.Body["confirm_protected"] != true {
			t.Fatalf("unexpected routes delete req: %+v", last)
		}
	})

	t.Run("hub overview and scan-all", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		if rc := RunWithIO([]string{"hub", "overview"}, &out, &errBuf, cli); rc != 0 {
			t.Fatalf("hub overview failed: %d", rc)
		}
		s := out.String()
		if !strings.Contains(s, "隧道中断=1") || !strings.Contains(s, "进程在线") || !strings.Contains(s, "tunnel_down") {
			t.Fatalf("unexpected hub overview table:\n%s", s)
		}

		out.Reset()
		if rc := RunWithIO([]string{"hub", "overview", "--json"}, &out, &errBuf, cli); rc != 0 {
			t.Fatalf("hub overview --json failed: %d", rc)
		}
		if !strings.Contains(out.String(), `"counts"`) {
			t.Fatalf("expected json output, got %s", out.String())
		}

		out.Reset()
		if rc := RunWithIO([]string{"hub", "scan-all", "eyeball", "--no-switch"}, &out, &errBuf, cli); rc != 0 {
			t.Fatalf("hub scan-all failed: %d", rc)
		}
		if last.Path != "/api/hub/scan_all" || last.Body["target"] != "eyeball" || last.Body["auto_switch"] != false {
			t.Fatalf("unexpected hub scan-all req: %+v", last)
		}
	})
}
