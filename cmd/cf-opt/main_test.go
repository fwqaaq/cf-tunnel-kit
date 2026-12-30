package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"cf-tunnel-kit/internal/netutil"
)

func TestIsOptimizerAlias(t *testing.T) {
	if !isOptimizerAlias("/usr/local/bin/cf-optimizer") {
		t.Fatal("expected cf-optimizer to be recognized")
	}
	if !isOptimizerAlias(`C:\bin\cf-optimizer.exe`) {
		t.Fatal("expected cf-optimizer.exe to be recognized")
	}
	if isOptimizerAlias("/usr/local/bin/cf-opt") {
		t.Fatal("did not expect cf-opt to be optimizer alias")
	}
}

func TestServeRuntimeStartupAndShutdown(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	cfgDir := filepath.Join(tmp, "config")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "config.yml"), []byte("tunnel: test-tunnel\ningress:\n  - hostname: app.example.com\n    service: http://127.0.0.1:8080\n  - service: http_status:404\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	t.Setenv("CF_OPT_RUNTIME", "docker")
	t.Setenv("CF_OPT_DATA_DIR", dataDir)
	t.Setenv("CF_OPT_CONFIG_DIR", cfgDir)
	t.Setenv("CF_OPT_AUTH_FILE", filepath.Join(dataDir, "auth.env"))
	t.Setenv("CF_OPT_PORT", "0")
	t.Setenv("CF_OPT_DNS_PORT", "0")
	t.Setenv("CF_OPT_BASE_DOMAIN", "example.com")
	t.Setenv("CF_OPT_PASSWORD", "testpw")
	t.Setenv("CF_OPT_TOKEN", "testtok")
	t.Setenv("CF_OPT_COOKIE_SECRET", "testcsec")
	t.Setenv("CF_OPT_HUB_SECRET", "")
	t.Setenv("CF_OPT_HUB_ENABLED", "true")
	t.Setenv("CF_OPT_METRICS_URL", "http://127.0.0.1:1/metrics")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	readyCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- serveRuntime(ctx, readyCh)
	}()

	var addr string
	select {
	case addr = <-readyCh:
	case err := <-errCh:
		t.Fatalf("serveRuntime failed early: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for serveRuntime ready")
	}

	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", addr, err)
	}
	baseURL := "http://127.0.0.1:" + port
	client := netutil.NewDirectHTTPClient(3 * time.Second)

	// 1. /healthz
	resp, err := client.Get(baseURL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 /healthz, got %d", resp.StatusCode)
	}

	// 2. /api/status with Bearer token
	req, _ := http.NewRequest(http.MethodGet, baseURL+"/api/status", nil)
	req.Header.Set("Authorization", "Bearer testtok")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("GET /api/status: %v", err)
	}
	var stBody map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&stBody); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || stBody["ok"] != true {
		t.Fatalf("unexpected /api/status: code=%d body=%v", resp.StatusCode, stBody)
	}

	// 3. /api/hub/overview with Bearer token
	req2, _ := http.NewRequest(http.MethodGet, baseURL+"/api/hub/overview", nil)
	req2.Header.Set("Authorization", "Bearer testtok")
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatalf("GET /api/hub/overview: %v", err)
	}
	var ovBody map[string]any
	if err := json.NewDecoder(resp2.Body).Decode(&ovBody); err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || ovBody["ok"] != true {
		t.Fatalf("unexpected /api/hub/overview: code=%d body=%v", resp2.StatusCode, ovBody)
	}

	// 4. Close idle client connections (including any speculative dials) and verify clean shutdown
	client.CloseIdleConnections()
	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("expected nil shutdown error, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for serveRuntime shutdown")
	}
}
