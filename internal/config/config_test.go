package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseEnvText(t *testing.T) {
	raw := "\r\n# comment\r\n" +
		"export CF_OPT_PASSWORD=\"pass\\\"123\"\r\n" +
		"CF_OPT_TOKEN='tok=123'\r\n" +
		"CF_OPT_BASE_DOMAIN=example.com\r\n" +
		"INVALID_LINE_WITHOUT_EQUALS\r\n" +
		"   CF_OPT_HUB_SECRET = deadbeef1234  \r\n"

	parsed := ParseEnvText(raw)
	if parsed["CF_OPT_PASSWORD"] != `pass\"123` {
		t.Fatalf("unexpected password: %q", parsed["CF_OPT_PASSWORD"])
	}
	if parsed["CF_OPT_TOKEN"] != "tok=123" {
		t.Fatalf("unexpected token: %q", parsed["CF_OPT_TOKEN"])
	}
	if parsed["CF_OPT_BASE_DOMAIN"] != "example.com" {
		t.Fatalf("unexpected base_domain: %q", parsed["CF_OPT_BASE_DOMAIN"])
	}
	if parsed["CF_OPT_HUB_SECRET"] != "deadbeef1234" {
		t.Fatalf("unexpected hub_secret: %q", parsed["CF_OPT_HUB_SECRET"])
	}
	if _, ok := parsed["INVALID_LINE_WITHOUT_EQUALS"]; ok {
		t.Fatalf("invalid line should be ignored")
	}
}

func TestLoadWithOptionsAndPrecedence(t *testing.T) {
	tmp := t.TempDir()
	env1 := filepath.Join(tmp, "base.env")
	env2 := filepath.Join(tmp, "auth.env")

	if err := os.WriteFile(env1, []byte(
		"CF_OPT_BASE_DOMAIN=First.Example.com/\r\n"+
			"CF_OPT_PORT=19000\r\n"+
			"CF_OPT_PASSWORD=from_base\r\n"+
			"CF_OPT_LOCAL_TOKEN_ONLY=false\r\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(env2, []byte(
		"CF_OPT_PASSWORD=from_auth\n"+
			"CF_OPT_TOKEN=tok_from_auth\n"+
			"CF_OPT_PROTECTED_HOSTS=cf-opt.example.com, extra.example.com\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}

	envMap := map[string]string{
		"CF_OPT_BASE_DOMAIN": "Override.Net",
		"CF_OPT_RUNTIME":     "native",
	}
	inDocker := false
	cfg, err := Load(LoadOptions{
		InDocker:   &inDocker,
		RepoRoot:   tmp,
		EnvFiles:   []string{env1, env2},
		SkipBinRes: true,
		LookupEnv:  func(k string) (string, bool) { v, ok := envMap[k]; return v, ok },
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if cfg.BaseDomain != "override.net" {
		t.Fatalf("expected BaseDomain=override.net, got %q", cfg.BaseDomain)
	}
	if cfg.AppPort != 19000 {
		t.Fatalf("expected AppPort=19000 from env1, got %d", cfg.AppPort)
	}
	if cfg.Password != "from_auth" {
		t.Fatalf("expected Password=from_auth (later env file), got %q", cfg.Password)
	}
	if cfg.Token != "tok_from_auth" {
		t.Fatalf("expected Token=tok_from_auth, got %q", cfg.Token)
	}
	if cfg.LocalTokenOnly {
		t.Fatalf("expected LocalTokenOnly=false from env1")
	}
	if cfg.VerifyHost != "nas.override.net" {
		t.Fatalf("expected VerifyHost=nas.override.net, got %q", cfg.VerifyHost)
	}
	if len(cfg.ProtectedHosts) != 2 || cfg.ProtectedHosts[0] != "cf-opt.example.com" || cfg.ProtectedHosts[1] != "extra.example.com" {
		t.Fatalf("expected protected hosts from env2, got %v", cfg.ProtectedHosts)
	}
}

func TestEnsureHubSecretPreservesLinesAndPermissions(t *testing.T) {
	tmp := t.TempDir()
	authPath := filepath.Join(tmp, "auth.env")
	if err := os.WriteFile(authPath, []byte("CF_OPT_PASSWORD=pass123\nCF_OPT_TOKEN=tok123\nCF_OPT_COOKIE_SECRET=csec123\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	t.Setenv("CF_OPT_HUB_SECRET", "")
	gen1, err := EnsureHubSecret(authPath)
	if err != nil {
		t.Fatalf("EnsureHubSecret: %v", err)
	}
	if len(gen1) != 64 {
		t.Fatalf("expected 64-char hex secret, got len=%d (%q)", len(gen1), gen1)
	}
	contentBytes, err := os.ReadFile(authPath)
	if err != nil {
		t.Fatal(err)
	}
	content := string(contentBytes)
	if !strings.Contains(content, "CF_OPT_PASSWORD=pass123") ||
		!strings.Contains(content, "CF_OPT_TOKEN=tok123") ||
		!strings.Contains(content, "CF_OPT_HUB_SECRET="+gen1) {
		t.Fatalf("unexpected auth.env content:\n%s", content)
	}

	info, err := os.Stat(authPath)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected mode 0600, got %#o", perm)
	}

	// Second call with empty env reuses existing secret.
	t.Setenv("CF_OPT_HUB_SECRET", "")
	gen2, err := EnsureHubSecret(authPath)
	if err != nil {
		t.Fatal(err)
	}
	if gen2 != gen1 {
		t.Fatalf("expected reused secret %q, got %q", gen1, gen2)
	}

	// Explicit env override updates auth.env atomically.
	override := "abcdef0123456789abcdef0123456789"
	gen3, err := EnsureHubSecret(authPath, override)
	if err != nil {
		t.Fatal(err)
	}
	if gen3 != override {
		t.Fatalf("expected override %q, got %q", override, gen3)
	}
	updatedBytes, err := os.ReadFile(authPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(updatedBytes), "CF_OPT_HUB_SECRET="+override) {
		t.Fatalf("expected updated auth.env to contain override, got:\n%s", string(updatedBytes))
	}
}

func TestStateStoreMergeAndDTOContract(t *testing.T) {
	tmp := t.TempDir()
	statePath := filepath.Join(tmp, "state.json")

	// Partial state on disk with stale scanning=true flags.
	partial := `{
  "settings": {"tunnel_interval_min": 45},
  "eyeball": {"scanning": true, "active_ip": "104.16.1.1"},
  "tunnel": {"scanning": true, "protocol": "http2"}
}`
	if err := os.WriteFile(statePath, []byte(partial), 0o600); err != nil {
		t.Fatal(err)
	}

	store, err := NewStateStore(statePath)
	if err != nil {
		t.Fatalf("NewStateStore: %v", err)
	}
	snap := store.Snapshot()
	if snap.Settings.TunnelIntervalMin != 45 || snap.Settings.EyeballIntervalMin != 120 {
		t.Fatalf("deep merge failed: %+v", snap.Settings)
	}
	if snap.Eyeball.Scanning || snap.Tunnel.Scanning {
		t.Fatalf("scanning flags must reset to false on startup")
	}
	if snap.Eyeball.ActiveIP != "104.16.1.1" || snap.Tunnel.Protocol != "http2" {
		t.Fatalf("existing fields lost: eyeball=%+v tunnel=%+v", snap.Eyeball, snap.Tunnel)
	}

	// Verify DTO serialization rules: empty slices -> [], nil pointers -> null, unpopulated live_metrics -> {}, no HTML escaping.
	def := DefaultState()
	def.Eyeball.LastError = "a<b&c>d"
	raw, err := MarshalJSONNoEscape(def)
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	if strings.Contains(s, `\u0026`) || strings.Contains(s, `\u003c`) || strings.Contains(s, `\u003e`) {
		t.Fatalf("HTML escaping must be disabled: %s", s)
	}
	var generic map[string]any
	if err := json.Unmarshal(raw, &generic); err != nil {
		t.Fatal(err)
	}
	ey := generic["eyeball"].(map[string]any)
	if ey["active_rtt_ms"] != nil || ey["last_scan_at"] != nil {
		t.Fatalf("nullable numeric fields must serialize as null: %v", ey)
	}
	if cands, ok := ey["candidates"].([]any); !ok || len(cands) != 0 {
		t.Fatalf("candidates must serialize as []: %#v", ey["candidates"])
	}
	tun := generic["tunnel"].(map[string]any)
	if edges, ok := tun["active_edges"].([]any); !ok || len(edges) != 0 {
		t.Fatalf("active_edges must serialize as []: %#v", tun["active_edges"])
	}
	if lm, ok := tun["live_metrics"].(map[string]any); !ok || len(lm) != 0 {
		t.Fatalf("initial live_metrics must serialize as {}: %#v", tun["live_metrics"])
	}

	// History cap at 100 and actor prefix deduplication.
	for i := 0; i < 105; i++ {
		if err := store.AddHistory("tunnel", "scan", "[hub] test", true, "hub"); err != nil {
			t.Fatal(err)
		}
	}
	after := store.Snapshot()
	if len(after.History) != 100 {
		t.Fatalf("expected history capped at 100, got %d", len(after.History))
	}
	if after.History[0].Detail != "[hub] test" {
		t.Fatalf("actor prefix should not duplicate: %q", after.History[0].Detail)
	}
}
