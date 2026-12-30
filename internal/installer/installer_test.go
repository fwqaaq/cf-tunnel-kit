package installer

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"cf-tunnel-kit/internal/config"
)

func TestInstallerPlatformMatrixAndReleaseAssets(t *testing.T) {
	cases := []struct {
		sys, mach, wantOS, wantArch, wantCFD, wantCFST string
	}{
		{"Linux", "x86_64", "linux", "amd64", "cloudflared-linux-amd64", "cfst_linux_amd64.tar.gz"},
		{"linux", "aarch64", "linux", "arm64", "cloudflared-linux-arm64", "cfst_linux_arm64.tar.gz"},
		{"Darwin", "arm64", "darwin", "arm64", "cloudflared-darwin-arm64.tgz", "cfst_darwin_arm64.zip"},
		{"Windows", "AMD64", "windows", "amd64", "cloudflared-windows-amd64.exe", "cfst_windows_amd64.zip"},
		{"Windows", "ARM64", "windows", "arm64", "cloudflared-windows-amd64.exe", "cfst_windows_arm64.zip"},
	}
	for _, tc := range cases {
		osName, arch, err := DetectPlatform(tc.sys, tc.mach)
		if err != nil {
			t.Fatalf("DetectPlatform(%s,%s) failed: %v", tc.sys, tc.mach, err)
		}
		if osName != tc.wantOS || arch != tc.wantArch {
			t.Fatalf("got %s/%s, want %s/%s", osName, arch, tc.wantOS, tc.wantArch)
		}
		assets, err := ResolveReleaseAssets(osName, arch)
		if err != nil {
			t.Fatalf("ResolveReleaseAssets failed: %v", err)
		}
		if !strings.HasSuffix(assets.CloudflaredURL, tc.wantCFD) {
			t.Fatalf("unexpected cloudflared url %q (want suffix %q)", assets.CloudflaredURL, tc.wantCFD)
		}
		if assets.CFSTAsset != tc.wantCFST {
			t.Fatalf("got cfst asset %q, want %q", assets.CFSTAsset, tc.wantCFST)
		}
	}
}

func TestResolveMgmtHostAndEnsureAuthEnv(t *testing.T) {
	if got := ResolveMgmtHost("linux", "fwqaaq.com", ""); got != "cf-opt.fwqaaq.com" {
		t.Fatalf("unexpected linux mgmt host: %q", got)
	}
	if got := ResolveMgmtHost("windows", "fwqaaq.com", ""); got != "cf-opt-win.fwqaaq.com" {
		t.Fatalf("unexpected windows mgmt host: %q", got)
	}
	if got := ResolveMgmtHost("windows", "fwqaaq.com", "win-home"); got != "win-home.fwqaaq.com" {
		t.Fatalf("unexpected custom sub: %q", got)
	}
	if got := ResolveMgmtHost("windows", "fwqaaq.com", "win.fwqaaq.com"); got != "win.fwqaaq.com" {
		t.Fatalf("unexpected custom fqdn: %q", got)
	}

	root := t.TempDir()
	pwd1, authFile1, sec1, err := EnsureAuthEnv(root)
	if err != nil {
		t.Fatalf("EnsureAuthEnv failed: %v", err)
	}
	if pwd1 == "" || len(sec1) != 64 {
		t.Fatalf("unexpected generated secrets pwd=%q sec=%q", pwd1, sec1)
	}
	pwd2, authFile2, sec2, err := EnsureAuthEnv(root)
	if err != nil {
		t.Fatalf("second EnsureAuthEnv failed: %v", err)
	}
	if authFile1 != authFile2 || pwd1 != pwd2 || sec1 != sec2 {
		t.Fatalf("EnsureAuthEnv should be idempotent")
	}
}

func TestWriteProjectEnvAndFormatInstallSummary(t *testing.T) {
	root := t.TempDir()
	envPath, err := WriteProjectEnv(ProjectEnvOptions{
		RootDir:      root,
		OSName:       "windows",
		RuntimeMode:  "native",
		Domain:       "fwqaaq.com",
		TunnelName:   "win-tunnel",
		VerifyHost:   "cf-opt-win.fwqaaq.com",
		LANIP:        "192.168.1.50",
		Port:         18099,
		DNSPort:      18053,
		ManagedHosts: []string{"cf-opt-win.fwqaaq.com", "rdp.fwqaaq.com"},
		MgmtHost:     "cf-opt-win.fwqaaq.com",
		HubURL:       "https://cf-opt-oracle.fwqaaq.com/",
		NodeID:       "win",
	})
	if err != nil {
		t.Fatalf("WriteProjectEnv failed: %v", err)
	}

	m, err := config.ParseEnvFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	if m["CF_OPT_DESKTOP_MODE"] != "0" {
		t.Fatalf("windows native must set CF_OPT_DESKTOP_MODE=0, got %q", m["CF_OPT_DESKTOP_MODE"])
	}
	if m["CF_OPT_HUB_URL"] != "https://cf-opt-oracle.fwqaaq.com" || m["CF_OPT_NODE_ID"] != "win" {
		t.Fatalf("missing hub env keys: %+v", m)
	}
	if !strings.Contains(m["CF_OPT_PROTECTED_HOSTS"], "cf-opt-win.fwqaaq.com") {
		t.Fatalf("protected hosts missing mgmt host: %q", m["CF_OPT_PROTECTED_HOSTS"])
	}

	// PreserveExisting merges managed hosts without overwriting existing runtime/domain
	_, err = WriteProjectEnv(ProjectEnvOptions{
		RootDir:          root,
		OSName:           "windows",
		RuntimeMode:      "docker",
		Domain:           "other.com",
		TunnelName:       "other-tunnel",
		VerifyHost:       "other.com",
		LANIP:            "10.0.0.1",
		Port:             19000,
		DNSPort:          19053,
		ManagedHosts:     []string{"extra.fwqaaq.com"},
		MgmtHost:         "cf-opt-win.fwqaaq.com",
		PreserveExisting: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	m2, _ := config.ParseEnvFile(envPath)
	if m2["CF_OPT_RUNTIME"] != "native" || m2["CF_OPT_BASE_DOMAIN"] != "fwqaaq.com" {
		t.Fatalf("PreserveExisting overwrote runtime/domain: %+v", m2)
	}
	if m2["CF_OPT_MANAGED_HOSTS"] != "cf-opt-win.fwqaaq.com,rdp.fwqaaq.com,extra.fwqaaq.com" {
		t.Fatalf("unexpected merged managed hosts: %q", m2["CF_OPT_MANAGED_HOSTS"])
	}

	sum := FormatInstallSummary(SummaryOptions{
		OSName:      "windows",
		Arch:        "amd64",
		RuntimeMode: "native",
		TunnelName:  "win-tunnel",
		Domain:      "fwqaaq.com",
		MgmtHost:    "cf-opt-win.fwqaaq.com",
		Port:        18099,
		Password:    "secret-pw",
		AuthFile:    "/tmp/auth.env",
		HubSecret:   strings.Repeat("a", 64),
		CLIPath:     "cf-opt.cmd",
		ServiceMsg:  "Windows 计划任务已注册",
		HubURL:      "https://cf-opt-oracle.fwqaaq.com",
		NodeID:      "win",
	})
	for _, marker := range []string{
		"Node URL:    https://cf-opt-win.fwqaaq.com",
		"Secret:      " + strings.Repeat("a", 64),
		"CF_OPT_HUB_URL=https://cf-opt-oracle.fwqaaq.com",
		"CF_OPT_NODE_ID=win",
		"POST /api/hub/heartbeat",
	} {
		if !strings.Contains(sum, marker) {
			t.Fatalf("summary missing %q:\n%s", marker, sum)
		}
	}
}

func TestWaitHealthzAndInstallCLIWrapper(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	_, portStr, _ := strings.Cut(strings.TrimPrefix(srv.URL, "http://"), ":")
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}
	if !WaitHealthz(port, 3*time.Second) {
		t.Fatalf("expected WaitHealthz to succeed on port %d", port)
	}

	home := t.TempDir()
	t.Setenv("HOME", home)
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "build"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "build", "cf-opt"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	cliPath, err := InstallCLIWrapper("linux", root)
	if err != nil {
		t.Fatalf("InstallCLIWrapper failed: %v", err)
	}
	if cliPath != filepath.Join(home, ".local", "bin", "cf-opt") {
		t.Fatalf("unexpected cliPath %q", cliPath)
	}
	if _, err := os.Lstat(cliPath); err != nil {
		t.Fatalf("expected wrapper symlink at %q: %v", cliPath, err)
	}
}

func TestInstallStepSetupWithMockCloudflared(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script mock is Unix-only")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "build"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "optimizer", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "config", "cert.pem"), []byte("dummy-cert"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "config", "edge.env.example"), []byte("CF_PROTOCOL=auto\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "config", "11111111-1111-1111-1111-111111111111.json"), []byte(`{"AccountTag":"a"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "optimizer", "bin", "cfst"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	mockCFD := filepath.Join(root, "build", "cloudflared")
	if err := os.WriteFile(mockCFD, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "build", "cf-opt"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	rc := RunWithIO([]string{
		"--root", root,
		"--step", "setup",
		"--mode", "native",
		"--domain", "fwqaaq.com",
		"--node-id", "mac",
		"--hub-url", "https://cf-opt-oracle.fwqaaq.com",
		"--non-interactive",
	}, &out, &errBuf)
	if rc != 0 {
		t.Fatalf("install --step setup failed (%d): %s\n%s", rc, errBuf.String(), out.String())
	}
	if _, err := os.Stat(filepath.Join(root, ".env")); err != nil {
		t.Fatalf("expected .env to be created: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "config", "config.yml")); err != nil {
		t.Fatalf("expected config.yml to be created: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "optimizer", "state", "auth.env")); err != nil {
		t.Fatalf("expected auth.env to be created: %v", err)
	}
	if !strings.Contains(out.String(), "CF_OPT_HUB_URL=https://cf-opt-oracle.fwqaaq.com") {
		t.Fatalf("summary missing hub url:\n%s", out.String())
	}
}
