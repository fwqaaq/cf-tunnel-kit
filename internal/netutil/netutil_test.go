package netutil

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCleanDirectEnvAndDirectHTTPClient(t *testing.T) {
	// Ensure CleanDirectEnv removes all proxy variables case-insensitively.
	in := []string{
		"PATH=/usr/bin",
		"http_proxy=http://127.0.0.1:7890",
		"HTTPS_PROXY=http://127.0.0.1:7890",
		"ALL_PROXY=socks5://127.0.0.1:7891",
		"NO_PROXY=localhost",
		"HOME=/tmp",
	}
	out := CleanDirectEnv(in)
	if len(out) != 2 || out[0] != "PATH=/usr/bin" || out[1] != "HOME=/tmp" {
		t.Fatalf("unexpected cleaned env: %v", out)
	}

	// DirectHTTPClient must bypass HTTP_PROXY even if pointing to a dead port.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("direct-ok"))
	}))
	defer srv.Close()

	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("ALL_PROXY", "socks5://127.0.0.1:1")

	client := NewDirectHTTPClient(3 * time.Second)
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("DirectHTTPClient ignored proxy should succeed, got: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
}

func TestDetectUpstreamDNSAndNeedsBootstrap(t *testing.T) {
	tmp := t.TempDir()

	// 1. Valid non-loopback resolv.conf
	validResolv := filepath.Join(tmp, "resolv_valid.conf")
	if err := os.WriteFile(validResolv, []byte("# comment\nnameserver 127.0.0.1\nnameserver 9.9.9.9\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if NeedsBootstrapDNS(validResolv) {
		t.Fatal("valid non-loopback resolv.conf should not need bootstrap")
	}
	addr, src := DetectUpstreamDNS(ResolverOptions{
		ResolvConfPath: validResolv,
		EnvUpstreamDNS: "8.8.8.8",
	})
	if addr != "9.9.9.9:53" || src != "resolv.conf" {
		t.Fatalf("expected 9.9.9.9:53 from resolv.conf, got (%q, %q)", addr, src)
	}

	// 2. Missing or loopback-only resolv.conf -> CF_OPT_UPSTREAM_DNS -> getprop -> 223.5.5.5:53
	loopbackResolv := filepath.Join(tmp, "resolv_loop.conf")
	if err := os.WriteFile(loopbackResolv, []byte("nameserver 127.0.0.1\nnameserver ::1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !NeedsBootstrapDNS(loopbackResolv) {
		t.Fatal("loopback-only resolv.conf should need bootstrap")
	}
	if !NeedsBootstrapDNS(filepath.Join(tmp, "missing.conf")) {
		t.Fatal("missing resolv.conf should need bootstrap")
	}

	addr, src = DetectUpstreamDNS(ResolverOptions{
		ResolvConfPath: loopbackResolv,
		EnvUpstreamDNS: "1.1.1.1",
		GetpropFn:      func(context.Context, string) string { return "8.8.4.4" },
	})
	if addr != "1.1.1.1:53" || src != "CF_OPT_UPSTREAM_DNS" {
		t.Fatalf("expected CF_OPT_UPSTREAM_DNS precedence, got (%q, %q)", addr, src)
	}

	addr, src = DetectUpstreamDNS(ResolverOptions{
		ResolvConfPath: filepath.Join(tmp, "missing.conf"),
		EnvUpstreamDNS: "",
		GetpropFn:      func(context.Context, string) string { return "8.8.4.4" },
	})
	if addr != "8.8.4.4:53" || src != "getprop" {
		t.Fatalf("expected getprop fallback, got (%q, %q)", addr, src)
	}

	addr, src = DetectUpstreamDNS(ResolverOptions{
		ResolvConfPath: filepath.Join(tmp, "missing.conf"),
		EnvUpstreamDNS: "",
		GetpropFn:      func(context.Context, string) string { return "" },
	})
	if addr != DefaultPrimaryUpstreamDNS || src != "fallback" {
		t.Fatalf("expected 223.5.5.5:53 fallback, got (%q, %q)", addr, src)
	}
}

func TestProbeEyeballIPWithSNIAndCFRay(t *testing.T) {
	// Generate self-signed cert for verifyHost="nas.example.com"
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "nas.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"nas.example.com"},
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(derBytes)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)

	var seenHost, seenSNI string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenHost = r.Host
		if r.TLS != nil {
			seenSNI = r.TLS.ServerName
		}
		w.Header().Set("CF-Ray", "8f1234567890abcd-SJC")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{derBytes},
			PrivateKey:  priv,
		}},
	}
	srv.StartTLS()
	defer srv.Close()

	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	res := ProbeEyeballIPWithOptions(context.Background(), "127.0.0.1", "nas.example.com", ProbeOptions{
		Timeout:      3 * time.Second,
		FallbackColo: "LAX",
		Port:         port,
		RootCAs:      pool,
	})
	if !res.OK || res.HTTPCode != 200 {
		t.Fatalf("expected successful probe, got %+v", res)
	}
	if res.Colo != "SJC" {
		t.Fatalf("expected colo SJC from CF-Ray, got %q", res.Colo)
	}
	if seenHost != "nas.example.com" || seenSNI != "nas.example.com" {
		t.Fatalf("expected Host=nas.example.com and SNI=nas.example.com, got host=%q sni=%q", seenHost, seenSNI)
	}
	if res.ConnMS < 0 || res.TLSMS < res.ConnMS || res.TTFBMS < res.TLSMS {
		t.Fatalf("expected cumulative conn <= tls <= ttfb timings, got conn=%v tls=%v ttfb=%v", res.ConnMS, res.TLSMS, res.TTFBMS)
	}
}
