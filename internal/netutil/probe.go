package netutil

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync"
	"time"
)

// ProbeOptions customizes ProbeEyeballIPWithOptions (mainly for tests or custom port/CA).
type ProbeOptions struct {
	Timeout      time.Duration
	FallbackColo string
	Port         string
	RootCAs      *x509.CertPool
}

// ProbeResult captures timing and Cloudflare edge diagnostics from an eyeball HTTPS probe.
type ProbeResult struct {
	IP       string  `json:"ip"`
	Family   string  `json:"family"`
	OK       bool    `json:"ok"`
	HTTPCode int     `json:"http_code"`
	Colo     string  `json:"colo"`
	ConnMS   float64 `json:"conn_ms"`
	TLSMS    float64 `json:"tls_ms"`
	TTFBMS   float64 `json:"ttfb_ms"`
	Error    string  `json:"error,omitempty"`
}

func round1(v float64) float64 {
	return math.Round(v*10.0) / 10.0
}

func ipFamily(ip string) string {
	if strings.Contains(ip, ":") {
		return "v6"
	}
	return "v4"
}

// ProbeEyeballIP directly connects to the candidate IP on port 443, presents
// ServerName=verifyHost (SNI + Host header), measures conn_ms / tls_ms / ttfb_ms
// (cumulative from request start, matching curl), and extracts CF-Ray colo.
func ProbeEyeballIP(
	ctx context.Context,
	ip string,
	verifyHost string,
	timeout time.Duration,
	fallbackColo string,
) ProbeResult {
	return ProbeEyeballIPWithOptions(ctx, ip, verifyHost, ProbeOptions{
		Timeout:      timeout,
		FallbackColo: fallbackColo,
	})
}

// ProbeEyeballIPWithOptions is the configurable variant of ProbeEyeballIP.
func ProbeEyeballIPWithOptions(
	ctx context.Context,
	ip string,
	verifyHost string,
	opts ProbeOptions,
) ProbeResult {
	timeout := opts.Timeout
	fallbackColo := opts.FallbackColo
	res := ProbeResult{
		IP:     ip,
		Family: ipFamily(ip),
		Colo:   fallbackColo,
		ConnMS: 9999.0,
		TLSMS:  9999.0,
		TTFBMS: 9999.0,
	}
	if res.Colo == "" {
		res.Colo = "?"
	}

	targetPort := strings.TrimSpace(opts.Port)
	if targetPort == "" {
		targetPort = "443"
	}
	if timeout <= 0 {
		timeout = 7 * time.Second
	}

	parsedIP := net.ParseIP(strings.TrimSpace(ip))
	if parsedIP == nil {
		res.Error = "invalid ip"
		return res
	}
	targetAddr := net.JoinHostPort(parsedIP.String(), targetPort)

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var (
		mu       sync.Mutex
		t0       time.Time
		connDone float64
		tlsDone  float64
		ttfbDone float64
		hasConn  bool
		hasTLS   bool
		hasTTFB  bool
	)

	trace := &httptrace.ClientTrace{
		ConnectStart: func(_, _ string) {
			mu.Lock()
			if t0.IsZero() {
				t0 = time.Now()
			}
			mu.Unlock()
		},
		ConnectDone: func(_, _ string, err error) {
			if err != nil {
				return
			}
			mu.Lock()
			if !t0.IsZero() {
				connDone = round1(time.Since(t0).Seconds() * 1000.0)
				hasConn = true
			}
			mu.Unlock()
		},
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			if err != nil {
				return
			}
			mu.Lock()
			if !t0.IsZero() {
				tlsDone = round1(time.Since(t0).Seconds() * 1000.0)
				hasTLS = true
			}
			mu.Unlock()
		},
		GotFirstResponseByte: func() {
			mu.Lock()
			if !t0.IsZero() {
				ttfbDone = round1(time.Since(t0).Seconds() * 1000.0)
				hasTTFB = true
			}
			mu.Unlock()
		},
	}

	dialer := &net.Dialer{Timeout: timeout}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(c context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(c, network, targetAddr)
		},
		TLSClientConfig: &tls.Config{
			ServerName: verifyHost,
			MinVersion: tls.VersionTLS12,
			RootCAs:    opts.RootCAs,
		},
		// Force HTTP/1.1 so timing & connection behavior matches curl --http1.1 / direct probe
		TLSNextProto:      make(map[string]func(string, *tls.Conn) http.RoundTripper),
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()

	reqURL := fmt.Sprintf("https://%s/", verifyHost)
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(probeCtx, trace), http.MethodGet, reqURL, nil)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	req.Host = verifyHost
	req.Header.Set("User-Agent", "cf-optimizer-probe/2.0")

	t0 = time.Now()
	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	resp, err := client.Do(req)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	mu.Lock()
	if hasConn {
		res.ConnMS = connDone
	}
	if hasTLS {
		res.TLSMS = tlsDone
	}
	if hasTTFB {
		res.TTFBMS = ttfbDone
	} else {
		res.TTFBMS = round1(time.Since(t0).Seconds() * 1000.0)
	}
	mu.Unlock()

	res.HTTPCode = resp.StatusCode
	res.OK = resp.StatusCode == http.StatusOK

	if ray := strings.TrimSpace(resp.Header.Get("CF-Ray")); ray != "" && strings.Contains(ray, "-") {
		parts := strings.Split(ray, "-")
		colo := strings.ToUpper(strings.TrimSpace(parts[len(parts)-1]))
		if colo != "" {
			res.Colo = colo
		}
	}
	return res
}

// ProbeHTTPSDirect performs a direct proxy-free GET request to https://host/ (used for tunnel verification).
func ProbeHTTPSDirect(ctx context.Context, host string, timeout time.Duration, tlsCfg ...*tls.Config) (bool, int) {
	if timeout <= 0 {
		timeout = 7 * time.Second
	}
	var cfg *tls.Config
	if len(tlsCfg) > 0 {
		cfg = tlsCfg[0]
	}
	client := NewDirectHTTPClient(timeout, DirectClientOptions{
		DialTimeout:     timeout,
		TLSClientConfig: cfg,
	})
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("https://%s/", host), nil)
	if err != nil {
		return false, 0
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, 0
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return resp.StatusCode == http.StatusOK, resp.StatusCode
}
