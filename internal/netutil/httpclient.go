package netutil

import (
	"crypto/tls"
	"net"
	"net/http"
	"strings"
	"time"
)

// DirectClientOptions configures a proxy-free HTTP client.
type DirectClientOptions struct {
	Timeout         time.Duration
	DialTimeout     time.Duration
	TLSClientConfig *tls.Config
	Resolver        *net.Resolver
}

// NewDirectTransport creates an *http.Transport with Proxy explicitly nil
// (never reads http_proxy/https_proxy/all_proxy) and uses the bootstrap DNS resolver
// when no custom resolver is supplied.
func NewDirectTransport(opts ...DirectClientOptions) *http.Transport {
	var opt DirectClientOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	dialTimeout := opt.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = 10 * time.Second
	}
	resolver := opt.Resolver
	if resolver == nil {
		resolver, _ = NewBootstrapResolver()
	}

	dialer := &net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: 30 * time.Second,
		Resolver:  resolver,
	}

	return &http.Transport{
		Proxy:                 nil, // Explicitly disable ProxyFromEnvironment
		DialContext:           dialer.DialContext,
		TLSClientConfig:       opt.TLSClientConfig,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
	}
}

// NewDirectHTTPClient creates an *http.Client that never uses system or environment proxies.
func NewDirectHTTPClient(timeout time.Duration, opts ...DirectClientOptions) *http.Client {
	var opt DirectClientOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: NewDirectTransport(opt),
	}
}

// CleanDirectEnv returns a copy of environ with HTTP_PROXY/HTTPS_PROXY/ALL_PROXY/NO_PROXY
// removed (case-insensitively), equivalent to Python clean_direct_env().
func CleanDirectEnv(environ []string) []string {
	cleaned := make([]string, 0, len(environ))
	for _, entry := range environ {
		k, _, ok := strings.Cut(entry, "=")
		if !ok {
			cleaned = append(cleaned, entry)
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "http_proxy", "https_proxy", "all_proxy", "no_proxy":
			continue
		default:
			cleaned = append(cleaned, entry)
		}
	}
	return cleaned
}
