package netutil

import (
	"bufio"
	"context"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultPrimaryUpstreamDNS   = "223.5.5.5:53"
	DefaultSecondaryUpstreamDNS = "119.29.29.29:53"
)

// ResolverOptions customizes DNS upstream detection for bootstrap resolution.
type ResolverOptions struct {
	ResolvConfPath string
	EnvUpstreamDNS string
	GetpropFn      func(ctx context.Context, prop string) string
}

// DetectUpstreamDNS resolves the upstream DNS endpoint ("host:port") using:
// 1. Valid non-loopback nameserver in resolv.conf (if present)
// 2. CF_OPT_UPSTREAM_DNS (or EnvUpstreamDNS override)
// 3. Android `getprop net.dns1`
// 4. Fallback `223.5.5.5:53`
func DetectUpstreamDNS(opts ...ResolverOptions) (addr string, source string) {
	var opt ResolverOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	resolvPath := opt.ResolvConfPath
	if resolvPath == "" {
		resolvPath = "/etc/resolv.conf"
	}

	if ns := parseResolvConfNameserver(resolvPath); ns != "" {
		return ns, "resolv.conf"
	}

	envDNS := strings.TrimSpace(opt.EnvUpstreamDNS)
	if envDNS == "" && opt.EnvUpstreamDNS == "" && len(opts) == 0 {
		envDNS = strings.TrimSpace(os.Getenv("CF_OPT_UPSTREAM_DNS"))
	} else if envDNS == "" && len(opts) > 0 && opt.ResolvConfPath == "" {
		envDNS = strings.TrimSpace(os.Getenv("CF_OPT_UPSTREAM_DNS"))
	}
	if normalized := NormalizeDNSAddr(envDNS); normalized != "" {
		return normalized, "CF_OPT_UPSTREAM_DNS"
	}

	getprop := opt.GetpropFn
	if getprop == nil {
		getprop = defaultGetprop
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if propVal := strings.TrimSpace(getprop(ctx, "net.dns1")); propVal != "" {
		if normalized := NormalizeDNSAddr(propVal); normalized != "" {
			if ip := extractValidIP(normalized); ip != nil && !ip.IsLoopback() {
				return normalized, "getprop"
			}
		}
	}

	return DefaultPrimaryUpstreamDNS, "fallback"
}

// NeedsBootstrapDNS reports whether /etc/resolv.conf lacks any valid non-loopback nameserver.
func NeedsBootstrapDNS(resolvConfPath string) bool {
	if resolvConfPath == "" {
		resolvConfPath = "/etc/resolv.conf"
	}
	return parseResolvConfNameserver(resolvConfPath) == ""
}

// NormalizeDNSAddr parses an IP or host:port string and returns a normalized "host:port"
// string (defaulting port to 53). Returns "" if invalid.
func NormalizeDNSAddr(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if ip := net.ParseIP(s); ip != nil {
		return net.JoinHostPort(ip.String(), "53")
	}
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return ""
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil {
		return ""
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return ""
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(port))
}

func extractValidIP(hostPort string) net.IP {
	host, _, err := net.SplitHostPort(hostPort)
	if err != nil {
		return net.ParseIP(hostPort)
	}
	return net.ParseIP(host)
}

func parseResolvConfNameserver(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if idx := strings.IndexAny(line, "#;"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		ip := net.ParseIP(fields[1])
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
			continue
		}
		return net.JoinHostPort(ip.String(), "53")
	}
	return ""
}

func defaultGetprop(ctx context.Context, prop string) string {
	bin, err := exec.LookPath("getprop")
	if err != nil {
		return ""
	}
	out, err := exec.CommandContext(ctx, bin, prop).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// NewBootstrapResolver returns a pure-Go *net.Resolver configured to dial the detected
// upstream DNS server directly when /etc/resolv.conf is missing or loopback-only.
// If resolv.conf already has a valid non-loopback nameserver (and no override is forced),
// it still routes via the detected upstream when PreferGo is active so Android/Termux
// binaries work without libc/cgo.
func NewBootstrapResolver(opts ...ResolverOptions) (*net.Resolver, string) {
	primary, source := DetectUpstreamDNS(opts...)
	upstreams := []string{primary}
	if source == "fallback" && primary != DefaultSecondaryUpstreamDNS {
		upstreams = append(upstreams, DefaultSecondaryUpstreamDNS)
	}

	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 3 * time.Second}
			var lastErr error
			for _, addr := range upstreams {
				conn, err := d.DialContext(ctx, network, addr)
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
	}
	return resolver, primary
}

// InstallDefaultResolver configures net.DefaultResolver when /etc/resolv.conf lacks a
// valid non-loopback nameserver (or always installs a PreferGo bootstrap resolver).
func InstallDefaultResolver(opts ...ResolverOptions) string {
	resolver, upstream := NewBootstrapResolver(opts...)
	var resolvPath string
	if len(opts) > 0 {
		resolvPath = opts[0].ResolvConfPath
	}
	if NeedsBootstrapDNS(resolvPath) {
		net.DefaultResolver = resolver
	}
	return upstream
}
