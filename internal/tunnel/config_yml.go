package tunnel

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"cf-tunnel-kit/internal/netutil"
	"cf-tunnel-kit/internal/proc"
)

var (
	// AllowedSchemes enumerates supported origin service URL schemes for ingress rules.
	AllowedSchemes = map[string]bool{
		"http":  true,
		"https": true,
		"ssh":   true,
		"tcp":   true,
		"rdp":   true,
	}

	labelRE      = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	hostHeaderRE = regexp.MustCompile(`^[a-zA-Z0-9.-]+(?::[0-9]{1,5})?$`)
	uuidRE       = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// IngressRule represents a single ingress entry inside cloudflared config.yml.
type IngressRule struct {
	Hostname       string `json:"hostname"`
	Service        string `json:"service"`
	NoTLSVerify    bool   `json:"no_tls_verify"`
	HTTPHostHeader string `json:"http_host_header"`
}

// ConfigYML is the fidelity-preserving representation of cloudflared config.yml.
type ConfigYML struct {
	Tunnel          string        `json:"tunnel"`
	CredentialsFile string        `json:"credentials_file"`
	ExtraTop        []string      `json:"extra_top"`
	Routes          []IngressRule `json:"routes"`
}

// ValidHTTPHostHeader checks whether hdr matches host[:port].
func ValidHTTPHostHeader(hdr string) bool {
	return hostHeaderRE.MatchString(hdr)
}

// NormalizeHostname validates and normalizes a tunnel hostname under baseDomain.
// Returns (fqdn, warning, err).
func NormalizeHostname(raw, baseDomain string) (string, string, error) {
	bd := strings.Trim(strings.ToLower(strings.TrimSpace(baseDomain)), ".")
	val := strings.Trim(strings.ToLower(strings.TrimSpace(raw)), ".")
	if val == "" {
		return "", "", fmt.Errorf("子域名不能为空")
	}
	if !strings.Contains(val, ".") {
		val = fmt.Sprintf("%s.%s", val, bd)
	}
	if !strings.HasSuffix(val, "."+bd) {
		return "", "", fmt.Errorf("域名必须位于 .%s 下（或只填写子域前缀，如 app）", bd)
	}
	labels := strings.Split(val, ".")
	if len(val) > 253 {
		return "", "", fmt.Errorf("非法域名格式: %s", val)
	}
	for _, lbl := range labels {
		if !labelRE.MatchString(lbl) {
			return "", "", fmt.Errorf("非法域名格式: %s", val)
		}
	}
	sub := strings.TrimSuffix(val, "."+bd)
	warning := ""
	if strings.Contains(sub, ".") {
		warning = fmt.Sprintf("注意: %s 是多级子域名，Cloudflare 免费 Universal SSL 默认仅覆盖一级子域 *.%s，浏览器可能出现 HTTPS 证书不匹配，建议使用单级子域（如 foo-bar.%s）", val, bd, bd)
	}
	return val, warning, nil
}

// ValidateServiceURL validates and normalizes an origin service URL.
func ValidateServiceURL(raw string) (string, error) {
	val := strings.TrimSpace(raw)
	if val == "" {
		return "", fmt.Errorf("目标服务地址不能为空")
	}
	for _, ch := range val {
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
			return "", fmt.Errorf("目标服务地址不能包含空白或换行符")
		}
	}
	parsed, err := url.Parse(val)
	if err != nil {
		return "", fmt.Errorf("非法目标 URL: %v", err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if !AllowedSchemes[scheme] {
		return "", fmt.Errorf("不支持的协议 %q，仅允许: http, https, ssh, tcp, rdp", scheme)
	}
	host := strings.TrimSpace(parsed.Hostname())
	if host == "" {
		return "", fmt.Errorf("缺少目标主机名")
	}
	if ip := net.ParseIP(host); ip == nil {
		labels := strings.Split(strings.ToLower(host), ".")
		for _, lbl := range labels {
			if !labelRE.MatchString(lbl) {
				return "", fmt.Errorf("非法目标主机名: %s", host)
			}
		}
	}
	rawPort := parsed.Port()
	if rawPort != "" {
		p, pErr := strconv.Atoi(rawPort)
		if pErr != nil || p < 1 || p > 65535 {
			return "", fmt.Errorf("端口号超出范围: %s", rawPort)
		}
	} else if scheme == "ssh" || scheme == "tcp" || scheme == "rdp" {
		return "", fmt.Errorf("%s:// 必须明确指定端口号（如 %s://127.0.0.1:22）", scheme, scheme)
	}
	hostPart := parsed.Host
	if strings.Contains(host, ":") && !strings.HasPrefix(hostPart, "[") {
		hostPart = fmt.Sprintf("[%s]", host)
		if rawPort != "" {
			hostPart = fmt.Sprintf("%s:%s", hostPart, rawPort)
		}
	}
	return fmt.Sprintf("%s://%s", scheme, hostPart), nil
}

func stripYAMLQuotes(s string) string {
	v := strings.TrimSpace(s)
	if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
		return v[1 : len(v)-1]
	}
	return v
}

// ParseConfigYML parses cloudflared config.yml while preserving extra top-level keys and originRequest options.
func ParseConfigYML(text string) ConfigYML {
	normalized := strings.ReplaceAll(text, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")

	cfg := ConfigYML{
		ExtraTop: make([]string, 0),
		Routes:   make([]IngressRule, 0),
	}

	var cur *IngressRule
	inIngress := false
	inOriginReq := false

	flush := func() {
		if cur == nil {
			return
		}
		hn := strings.ToLower(strings.TrimSpace(cur.Hostname))
		svc := strings.TrimSpace(cur.Service)
		if hn != "" && svc != "" && !strings.HasPrefix(svc, "http_status:") {
			cfg.Routes = append(cfg.Routes, IngressRule{
				Hostname:       hn,
				Service:        svc,
				NoTLSVerify:    cur.NoTLSVerify,
				HTTPHostHeader: strings.TrimSpace(cur.HTTPHostHeader),
			})
		}
		cur = nil
	}

	for _, rawLine := range lines {
		stripped := strings.TrimSpace(rawLine)
		if stripped == "" || strings.HasPrefix(stripped, "#") {
			continue
		}
		indent := len(rawLine) - len(strings.TrimLeft(rawLine, " "))

		if indent == 0 {
			if inIngress {
				flush()
			}
			inIngress = false
			inOriginReq = false

			switch {
			case strings.HasPrefix(stripped, "tunnel:"):
				_, val, _ := strings.Cut(stripped, ":")
				cfg.Tunnel = stripYAMLQuotes(val)
			case strings.HasPrefix(stripped, "credentials-file:"):
				_, val, _ := strings.Cut(stripped, ":")
				cfg.CredentialsFile = stripYAMLQuotes(val)
			case strings.HasPrefix(stripped, "ingress:"):
				inIngress = true
			default:
				cfg.ExtraTop = append(cfg.ExtraTop, rawLine)
			}
			continue
		}

		if !inIngress {
			cfg.ExtraTop = append(cfg.ExtraTop, rawLine)
			continue
		}

		if strings.HasPrefix(stripped, "-") {
			flush()
			inOriginReq = false
			rest := strings.TrimSpace(stripped[1:])
			cur = &IngressRule{}
			if strings.Contains(rest, ":") {
				k, v, _ := strings.Cut(rest, ":")
				k = strings.TrimSpace(k)
				v = stripYAMLQuotes(v)
				if k == "hostname" {
					cur.Hostname = v
				} else if k == "service" {
					cur.Service = v
				}
			}
			continue
		}

		if cur == nil {
			continue
		}
		if strings.HasPrefix(stripped, "originRequest:") {
			inOriginReq = true
			continue
		}
		if strings.Contains(stripped, ":") {
			k, v, _ := strings.Cut(stripped, ":")
			k = strings.TrimSpace(k)
			v = stripYAMLQuotes(v)
			if inOriginReq && indent >= 6 {
				if k == "noTLSVerify" {
					cur.NoTLSVerify = strings.ToLower(v) == "true"
				} else if k == "httpHostHeader" {
					cur.HTTPHostHeader = v
				}
			} else {
				inOriginReq = false
				if k == "hostname" {
					cur.Hostname = v
				} else if k == "service" {
					cur.Service = v
				}
			}
		}
	}
	flush()
	return cfg
}

// RenderConfigYML renders ConfigYML back into canonical cloudflared YAML format.
func RenderConfigYML(cfg ConfigYML) string {
	lines := make([]string, 0, len(cfg.Routes)*4+8)
	if cfg.Tunnel != "" {
		lines = append(lines, fmt.Sprintf("tunnel: %s", cfg.Tunnel))
	}
	if cfg.CredentialsFile != "" {
		lines = append(lines, fmt.Sprintf("credentials-file: %s", cfg.CredentialsFile))
	}
	for _, extra := range cfg.ExtraTop {
		lines = append(lines, extra)
	}
	lines = append(lines, "ingress:")
	for _, r := range cfg.Routes {
		lines = append(lines, fmt.Sprintf("  - hostname: %s", r.Hostname))
		lines = append(lines, fmt.Sprintf("    service: %s", r.Service))
		if r.NoTLSVerify || strings.TrimSpace(r.HTTPHostHeader) != "" {
			lines = append(lines, "    originRequest:")
			if r.NoTLSVerify {
				lines = append(lines, "      noTLSVerify: true")
			}
			if hdr := strings.TrimSpace(r.HTTPHostHeader); hdr != "" {
				lines = append(lines, fmt.Sprintf("      httpHostHeader: %s", hdr))
			}
		}
	}
	lines = append(lines, "  - service: http_status:404")
	return strings.Join(lines, "\n") + "\n"
}

// ServiceProbeResult represents the outcome of probing an origin service URL.
type ServiceProbeResult struct {
	OK       bool    `json:"ok"`
	TCP      bool    `json:"tcp_ok"`
	TCPMS    float64 `json:"tcp_ms,omitempty"`
	HTTPCode int     `json:"http_code,omitempty"`
	Service  string  `json:"service"`
	Error    string  `json:"error,omitempty"`
}

// ProbeService checks direct TCP connectivity (and HTTP HEAD for http/https) to serviceURL without proxy.
func ProbeService(ctx context.Context, serviceURL string, timeout time.Duration) ServiceProbeResult {
	if timeout <= 0 {
		timeout = 2500 * time.Millisecond
	}
	cleanURL, err := ValidateServiceURL(serviceURL)
	if err != nil {
		return ServiceProbeResult{OK: false, TCP: false, Service: serviceURL, Error: err.Error()}
	}
	parsed, _ := url.Parse(cleanURL)
	scheme := strings.ToLower(parsed.Scheme)
	host := parsed.Hostname()
	port := 0
	if pStr := parsed.Port(); pStr != "" {
		port, _ = strconv.Atoi(pStr)
	} else if scheme == "https" {
		port = 443
	} else {
		port = 80
	}

	dialer := &net.Dialer{Timeout: timeout}
	t0 := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return ServiceProbeResult{
			OK:      false,
			TCP:     false,
			Service: cleanURL,
			Error:   fmt.Sprintf("TCP(%s:%d) 不可达: %v", host, port, err),
		}
	}
	_ = conn.Close()
	tcpMS := float64(time.Since(t0).Nanoseconds()) / 1e6
	tcpMS = float64(int(tcpMS*10+0.5)) / 10.0

	httpCode := 0
	if scheme == "http" || scheme == "https" {
		var tlsCfg *tls.Config
		if scheme == "https" {
			tlsCfg = &tls.Config{InsecureSkipVerify: true}
		}
		client := netutil.NewDirectHTTPClient(timeout+2*time.Second, netutil.DirectClientOptions{
			TLSClientConfig: tlsCfg,
		})
		req, rErr := http.NewRequestWithContext(ctx, http.MethodHead, cleanURL, nil)
		if rErr == nil {
			resp, doErr := client.Do(req)
			if doErr == nil {
				_ = resp.Body.Close()
				httpCode = resp.StatusCode
			}
		}
	}

	return ServiceProbeResult{
		OK:       true,
		TCP:      true,
		TCPMS:    tcpMS,
		HTTPCode: httpCode,
		Service:  cleanURL,
	}
}

// DefaultValidateYAML runs `cloudflared tunnel --config <ymlPath> ingress validate`.
func DefaultValidateYAML(ctx context.Context, cloudflaredBin string, ymlPath string) (bool, string) {
	if _, err := os.Stat(cloudflaredBin); err != nil {
		return true, "cloudflared binary not mounted, skipped external validate"
	}
	vCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := proc.CommandContext(vCtx, cloudflaredBin, "tunnel", "--config", ymlPath, "ingress", "validate")
	cmd.Env = netutil.CleanDirectEnv(os.Environ())
	out, err := cmd.CombinedOutput()
	if err == nil {
		return true, strings.TrimSpace(string(out))
	}
	return false, strings.TrimSpace(string(out))
}

// DefaultRouteDNS runs `cloudflared tunnel route dns [--overwrite-dns] <tunnelName> <hostname>`.
func DefaultRouteDNS(ctx context.Context, cloudflaredBin, tunnelName, hostname string, overwriteDNS bool) (bool, string) {
	if _, err := os.Stat(cloudflaredBin); err != nil {
		return false, fmt.Sprintf("未找到 cloudflared 二进制 (%s)，无法自动绑定 DNS", cloudflaredBin)
	}
	certPath := filepath.Join(filepath.Dir(cloudflaredBin), "cert.pem")
	// Note: caller checks configDir/cert.pem if needed; DefaultRouteDNS delegates directly to cloudflared.
	_ = certPath

	args := []string{"tunnel", "route", "dns"}
	if overwriteDNS {
		args = append(args, "--overwrite-dns")
	}
	args = append(args, tunnelName, hostname)

	rCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	cmd := proc.CommandContext(rCtx, cloudflaredBin, args...)
	cmd.Env = netutil.CleanDirectEnv(os.Environ())
	out, err := cmd.CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err == nil {
		return true, text
	}
	if text == "" {
		return false, fmt.Sprintf("cloudflared route dns exited: %v", err)
	}
	return false, text
}

// ArgoCertInfo contains credentials extracted from a Cloudflare Argo cert.pem file.
type ArgoCertInfo struct {
	AccountTag string `json:"accountID"`
	TunnelID   string `json:"tunnelID"`
	APIToken   string `json:"apiToken"`
	ZoneID     string `json:"zoneID"`
}

// ParseArgoCertToken extracts accountID, tunnelID, apiToken, and zoneID from cert.pem.
func ParseArgoCertToken(certPath string) *ArgoCertInfo {
	raw, err := os.ReadFile(certPath)
	if err != nil {
		return nil
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	var b64Lines []string
	for _, ln := range lines {
		s := strings.TrimSpace(ln)
		if s == "" || strings.HasPrefix(s, "-----") {
			continue
		}
		b64Lines = append(b64Lines, s)
	}
	if len(b64Lines) == 0 {
		return nil
	}
	joined := strings.Join(b64Lines, "")
	if rem := len(joined) % 4; rem != 0 {
		joined += strings.Repeat("=", 4-rem)
	}
	decoded, err := base64.StdEncoding.DecodeString(joined)
	if err != nil {
		return nil
	}
	var payload map[string]any
	if err := json.Unmarshal(decoded, &payload); err != nil {
		return nil
	}
	strField := func(k string) string {
		if v, ok := payload[k]; ok && v != nil {
			return strings.TrimSpace(fmt.Sprint(v))
		}
		return ""
	}
	accountTag := strField("accountID")
	tunnelID := strField("tunnelID")
	apiToken := strField("apiToken")
	if accountTag == "" || apiToken == "" {
		return nil
	}
	return &ArgoCertInfo{
		AccountTag: accountTag,
		TunnelID:   tunnelID,
		APIToken:   apiToken,
		ZoneID:     strField("zoneID"),
	}
}

// BuildRemoteIngressPayload constructs the Cloudflare API remote tunnel configuration PUT payload,
// preserving top-level keys such as warp-routing from baseConfig.
func BuildRemoteIngressPayload(parsed ConfigYML, baseConfig map[string]any) map[string]any {
	ingress := make([]map[string]any, 0, len(parsed.Routes)+1)
	for _, r := range parsed.Routes {
		entry := map[string]any{
			"hostname": r.Hostname,
			"service":  r.Service,
		}
		originReq := map[string]any{}
		if r.NoTLSVerify {
			originReq["noTLSVerify"] = true
		}
		if hdr := strings.TrimSpace(r.HTTPHostHeader); hdr != "" {
			originReq["httpHostHeader"] = hdr
		}
		if len(originReq) > 0 {
			entry["originRequest"] = originReq
		}
		ingress = append(ingress, entry)
	}
	ingress = append(ingress, map[string]any{"service": "http_status:404"})

	cfg := make(map[string]any, len(baseConfig)+1)
	for k, v := range baseConfig {
		cfg[k] = v
	}
	cfg["ingress"] = ingress
	return map[string]any{"config": cfg}
}

// DefaultSyncRemoteConfig synchronizes ingress rules to Cloudflare Zero Trust remote tunnel configuration API.
func DefaultSyncRemoteConfig(ctx context.Context, certPath string, parsed ConfigYML) (bool, string) {
	tunnelID := strings.TrimSpace(parsed.Tunnel)
	if tunnelID == "" || !uuidRE.MatchString(tunnelID) {
		return true, "skipped"
	}
	cert := ParseArgoCertToken(certPath)
	if cert == nil {
		return true, "skipped"
	}

	baseURL := fmt.Sprintf(
		"https://api.cloudflare.com/client/v4/accounts/%s/cfd_tunnel/%s/configurations",
		cert.AccountTag,
		tunnelID,
	)

	existingCfg := map[string]any{}
	getClient := netutil.NewDirectHTTPClient(15 * time.Second)
	getReq, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL, nil)
	if err == nil {
		getReq.Header.Set("Authorization", "Bearer "+cert.APIToken)
		getReq.Header.Set("Content-Type", "application/json")
		if getResp, getErr := getClient.Do(getReq); getErr == nil {
			rawBody, _ := io.ReadAll(io.LimitReader(getResp.Body, 2*1024*1024))
			_ = getResp.Body.Close()
			var parsedBody struct {
				Result struct {
					Config map[string]any `json:"config"`
				} `json:"result"`
			}
			if json.Unmarshal(rawBody, &parsedBody) == nil && parsedBody.Result.Config != nil {
				existingCfg = parsedBody.Result.Config
			}
		}
	}

	payload := BuildRemoteIngressPayload(parsed, existingCfg)
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return false, fmt.Sprintf("云端隧道配置编码失败: %v", err)
	}

	putClient := netutil.NewDirectHTTPClient(20 * time.Second)
	putReq, err := http.NewRequestWithContext(ctx, http.MethodPut, baseURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return false, fmt.Sprintf("云端隧道配置请求构造失败: %v", err)
	}
	putReq.Header.Set("Authorization", "Bearer "+cert.APIToken)
	putReq.Header.Set("Content-Type", "application/json")

	putResp, err := putClient.Do(putReq)
	if err != nil {
		return false, fmt.Sprintf("云端隧道配置同步失败: %v", err)
	}
	defer putResp.Body.Close()
	respBytes, _ := io.ReadAll(io.LimitReader(putResp.Body, 2*1024*1024))
	if putResp.StatusCode < 200 || putResp.StatusCode >= 300 {
		return false, fmt.Sprintf("云端隧道配置同步失败 (HTTP %d): %s", putResp.StatusCode, strings.TrimSpace(string(respBytes)))
	}
	var resObj struct {
		Success bool `json:"success"`
	}
	if json.Unmarshal(respBytes, &resObj) == nil && !resObj.Success {
		return false, fmt.Sprintf("云端隧道配置同步失败: %s", strings.TrimSpace(string(respBytes)))
	}
	return true, "synced"
}
