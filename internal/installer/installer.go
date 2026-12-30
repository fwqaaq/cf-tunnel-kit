package installer

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"compress/gzip"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"cf-tunnel-kit/internal/config"
	"cf-tunnel-kit/internal/netutil"
	"cf-tunnel-kit/internal/proc"
)

// ReleaseAssets holds the platform-specific download metadata for cloudflared and CloudflareSpeedTest.
type ReleaseAssets struct {
	CloudflaredURL  string
	CloudflaredKind string // "raw" or "tgz"
	CloudflaredExe  string
	CFSTAsset       string
}

// RouteEntry defines an ingress hostname -> service mapping during installation.
type RouteEntry struct {
	Hostname string
	Service  string
}

// ProjectEnvOptions configures .env generation.
type ProjectEnvOptions struct {
	RootDir          string
	OSName           string
	RuntimeMode      string
	Domain           string
	TunnelName       string
	VerifyHost       string
	LANIP            string
	Port             int
	DNSPort          int
	ManagedHosts     []string
	MgmtHost         string
	HubURL           string
	NodeID           string
	PreserveExisting bool
}

// SummaryOptions configures the formatted installation summary output.
type SummaryOptions struct {
	OSName      string
	Arch        string
	RuntimeMode string
	TunnelName  string
	Domain      string
	MgmtHost    string
	Port        int
	Password    string
	AuthFile    string
	HubSecret   string
	CLIPath     string
	ServiceMsg  string
	HubURL      string
	NodeID      string
}

// DetectPlatform normalizes OS and CPU architecture names to linux/darwin/windows and amd64/arm64.
func DetectPlatform(systemOverride, machineOverride string) (string, string, error) {
	sysRaw := strings.ToLower(strings.TrimSpace(systemOverride))
	if sysRaw == "" {
		sysRaw = runtime.GOOS
	}
	var osName string
	switch {
	case strings.HasPrefix(sysRaw, "darwin"), strings.HasPrefix(sysRaw, "macos"):
		osName = "darwin"
	case strings.HasPrefix(sysRaw, "win"):
		osName = "windows"
	case strings.HasPrefix(sysRaw, "linux"):
		osName = "linux"
	default:
		return "", "", fmt.Errorf("unsupported OS: %s", sysRaw)
	}

	machRaw := strings.ToLower(strings.TrimSpace(machineOverride))
	if machRaw == "" {
		machRaw = runtime.GOARCH
	}
	var arch string
	switch machRaw {
	case "x86_64", "amd64":
		arch = "amd64"
	case "aarch64", "arm64":
		arch = "arm64"
	default:
		return "", "", fmt.Errorf("unsupported CPU architecture: %s", machRaw)
	}
	return osName, arch, nil
}

// ResolveReleaseAssets returns official download URLs and archive kinds for cloudflared & CloudflareSpeedTest.
func ResolveReleaseAssets(osName, arch string) (ReleaseAssets, error) {
	switch osName {
	case "linux":
		return ReleaseAssets{
			CloudflaredURL:  fmt.Sprintf("https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-%s", arch),
			CloudflaredKind: "raw",
			CloudflaredExe:  "cloudflared",
			CFSTAsset:       fmt.Sprintf("cfst_linux_%s.tar.gz", arch),
		}, nil
	case "darwin":
		return ReleaseAssets{
			CloudflaredURL:  fmt.Sprintf("https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-darwin-%s.tgz", arch),
			CloudflaredKind: "tgz",
			CloudflaredExe:  "cloudflared",
			CFSTAsset:       fmt.Sprintf("cfst_darwin_%s.zip", arch),
		}, nil
	case "windows":
		// Cloudflare publishes windows-amd64.exe (ARM64 Windows runs it via built-in x64 emulation).
		return ReleaseAssets{
			CloudflaredURL:  "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-windows-amd64.exe",
			CloudflaredKind: "raw",
			CloudflaredExe:  "cloudflared.exe",
			CFSTAsset:       fmt.Sprintf("cfst_windows_%s.zip", arch),
		}, nil
	default:
		return ReleaseAssets{}, fmt.Errorf("unsupported OS: %s", osName)
	}
}

func newInstallerHTTPClient(proxyURL string, timeout time.Duration) (*http.Client, error) {
	p := strings.TrimSpace(proxyURL)
	if p == "" {
		return netutil.NewDirectHTTPClient(timeout), nil
	}
	parsed, err := url.Parse(p)
	if err != nil {
		return nil, fmt.Errorf("invalid proxy URL %q: %w", p, err)
	}
	tr := &http.Transport{
		Proxy:               http.ProxyURL(parsed),
		DialContext:         (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        16,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	return &http.Client{Transport: tr, Timeout: timeout}, nil
}

func downloadFile(rawURL, dest, proxyURL string, timeout time.Duration) error {
	cli, err := newInstallerHTTPClient(proxyURL, timeout)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "cf-tunnel-kit-installer")
	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("download %s returned HTTP %d", rawURL, resp.StatusCode)
	}
	tmp := dest + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(f, resp.Body)
	closeErr := f.Close()
	if copyErr != nil {
		_ = os.Remove(tmp)
		return copyErr
	}
	if closeErr != nil {
		_ = os.Remove(tmp)
		return closeErr
	}
	return os.Rename(tmp, dest)
}

func fetchCFSTDownloadURL(assetName, proxyURL string) string {
	fallback := "https://github.com/XIU2/CloudflareSpeedTest/releases/latest/download/" + assetName
	cli, err := newInstallerHTTPClient(proxyURL, 20*time.Second)
	if err != nil {
		return fallback
	}
	req, err := http.NewRequest(http.MethodGet, "https://api.github.com/repos/XIU2/CloudflareSpeedTest/releases/latest", nil)
	if err != nil {
		return fallback
	}
	req.Header.Set("User-Agent", "cf-tunnel-kit-installer")
	resp, err := cli.Do(req)
	if err != nil {
		return fallback
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fallback
	}
	var payload struct {
		Assets []struct {
			Name               string `json:"name"`
			BrowserDownloadURL string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return fallback
	}
	for _, a := range payload.Assets {
		if a.Name == assetName && a.BrowserDownloadURL != "" {
			return a.BrowserDownloadURL
		}
	}
	return fallback
}

func clearMacOSQuarantine(path string) {
	if runtime.GOOS != "darwin" {
		return
	}
	if xattr, err := exec.LookPath("xattr"); err == nil {
		_ = proc.Command(xattr, "-cr", path).Run()
	}
}

func chmodExec(path string) {
	if runtime.GOOS == "windows" {
		return
	}
	_ = os.Chmod(path, 0o755)
}

func extractTarGzFile(archivePath, targetBasename, destPath string) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag == tar.TypeReg && filepath.Base(hdr.Name) == targetBasename {
			out, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
			if err != nil {
				return err
			}
			_, copyErr := io.Copy(out, tr)
			closeErr := out.Close()
			if copyErr != nil {
				return copyErr
			}
			return closeErr
		}
	}
	return fmt.Errorf("%s not found in %s", targetBasename, archivePath)
}

func extractTarGzAll(archivePath, destDir string) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	cleanDest := filepath.Clean(destDir)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		target := filepath.Join(cleanDest, hdr.Name)
		if !strings.HasPrefix(filepath.Clean(target), cleanDest+string(os.PathSeparator)) && filepath.Clean(target) != cleanDest {
			return fmt.Errorf("illegal path in tar: %s", hdr.Name)
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(hdr.Mode)&0o777)
			if err != nil {
				return err
			}
			_, copyErr := io.Copy(out, tr)
			closeErr := out.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
		}
	}
	return nil
}

func extractZipAll(archivePath, destDir string) error {
	zr, err := zip.OpenReader(archivePath)
	if err != nil {
		return err
	}
	defer zr.Close()
	cleanDest := filepath.Clean(destDir)
	for _, f := range zr.File {
		target := filepath.Join(cleanDest, f.Name)
		if !strings.HasPrefix(filepath.Clean(target), cleanDest+string(os.PathSeparator)) && filepath.Clean(target) != cleanDest {
			return fmt.Errorf("illegal path in zip: %s", f.Name)
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, f.Mode())
		if err != nil {
			rc.Close()
			return err
		}
		_, copyErr := io.Copy(out, rc)
		rcCloseErr := rc.Close()
		outCloseErr := out.Close()
		if copyErr != nil {
			return copyErr
		}
		if rcCloseErr != nil {
			return rcCloseErr
		}
		if outCloseErr != nil {
			return outCloseErr
		}
	}
	return nil
}

// FetchBinaries downloads cloudflared and CloudflareSpeedTest for the given OS/arch.
func FetchBinaries(rootDir, osName, arch, proxyURL string, stdout io.Writer) (string, string, error) {
	if stdout == nil {
		stdout = os.Stdout
	}
	assets, err := ResolveReleaseAssets(osName, arch)
	if err != nil {
		return "", "", err
	}
	buildDir := filepath.Join(rootDir, "build")
	binDir := filepath.Join(rootDir, "optimizer", "bin")
	if err := os.MkdirAll(buildDir, 0o755); err != nil {
		return "", "", err
	}
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return "", "", err
	}

	cfdTarget := filepath.Join(buildDir, assets.CloudflaredExe)
	fmt.Fprintf(stdout, "==> 下载 cloudflared (%s/%s): %s\n", osName, arch, assets.CloudflaredURL)
	if assets.CloudflaredKind == "tgz" {
		tgzPath := filepath.Join(buildDir, "cloudflared.tgz")
		if err := downloadFile(assets.CloudflaredURL, tgzPath, proxyURL, 180*time.Second); err != nil {
			return "", "", fmt.Errorf("download cloudflared: %w", err)
		}
		defer os.Remove(tgzPath)
		if err := extractTarGzFile(tgzPath, assets.CloudflaredExe, cfdTarget); err != nil {
			return "", "", fmt.Errorf("extract cloudflared: %w", err)
		}
	} else {
		if err := downloadFile(assets.CloudflaredURL, cfdTarget, proxyURL, 180*time.Second); err != nil {
			return "", "", fmt.Errorf("download cloudflared: %w", err)
		}
	}
	chmodExec(cfdTarget)
	clearMacOSQuarantine(cfdTarget)

	caSrc := "/etc/ssl/certs/ca-certificates.crt"
	if data, err := os.ReadFile(caSrc); err == nil {
		_ = os.WriteFile(filepath.Join(buildDir, "ca-certificates.crt"), data, 0o644)
	}

	cfstURL := fetchCFSTDownloadURL(assets.CFSTAsset, proxyURL)
	archivePath := filepath.Join(binDir, assets.CFSTAsset)
	fmt.Fprintf(stdout, "==> 下载 CloudflareSpeedTest (%s): %s\n", assets.CFSTAsset, cfstURL)
	if err := downloadFile(cfstURL, archivePath, proxyURL, 180*time.Second); err != nil {
		return "", "", fmt.Errorf("download cfst: %w", err)
	}
	defer os.Remove(archivePath)

	extractDir := filepath.Join(binDir, fmt.Sprintf("cfst_%s_%s", osName, arch))
	_ = os.RemoveAll(extractDir)
	if err := os.MkdirAll(extractDir, 0o755); err != nil {
		return "", "", err
	}
	if strings.HasSuffix(assets.CFSTAsset, ".zip") {
		if err := extractZipAll(archivePath, extractDir); err != nil {
			return "", "", fmt.Errorf("extract cfst zip: %w", err)
		}
	} else {
		if err := extractTarGzAll(archivePath, extractDir); err != nil {
			return "", "", fmt.Errorf("extract cfst tar.gz: %w", err)
		}
	}

	cfstExe := "cfst"
	if osName == "windows" {
		cfstExe = "cfst.exe"
	}
	var cfstTarget string
	_ = filepath.WalkDir(extractDir, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return nil
		}
		if d.Name() == cfstExe && cfstTarget == "" {
			cfstTarget = p
		}
		return nil
	})
	if cfstTarget == "" {
		return "", "", fmt.Errorf("解压后未找到 %s", cfstExe)
	}
	chmodExec(cfstTarget)
	clearMacOSQuarantine(extractDir)

	fmt.Fprintf(stdout, "==> 二进制准备完成:\n  cloudflared: %s\n  cfst:        %s\n", cfdTarget, cfstTarget)
	return cfdTarget, cfstTarget, nil
}

// DetectLANIP probes the default outbound interface IPv4 without sending packets.
func DetectLANIP() string {
	conn, err := net.DialTimeout("udp4", "223.5.5.5:80", 2*time.Second)
	if err != nil {
		return "127.0.0.1"
	}
	defer conn.Close()
	if addr, ok := conn.LocalAddr().(*net.UDPAddr); ok && addr.IP != nil {
		return addr.IP.String()
	}
	return "127.0.0.1"
}

func randomAlnum(n int) (string, error) {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	out := make([]byte, n)
	for i, b := range buf {
		out[i] = alphabet[int(b)%len(alphabet)]
	}
	return string(out), nil
}

func randomHex(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// EnsureAuthEnv ensures optimizer/state/auth.env exists with password, token, cookie secret, and hub secret.
func EnsureAuthEnv(rootDir string) (string, string, string, error) {
	stateDir := filepath.Join(rootDir, "optimizer", "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return "", "", "", err
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(stateDir, 0o700)
	}
	authFile := filepath.Join(stateDir, "auth.env")

	if _, err := os.Stat(authFile); err == nil {
		m, err := config.ParseEnvFile(authFile)
		if err != nil {
			return "", "", "", err
		}
		pwd := m["CF_OPT_PASSWORD"]
		hubSecret, err := config.EnsureHubSecret(authFile, "")
		if err != nil {
			return "", "", "", err
		}
		if runtime.GOOS != "windows" {
			_ = os.Chmod(authFile, 0o600)
		}
		return pwd, authFile, hubSecret, nil
	}

	pwd, err := randomAlnum(16)
	if err != nil {
		return "", "", "", err
	}
	tok, err := randomHex(24)
	if err != nil {
		return "", "", "", err
	}
	sec, err := randomHex(32)
	if err != nil {
		return "", "", "", err
	}
	hubSec, err := randomHex(32)
	if err != nil {
		return "", "", "", err
	}

	content := fmt.Sprintf("CF_OPT_PASSWORD=%s\nCF_OPT_TOKEN=%s\nCF_OPT_COOKIE_SECRET=%s\nCF_OPT_HUB_SECRET=%s\n",
		pwd, tok, sec, hubSec)
	if err := netutil.AtomicWriteFile(authFile, []byte(content), 0o600); err != nil {
		return "", "", "", err
	}
	return pwd, authFile, hubSec, nil
}

// ResolveMgmtHost computes the management panel FQDN (Windows defaults to cf-opt-win.<domain>).
func ResolveMgmtHost(osName, domain, mgmtSub string) string {
	sub := strings.ToLower(strings.TrimSpace(mgmtSub))
	if sub != "" {
		if strings.Contains(sub, ".") {
			return sub
		}
		return sub + "." + domain
	}
	defaultSub := "cf-opt"
	if osName == "windows" {
		defaultSub = "cf-opt-win"
	}
	return defaultSub + "." + domain
}

// MergeCSV merges two lists of strings preserving order and removing duplicates.
func MergeCSV(oldVal string, newItems []string) string {
	var out []string
	seen := map[string]struct{}{}
	for _, raw := range strings.Split(oldVal, ",") {
		v := strings.TrimSpace(raw)
		if v != "" {
			if _, ok := seen[v]; !ok {
				seen[v] = struct{}{}
				out = append(out, v)
			}
		}
	}
	for _, raw := range newItems {
		v := strings.TrimSpace(raw)
		if v != "" {
			if _, ok := seen[v]; !ok {
				seen[v] = struct{}{}
				out = append(out, v)
			}
		}
	}
	return strings.Join(out, ",")
}

// WriteProjectEnv writes or updates <rootDir>/.env atomically.
func WriteProjectEnv(opts ProjectEnvOptions) (string, error) {
	envPath := filepath.Join(opts.RootDir, ".env")
	existing := map[string]string{}
	if opts.PreserveExisting {
		if m, err := config.ParseEnvFile(envPath); err == nil {
			existing = m
		}
	}

	uid := "1000"
	gid := "1000"
	dockerGID := "999"
	if opts.OSName != "windows" {
		if u := os.Getuid(); u >= 0 {
			uid = strconv.Itoa(u)
		}
		if g := os.Getgid(); g >= 0 {
			gid = strconv.Itoa(g)
			dockerGID = gid
		}
	}
	if opts.OSName == "linux" {
		if g, ok := lookupDockerGroupGID(); ok {
			dockerGID = g
		}
	}

	effMgmt := strings.ToLower(strings.TrimSpace(opts.MgmtHost))
	if effMgmt == "" {
		effMgmt = "cf-opt." + opts.Domain
	}
	protected := []string{effMgmt}
	if opts.OSName != "windows" {
		protected = append(protected, "ssh."+opts.Domain)
	}

	effRuntime := strings.TrimSpace(existing["CF_OPT_RUNTIME"])
	if effRuntime == "" {
		effRuntime = opts.RuntimeMode
	}
	effDesktop := "0"
	if opts.OSName == "windows" {
		if effRuntime == "docker" {
			effDesktop = "1"
		}
	} else if existing["CF_OPT_DESKTOP_MODE"] != "" {
		effDesktop = existing["CF_OPT_DESKTOP_MODE"]
	} else if effRuntime == "docker" && opts.OSName != "linux" {
		effDesktop = "1"
	} else if effRuntime == "native" && opts.OSName == "darwin" {
		effDesktop = "1"
	}

	effDomain := strings.TrimSpace(existing["CF_OPT_BASE_DOMAIN"])
	if effDomain == "" {
		effDomain = opts.Domain
	}
	effTunnel := strings.TrimSpace(existing["CF_OPT_TUNNEL_NAME"])
	if effTunnel == "" {
		effTunnel = opts.TunnelName
	}
	effVerify := strings.TrimSpace(existing["CF_OPT_VERIFY_HOST"])
	if effVerify == "" {
		effVerify = opts.VerifyHost
	}
	effLAN := strings.TrimSpace(existing["CF_OPT_LAN_IP"])
	if effLAN == "" {
		effLAN = opts.LANIP
	}
	effPort := strings.TrimSpace(existing["CF_OPT_PORT"])
	if effPort == "" {
		effPort = strconv.Itoa(opts.Port)
	}
	effDNSPort := strings.TrimSpace(existing["CF_OPT_DNS_PORT"])
	if effDNSPort == "" {
		effDNSPort = strconv.Itoa(opts.DNSPort)
	}
	effManaged := MergeCSV(existing["CF_OPT_MANAGED_HOSTS"], opts.ManagedHosts)
	effProtected := MergeCSV(existing["CF_OPT_PROTECTED_HOSTS"], protected)

	effHubURL := strings.TrimRight(strings.TrimSpace(opts.HubURL), "/")
	if effHubURL == "" {
		effHubURL = strings.TrimRight(strings.TrimSpace(existing["CF_OPT_HUB_URL"]), "/")
	}
	effNodeID := strings.TrimSpace(opts.NodeID)
	if effNodeID == "" {
		effNodeID = strings.TrimSpace(existing["CF_OPT_NODE_ID"])
	}

	kvPairs := [][2]string{
		{"CF_OPT_RUNTIME", effRuntime},
		{"CF_OPT_DESKTOP_MODE", effDesktop},
		{"CF_OPT_UID", strIfEmpty(strings.TrimSpace(existing["CF_OPT_UID"]), uid)},
		{"CF_OPT_GID", strIfEmpty(strings.TrimSpace(existing["CF_OPT_GID"]), gid)},
		{"CF_OPT_DOCKER_GID", strIfEmpty(strings.TrimSpace(existing["CF_OPT_DOCKER_GID"]), dockerGID)},
		{"CF_OPT_BASE_DOMAIN", effDomain},
		{"CF_OPT_TUNNEL_NAME", effTunnel},
		{"CF_OPT_VERIFY_HOST", effVerify},
		{"CF_OPT_MANAGED_HOSTS", effManaged},
		{"CF_OPT_PROTECTED_HOSTS", effProtected},
		{"CF_OPT_LAN_IP", effLAN},
		{"CF_OPT_PORT", effPort},
		{"CF_OPT_DNS_PORT", effDNSPort},
	}
	if effHubURL != "" {
		kvPairs = append(kvPairs, [2]string{"CF_OPT_HUB_URL", effHubURL})
	}
	if effNodeID != "" {
		kvPairs = append(kvPairs, [2]string{"CF_OPT_NODE_ID", effNodeID})
	}

	known := make(map[string]struct{}, len(kvPairs))
	lines := make([]string, 0, len(kvPairs)+len(existing))
	for _, kv := range kvPairs {
		known[kv[0]] = struct{}{}
		lines = append(lines, kv[0]+"="+kv[1])
	}
	var extraKeys []string
	for k := range existing {
		if _, ok := known[k]; !ok {
			extraKeys = append(extraKeys, k)
		}
	}
	sort.Strings(extraKeys)
	for _, k := range extraKeys {
		lines = append(lines, k+"="+existing[k])
	}

	content := strings.Join(lines, "\n") + "\n"
	if err := netutil.AtomicWriteFile(envPath, []byte(content), 0o600); err != nil {
		return "", err
	}
	return envPath, nil
}

func lookupDockerGroupGID() (string, bool) {
	data, err := os.ReadFile("/etc/group")
	if err != nil {
		return "", false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "docker:") {
			parts := strings.Split(line, ":")
			if len(parts) >= 3 && parts[2] != "" {
				return parts[2], true
			}
		}
	}
	return "", false
}

// RunTunnelLogin runs `cloudflared tunnel login` if config/cert.pem does not exist yet.
func RunTunnelLogin(cfdBin, configDir, rootDir string, stdout, stderr io.Writer) error {
	if stdout == nil {
		stdout = os.Stdout
	}
	if stderr == nil {
		stderr = os.Stderr
	}
	if err := os.MkdirAll(configDir, 0o755); err != nil {
		return err
	}
	certPath := filepath.Join(configDir, "cert.pem")
	if _, err := os.Stat(certPath); err == nil {
		fmt.Fprintf(stdout, "==> 已存在授权证书: %s\n", certPath)
		return nil
	}

	tmpHome, err := os.MkdirTemp("", "cf-login-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpHome)

	env := cleanProxyEnvWithHome(tmpHome)
	fmt.Fprintln(stdout, "==> 正在向 Cloudflare 请求一次性浏览器授权链接（请在浏览器打开链接并选择对应域名点击 Authorize）...")
	cmd := proc.Command(cfdBin, "tunnel", "login")
	cmd.Dir = rootDir
	cmd.Env = env
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("cloudflared tunnel login failed: %w", err)
	}

	srcCert := filepath.Join(tmpHome, ".cloudflared", "cert.pem")
	data, err := os.ReadFile(srcCert)
	if err != nil {
		return fmt.Errorf("未找到生成的 cert.pem (%s): %w", srcCert, err)
	}
	if err := netutil.AtomicWriteFile(certPath, data, 0o600); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "==> 授权证书已保存至: %s\n", certPath)
	return nil
}

// SetupTunnelAndRoutes creates the Cloudflare Tunnel, writes config.yml, binds DNS CNAMEs,
// prepares edge.env, and validates ingress rules.
func SetupTunnelAndRoutes(
	cfdBin, configDir, rootDir, tunnelName, domain string,
	routes []RouteEntry,
	runtimeMode, osName string,
	stdout io.Writer,
) (string, error) {
	if stdout == nil {
		stdout = os.Stdout
	}
	certPath := filepath.Join(configDir, "cert.pem")
	if _, err := os.Stat(certPath); err != nil {
		return "", fmt.Errorf("缺少授权证书 (%s)，请先执行 --step login", certPath)
	}

	env := netutil.CleanDirectEnv(os.Environ())
	existingJSONs, _ := filepath.Glob(filepath.Join(configDir, "*.json"))
	sort.Strings(existingJSONs)

	if len(existingJSONs) == 0 {
		fmt.Fprintf(stdout, "==> 创建隧道: %s\n", tunnelName)
		cmd := proc.Command(cfdBin, "tunnel", "--origincert", certPath, "create", tunnelName)
		cmd.Dir = rootDir
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		if err != nil {
			return "", fmt.Errorf("创建隧道失败: %w\n%s", err, strings.TrimSpace(string(out)))
		}
		existingJSONs, _ = filepath.Glob(filepath.Join(configDir, "*.json"))
		sort.Strings(existingJSONs)
		if len(existingJSONs) == 0 {
			// Check ~/.cloudflared/*.json fallback
			if home, herr := os.UserHomeDir(); herr == nil && home != "" {
				homeJSONs, _ := filepath.Glob(filepath.Join(home, ".cloudflared", "*.json"))
				for _, hj := range homeJSONs {
					dst := filepath.Join(configDir, filepath.Base(hj))
					if raw, rerr := os.ReadFile(hj); rerr == nil {
						_ = netutil.AtomicWriteFile(dst, raw, 0o600)
					}
				}
				existingJSONs, _ = filepath.Glob(filepath.Join(configDir, "*.json"))
				sort.Strings(existingJSONs)
			}
		}
		if len(existingJSONs) == 0 {
			return "", errors.New("未在配置目录找到隧道凭据 JSON 文件")
		}
	}

	credJSON := existingJSONs[0]
	tunnelID := strings.TrimSuffix(filepath.Base(credJSON), ".json")
	if osName != "windows" {
		_ = os.Chmod(credJSON, 0o600)
	}

	credRef := filepath.ToSlash(credJSON)
	if runtimeMode == "docker" {
		credRef = "/etc/cloudflared/" + tunnelID + ".json"
	}

	cfgYml := filepath.Join(configDir, "config.yml")
	if _, err := os.Stat(cfgYml); err != nil {
		lines := []string{
			"tunnel: " + tunnelID,
			"credentials-file: " + credRef,
			"",
			"ingress:",
		}
		for _, r := range routes {
			lines = append(lines, "  - hostname: "+r.Hostname)
			lines = append(lines, "    service: "+r.Service)
		}
		lines = append(lines, "  - service: http_status:404")
		if err := netutil.AtomicWriteFile(cfgYml, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
			return "", err
		}
	}

	for _, r := range routes {
		fmt.Fprintf(stdout, "==> 绑定 Cloudflare DNS CNAME: %s -> %s\n", r.Hostname, tunnelName)
		cmd := proc.Command(cfdBin, "tunnel", "--origincert", certPath, "route", "dns", tunnelName, r.Hostname)
		cmd.Dir = rootDir
		cmd.Env = env
		if out, err := cmd.CombinedOutput(); err != nil {
			msg := strings.TrimSpace(string(out))
			if msg != "" {
				fmt.Fprintln(stdout, msg)
			}
		}
	}

	edgeEnv := filepath.Join(configDir, "edge.env")
	if _, err := os.Stat(edgeEnv); err != nil {
		examplePath := filepath.Join(rootDir, "config", "edge.env.example")
		if raw, rerr := os.ReadFile(examplePath); rerr == nil {
			_ = os.WriteFile(edgeEnv, raw, 0o644)
		}
	}

	valCmd := proc.Command(cfdBin, "tunnel", "--config", cfgYml, "ingress", "validate")
	valCmd.Dir = rootDir
	valCmd.Env = env
	if out, err := valCmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("config.yml 校验失败: %s", strings.TrimSpace(string(out)))
	}
	fmt.Fprintf(stdout, "==> config.yml 语法校验通过 (%s)\n", cfgYml)
	return cfgYml, nil
}

func resolveSelfBinary(rootDir, osName string) string {
	exeName := "cf-opt"
	if osName == "windows" {
		exeName = "cf-opt.exe"
	}
	if exe, err := os.Executable(); err == nil && exe != "" {
		base := strings.ToLower(filepath.Base(exe))
		if strings.HasPrefix(base, "cf-opt") && !strings.HasSuffix(base, ".test") && !strings.HasSuffix(base, ".test.exe") {
			return exe
		}
	}
	candidates := []string{
		filepath.Join(rootDir, "build", exeName),
		filepath.Join(rootDir, exeName),
	}
	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && !info.IsDir() {
			return c
		}
	}
	return filepath.Join(rootDir, "build", exeName)
}

func copyFileWithMode(src, dst string, mode os.FileMode) error {
	if absS, err1 := filepath.Abs(src); err1 == nil {
		if absD, err2 := filepath.Abs(dst); err2 == nil && absS == absD {
			return nil
		}
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return netutil.AtomicWriteFile(dst, data, mode)
}

// InstallCLIWrapper installs/links the Go cf-opt binary to ~/.local/bin/cf-opt (Unix)
// or cf-opt.cmd in rootDir (Windows).
func InstallCLIWrapper(osName, rootDir string) (string, error) {
	selfBin := resolveSelfBinary(rootDir, osName)
	if osName == "windows" {
		dstCmd := filepath.Join(rootDir, "cf-opt.cmd")
		content := fmt.Sprintf("@echo off\r\n\"%s\" %%*\r\n", selfBin)
		if err := netutil.AtomicWriteFile(dstCmd, []byte(content), 0o644); err != nil {
			return "", err
		}
		return dstCmd, nil
	}

	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return selfBin, nil
	}
	localBin := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(localBin, 0o755); err != nil {
		return "", err
	}
	dst := filepath.Join(localBin, "cf-opt")
	if _, err := os.Lstat(dst); err == nil {
		_ = os.Remove(dst)
	}
	if err := os.Symlink(selfBin, dst); err != nil {
		if cErr := copyFileWithMode(selfBin, dst, 0o755); cErr != nil {
			return selfBin, nil
		}
	}
	return dst, nil
}

// InstallNativeService registers and starts the native cf-opt serve background service.
func InstallNativeService(osName, rootDir string, envMap map[string]string, authFile string) (string, error) {
	combined := make(map[string]string, len(envMap)+8)
	for k, v := range envMap {
		combined[k] = v
	}
	if authMap, err := config.ParseEnvFile(authFile); err == nil {
		for k, v := range authMap {
			combined[k] = v
		}
	}
	combined["CF_OPT_RUNTIME"] = "native"
	combined["CF_OPT_DATA_DIR"] = filepath.Join(rootDir, "optimizer", "state")
	combined["CF_OPT_CONFIG_DIR"] = filepath.Join(rootDir, "config")

	selfBin := resolveSelfBinary(rootDir, osName)
	logOut := filepath.Join(rootDir, "optimizer", "state", "optimizer.log")
	if err := os.MkdirAll(filepath.Dir(logOut), 0o755); err != nil {
		return "", err
	}

	switch osName {
	case "darwin":
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		agentsDir := filepath.Join(home, "Library", "LaunchAgents")
		if err := os.MkdirAll(agentsDir, 0o755); err != nil {
			return "", err
		}
		plistPath := filepath.Join(agentsDir, "com.cf-tunnel-kit.optimizer.plist")
		var keys []string
		for k := range combined {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var envXML strings.Builder
		for _, k := range keys {
			envXML.WriteString(fmt.Sprintf("      <key>%s</key><string>%s</string>\n", xmlEscape(k), xmlEscape(combined[k])))
		}
		plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.cf-tunnel-kit.optimizer</string>
  <key>ProgramArguments</key>
  <array>
    <string>%s</string>
    <string>serve</string>
  </array>
  <key>WorkingDirectory</key><string>%s</string>
  <key>EnvironmentVariables</key>
  <dict>
%s  </dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>%s</string>
  <key>StandardErrorPath</key><string>%s</string>
</dict>
</plist>
`, xmlEscape(selfBin), xmlEscape(rootDir), envXML.String(), xmlEscape(logOut), xmlEscape(logOut))
		if err := netutil.AtomicWriteFile(plistPath, []byte(plist), 0o644); err != nil {
			return "", err
		}
		_ = proc.Command("launchctl", "unload", plistPath).Run()
		if out, err := proc.Command("launchctl", "load", "-w", plistPath).CombinedOutput(); err != nil {
			return "", fmt.Errorf("launchctl load failed: %w\n%s", err, strings.TrimSpace(string(out)))
		}
		return fmt.Sprintf("macOS LaunchAgent 已加载: %s", plistPath), nil

	case "windows":
		runVBS := filepath.Join(rootDir, "optimizer", "state", "start-hidden.vbs")
		runCMD := filepath.Join(rootDir, "optimizer", "state", "run-native.cmd")
		var keys []string
		for k := range combined {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var cmdLines []string
		cmdLines = append(cmdLines, "@echo off", fmt.Sprintf(`cd /d "%s"`, rootDir))
		for _, k := range keys {
			cmdLines = append(cmdLines, fmt.Sprintf("set %s=%s", k, combined[k]))
		}
		cmdLines = append(cmdLines, fmt.Sprintf(`"%s" serve >> "%s" 2>&1`, selfBin, logOut))
		if err := netutil.AtomicWriteFile(runCMD, []byte(strings.Join(cmdLines, "\r\n")+"\r\n"), 0o644); err != nil {
			return "", err
		}
		vbs := fmt.Sprintf("CreateObject(\"WScript.Shell\").Run \"\"\"%s\"\"\", 0, False\r\n", runCMD)
		if err := netutil.AtomicWriteFile(runVBS, []byte(vbs), 0o644); err != nil {
			return "", err
		}
		taskName := "CFTunnelKitOptimizer"
		if out, err := proc.Command("schtasks", "/Create", "/F", "/TN", taskName, "/SC", "ONLOGON", "/TR", fmt.Sprintf(`wscript.exe "%s"`, runVBS)).CombinedOutput(); err != nil {
			return "", fmt.Errorf("schtasks create failed: %w\n%s", err, strings.TrimSpace(string(out)))
		}
		_ = proc.Command("wscript.exe", runVBS).Run()
		return fmt.Sprintf("Windows 计划任务已注册并启动: %s (%s)", taskName, runCMD), nil

	default:
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		unitDir := filepath.Join(home, ".config", "systemd", "user")
		if err := os.MkdirAll(unitDir, 0o755); err != nil {
			return "", err
		}
		unitPath := filepath.Join(unitDir, "cf-optimizer.service")
		envNative := filepath.Join(rootDir, "optimizer", "state", "native.env")
		var keys []string
		for k := range combined {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var envLines []string
		for _, k := range keys {
			envLines = append(envLines, fmt.Sprintf("%s=%s", k, combined[k]))
		}
		if err := netutil.AtomicWriteFile(envNative, []byte(strings.Join(envLines, "\n")+"\n"), 0o600); err != nil {
			return "", err
		}
		unit := fmt.Sprintf(`[Unit]
Description=CF Tunnel Kit Optimizer & Native Cloudflared Supervisor
After=network-online.target

[Service]
Type=simple
WorkingDirectory=%s
EnvironmentFile=%s
ExecStart=%s serve
Restart=always
RestartSec=3

[Install]
WantedBy=default.target
`, rootDir, envNative, selfBin)
		if err := netutil.AtomicWriteFile(unitPath, []byte(unit), 0o644); err != nil {
			return "", err
		}
		_ = proc.Command("systemctl", "--user", "daemon-reload").Run()
		if out, err := proc.Command("systemctl", "--user", "enable", "--now", "cf-optimizer.service").CombinedOutput(); err != nil {
			return "", fmt.Errorf("systemctl enable failed: %w\n%s", err, strings.TrimSpace(string(out)))
		}
		return fmt.Sprintf("Linux systemd --user 服务已启动: %s", unitPath), nil
	}
}

// StartDockerMode builds Docker images and starts containers via docker compose.
func StartDockerMode(osName, rootDir string, stdout, stderr io.Writer) (string, error) {
	if stdout == nil {
		stdout = os.Stdout
	}
	if stderr == nil {
		stderr = os.Stderr
	}
	cmds := [][]string{
		{"docker", "build", "-f", "docker/cloudflared.Dockerfile", "-t", "cloudflared:local", "."},
		{"docker", "build", "-f", "docker/optimizer.Dockerfile", "-t", "cf-optimizer:local", "."},
	}
	composeFile := "docker-compose.yml"
	if osName != "linux" {
		composeFile = "docker-compose.desktop.yml"
	}
	cmds = append(cmds, []string{"docker", "compose", "-f", composeFile, "up", "-d"})
	for _, argv := range cmds {
		c := proc.Command(argv[0], argv[1:]...)
		c.Dir = rootDir
		c.Stdout = stdout
		c.Stderr = stderr
		if err := c.Run(); err != nil {
			return "", fmt.Errorf("command %v failed: %w", argv, err)
		}
	}
	return fmt.Sprintf("Docker Compose (%s) 已启动", composeFile), nil
}

// WaitHealthz polls http://127.0.0.1:<port>/healthz until HTTP 200 or timeout.
func WaitHealthz(port int, timeout time.Duration) bool {
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	cli := netutil.NewDirectHTTPClient(2 * time.Second)
	urlStr := fmt.Sprintf("http://127.0.0.1:%d/healthz", port)
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		resp, err := cli.Get(urlStr)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return true
			}
		}
		time.Sleep(1 * time.Second)
	}
	return false
}

// FormatInstallSummary formats the post-install summary including Hub onboarding info.
func FormatInstallSummary(opts SummaryOptions) string {
	nodeURL := fmt.Sprintf("https://%s", opts.MgmtHost)
	suggestedNodeID := strings.TrimSpace(opts.NodeID)
	if suggestedNodeID == "" {
		if opts.OSName == "windows" {
			suggestedNodeID = "win"
		} else {
			suggestedNodeID = opts.OSName
		}
	}
	suggestedHubURL := strings.TrimRight(strings.TrimSpace(opts.HubURL), "/")
	if suggestedHubURL == "" {
		suggestedHubURL = "https://cf-opt-oracle." + opts.Domain
	}
	hbStatus := "未启用（如需双向连接，请在 .env 或启动环境中设置以下环境变量后重启服务）"
	if strings.TrimSpace(opts.HubURL) != "" && strings.TrimSpace(opts.NodeID) != "" {
		hbStatus = fmt.Sprintf("已配置 (CF_OPT_HUB_URL=%s, CF_OPT_NODE_ID=%s)，每30s上报 /api/hub/heartbeat", opts.HubURL, opts.NodeID)
	}
	lines := []string{
		"",
		"==================== 安装完成 ====================",
		fmt.Sprintf("  平台/架构:     %s/%s (%s)", opts.OSName, opts.Arch, opts.RuntimeMode),
		fmt.Sprintf("  隧道名称:      %s", opts.TunnelName),
		fmt.Sprintf("  管理子域:      %s", opts.MgmtHost),
		fmt.Sprintf("  控制台入口:    http://127.0.0.1:%d  (公网: %s)", opts.Port, nodeURL),
		fmt.Sprintf("  登录密码:      %s  (保存在 %s)", opts.Password, opts.AuthFile),
		fmt.Sprintf("  CLI 命令:      %s", opts.CLIPath),
		fmt.Sprintf("  服务状态:      %s", opts.ServiceMsg),
		"",
		"  Hub 纳管所需信息:",
		fmt.Sprintf("    Node URL:    %s", nodeURL),
		fmt.Sprintf("    Secret:      %s", opts.HubSecret),
		fmt.Sprintf("    单向心跳:    %s", hbStatus),
		fmt.Sprintf("    CF_OPT_HUB_URL=%s", suggestedHubURL),
		fmt.Sprintf("    CF_OPT_NODE_ID=%s", suggestedNodeID),
		fmt.Sprintf("    CF_OPT_HUB_SECRET=%s (已自动写入 auth.env，无需重复填写)", opts.HubSecret),
		"    # 配置后 Agent 每 30s 向 Hub POST /api/hub/heartbeat 发送 HMAC 签名状态快照",
		"==================================================",
	}
	return strings.Join(lines, "\n")
}

// RunWithIO runs the `cf-opt install` subcommand.
func RunWithIO(args []string, stdout, stderr io.Writer) int {
	if stdout == nil {
		stdout = os.Stdout
	}
	if stderr == nil {
		stderr = os.Stderr
	}

	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	fs.SetOutput(stderr)
	step := fs.String("step", "all", "分步执行阶段: all | fetch | login | setup | service")
	mode := fs.String("mode", "auto", "运行模式: auto | native | docker")
	domain := fs.String("domain", "", "托管在 Cloudflare 的主域名 (如 example.com)")
	tunnel := fs.String("tunnel", "", "隧道名称 (默认 nas-tunnel / desktop-tunnel)")
	mgmtSub := fs.String("mgmt-sub", "", "管理控制台子域名 (Windows 默认 cf-opt-win，其他平台默认 cf-opt)")
	hubURL := fs.String("hub-url", "", "可选: Hub 管理地址 (设置后启用每 30s 单向心跳)")
	nodeID := fs.String("node-id", "", "可选: 本节点在 Hub 中的 ID (与 --hub-url 配合启用单向心跳)")
	lanIP := fs.String("lan-ip", "", "本机局域网 IP (默认自动探测)")
	nasPort := fs.Int("nas-port", 5666, "首个默认暴露服务端口 (如 fnOS 5666 或本地 Web 8080)")
	port := fs.Int("port", 18099, "Web 控制台端口 (默认 18099)")
	dnsPort := fs.Int("dns-port", 18053, "内置优选 DNS UDP 端口 (默认 18053)")
	routesRaw := fs.String("routes", "", "逗号分隔的初始路由，格式 sub=url")
	proxy := fs.String("proxy", "", "下载二进制时使用的可选 HTTP 代理 (如 http://127.0.0.1:7890)")
	installService := fs.Bool("install-service", false, "注册开机/登录自启并在后台启动")
	nonInteractive := fs.Bool("non-interactive", false, "非交互模式 (缺少必填参数时直接报错而不询问)")
	preserveExisting := fs.Bool("preserve-existing", false, "幂等模式: 保留已有 .env、二进制与路由配置，仅补齐 Hub 参数并确保服务运行")
	rootOverride := fs.String("root", "", "仓库根目录 (默认自动探测)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	switch *step {
	case "all", "fetch", "login", "setup", "service":
	default:
		fmt.Fprintf(stderr, "ERROR: invalid --step %q\n", *step)
		return 2
	}
	switch *mode {
	case "auto", "native", "docker":
	default:
		fmt.Fprintf(stderr, "ERROR: invalid --mode %q\n", *mode)
		return 2
	}

	rootDir := strings.TrimSpace(*rootOverride)
	if rootDir == "" {
		if cwd, err := os.Getwd(); err == nil && cwd != "" {
			rootDir = cwd
		} else {
			rootDir = "."
		}
	}

	osName, arch, err := DetectPlatform("", "")
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 1
	}

	existingEnv := map[string]string{}
	if *preserveExisting {
		if m, err := config.ParseEnvFile(filepath.Join(rootDir, ".env")); err == nil {
			existingEnv = m
		}
	}

	runtimeMode := *mode
	if runtimeMode == "auto" {
		if rt := existingEnv["CF_OPT_RUNTIME"]; rt == "docker" || rt == "native" {
			runtimeMode = rt
		} else if osName == "linux" {
			if _, err := exec.LookPath("docker"); err == nil {
				runtimeMode = "docker"
			} else {
				runtimeMode = "native"
			}
		} else {
			runtimeMode = "native"
		}
	}
	fmt.Fprintf(stdout, "==> 检测到平台: %s/%s | 选择运行模式: %s\n", osName, arch, runtimeMode)

	assets, err := ResolveReleaseAssets(osName, arch)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 1
	}
	cfdBin := filepath.Join(rootDir, "build", assets.CloudflaredExe)
	hasCFST := hasCFSTBinary(filepath.Join(rootDir, "optimizer", "bin"), osName)
	_, cfdExistsErr := os.Stat(cfdBin)
	cfdExists := cfdExistsErr == nil

	if *step == "fetch" {
		if *preserveExisting && cfdExists && hasCFST {
			fmt.Fprintf(stdout, "==> 已存在二进制文件，跳过重复下载: %s\n", cfdBin)
			return 0
		}
		if _, _, err := FetchBinaries(rootDir, osName, arch, *proxy, stdout); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 1
		}
		return 0
	}

	if *step == "all" {
		if !cfdExists || !hasCFST || !*preserveExisting {
			if _, _, err := FetchBinaries(rootDir, osName, arch, *proxy, stdout); err != nil {
				fmt.Fprintf(stderr, "ERROR: %v\n", err)
				return 1
			}
		} else {
			fmt.Fprintf(stdout, "==> 已存在二进制文件，跳过重复下载: %s\n", cfdBin)
		}
	}

	if *step == "login" {
		if err := RunTunnelLogin(cfdBin, filepath.Join(rootDir, "config"), rootDir, stdout, stderr); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 1
		}
		return 0
	}

	dom := strings.ToLower(strings.TrimSpace(*domain))
	if dom == "" {
		dom = strings.ToLower(strings.TrimSpace(existingEnv["CF_OPT_BASE_DOMAIN"]))
	}
	if dom == "" && !*nonInteractive {
		fmt.Fprint(stdout, "请输入已托管在 Cloudflare 的主域名 (例如 example.com): ")
		reader := bufio.NewReader(os.Stdin)
		line, _ := reader.ReadString('\n')
		dom = strings.ToLower(strings.TrimSpace(line))
	}
	if dom == "" {
		fmt.Fprintln(stderr, "ERROR: 请通过 --domain 指定托管在 Cloudflare 的主域名")
		return 1
	}

	defaultTunnel := "nas-tunnel"
	if osName != "linux" {
		defaultTunnel = "desktop-tunnel"
	}
	if osName == "windows" {
		defaultTunnel = "win-tunnel"
	}
	tunName := strings.TrimSpace(*tunnel)
	if tunName == "" {
		tunName = strings.TrimSpace(existingEnv["CF_OPT_TUNNEL_NAME"])
	}
	if tunName == "" {
		tunName = defaultTunnel
	}

	mgmtHost := ResolveMgmtHost(osName, dom, *mgmtSub)
	effLAN := strings.TrimSpace(*lanIP)
	if effLAN == "" {
		effLAN = strings.TrimSpace(existingEnv["CF_OPT_LAN_IP"])
	}
	if effLAN == "" {
		effLAN = DetectLANIP()
	}

	effPort := *port
	if *preserveExisting {
		if p, err := strconv.Atoi(strings.TrimSpace(existingEnv["CF_OPT_PORT"])); err == nil && p > 0 {
			effPort = p
		}
	}
	effDNSPort := *dnsPort
	if *preserveExisting {
		if p, err := strconv.Atoi(strings.TrimSpace(existingEnv["CF_OPT_DNS_PORT"])); err == nil && p > 0 {
			effDNSPort = p
		}
	}

	svcHost := "127.0.0.1"
	if runtimeMode == "docker" && osName != "linux" {
		svcHost = "host.docker.internal"
	}

	var routes []RouteEntry
	if strings.TrimSpace(*routesRaw) != "" {
		for _, pair := range strings.Split(*routesRaw, ",") {
			if !strings.Contains(pair, "=") {
				continue
			}
			sub, target, _ := strings.Cut(pair, "=")
			sub = strings.ToLower(strings.TrimSpace(sub))
			target = strings.TrimSpace(target)
			host := sub
			if !strings.Contains(sub, ".") {
				host = sub + "." + dom
			}
			routes = append(routes, RouteEntry{Hostname: host, Service: target})
		}
	} else {
		if osName == "linux" {
			routes = append(routes, RouteEntry{
				Hostname: "nas." + dom,
				Service:  fmt.Sprintf("http://%s:%d", svcHost, *nasPort),
			})
		}
		routes = append(routes, RouteEntry{
			Hostname: mgmtHost,
			Service:  fmt.Sprintf("http://127.0.0.1:%d", effPort),
		})
		if osName != "windows" {
			routes = append(routes, RouteEntry{
				Hostname: "ssh." + dom,
				Service:  fmt.Sprintf("ssh://%s:22", svcHost),
			})
		}
	}

	hasMgmt := false
	for _, r := range routes {
		if r.Hostname == mgmtHost {
			hasMgmt = true
			break
		}
	}
	if !hasMgmt {
		routes = append(routes, RouteEntry{
			Hostname: mgmtHost,
			Service:  fmt.Sprintf("http://127.0.0.1:%d", effPort),
		})
	}

	verifyHost := routes[0].Hostname
	managedHosts := make([]string, 0, len(routes))
	for _, r := range routes {
		managedHosts = append(managedHosts, r.Hostname)
	}

	pwd, authFile, hubSecret, err := EnsureAuthEnv(rootDir)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 1
	}

	envPath, err := WriteProjectEnv(ProjectEnvOptions{
		RootDir:          rootDir,
		OSName:           osName,
		RuntimeMode:      runtimeMode,
		Domain:           dom,
		TunnelName:       tunName,
		VerifyHost:       verifyHost,
		LANIP:            effLAN,
		Port:             effPort,
		DNSPort:          effDNSPort,
		ManagedHosts:     managedHosts,
		MgmtHost:         mgmtHost,
		HubURL:           *hubURL,
		NodeID:           *nodeID,
		PreserveExisting: *preserveExisting,
	})
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 1
	}

	configDir := filepath.Join(rootDir, "config")
	if *step == "all" {
		if err := RunTunnelLogin(cfdBin, configDir, rootDir, stdout, stderr); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 1
		}
	}

	var cliPath string
	serviceMsg := "未注册自启 (如需立即后台运行，请追加 --install-service)"
	if *step == "all" || *step == "setup" {
		if _, err := SetupTunnelAndRoutes(cfdBin, configDir, rootDir, tunName, dom, routes, runtimeMode, osName, stdout); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 1
		}
		if cliPath, err = InstallCLIWrapper(osName, rootDir); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 1
		}
	}

	if *step == "all" || *step == "service" {
		if *installService || *step == "service" {
			if runtimeMode == "docker" {
				if serviceMsg, err = StartDockerMode(osName, rootDir, stdout, stderr); err != nil {
					fmt.Fprintf(stderr, "ERROR: %v\n", err)
					return 1
				}
			} else {
				envMap, _ := config.ParseEnvFile(envPath)
				if serviceMsg, err = InstallNativeService(osName, rootDir, envMap, authFile); err != nil {
					fmt.Fprintf(stderr, "ERROR: %v\n", err)
					return 1
				}
			}
			if WaitHealthz(effPort, 20*time.Second) {
				fmt.Fprintln(stdout, "==> 健康检查 /healthz 返回 200 OK")
			} else {
				fmt.Fprintln(stderr, "==> 提示: 服务正在后台拉起，若 10 秒后仍未就绪请检查日志")
			}
		}
	}

	if cliPath == "" {
		cliPath = resolveSelfBinary(rootDir, osName)
	}
	fmt.Fprintln(stdout, FormatInstallSummary(SummaryOptions{
		OSName:      osName,
		Arch:        arch,
		RuntimeMode: runtimeMode,
		TunnelName:  tunName,
		Domain:      dom,
		MgmtHost:    mgmtHost,
		Port:        effPort,
		Password:    pwd,
		AuthFile:    authFile,
		HubSecret:   hubSecret,
		CLIPath:     cliPath,
		ServiceMsg:  serviceMsg,
		HubURL:      *hubURL,
		NodeID:      *nodeID,
	}))
	return 0
}

func hasCFSTBinary(binDir, osName string) bool {
	target := "cfst"
	if osName == "windows" {
		target = "cfst.exe"
	}
	found := false
	_ = filepath.WalkDir(binDir, func(_ string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && d.Name() == target {
			found = true
			return errors.New("stop")
		}
		return nil
	})
	return found
}

func cleanProxyEnvWithHome(tmpHome string) []string {
	clean := netutil.CleanDirectEnv(os.Environ())
	out := make([]string, 0, len(clean)+2)
	for _, kv := range clean {
		k, _, _ := strings.Cut(kv, "=")
		if k == "HOME" || k == "USERPROFILE" {
			continue
		}
		out = append(out, kv)
	}
	out = append(out, "HOME="+tmpHome, "USERPROFILE="+tmpHome)
	return out
}

func xmlEscape(s string) string {
	r := strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		"\"", "&quot;",
		"'", "&apos;",
	)
	return r.Replace(s)
}

func strIfEmpty(v, fallback string) string {
	if v != "" {
		return v
	}
	return fallback
}
