package config

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"cf-tunnel-kit/internal/netutil"
)

// Build & protocol metadata (injected at link time via -ldflags).
var (
	AppVersion = "2.0.0"
	APIVersion = 2
	GitCommit  = ""
)

// Config holds all runtime configuration resolved from environment variables and .env/auth.env files.
type Config struct {
	InDocker             bool
	RuntimeMode          string // "docker" or "native"
	DesktopMode          bool
	AppPort              int
	DNSPort              int
	RepoRoot             string
	DataDir              string
	ConfigDir            string
	WebDir               string
	AuthEnvPath          string
	StatePath            string
	NodesConfigPath      string
	HubEnabled           bool
	HubSecret            string
	HubReportURL         string
	NodeID               string
	BaseDomain           string
	TunnelName           string
	VerifyHost           string
	CloudflaredBin       string
	CFSTBin              string
	CFSTDir              string
	DockerSocket         string
	ProtectedHosts       []string
	ManagedHosts         []string
	LANIP                string
	MetricsURL           string
	CloudflaredContainer string
	UpstreamDNS          string
	Password             string
	Token                string
	CookieSecret         string
	LocalTokenOnly       bool
}

// ParseEnvText parses KEY=VALUE lines from .env / auth.env text.
// Supports CRLF/LF, blank lines, # comments, optional "export " prefix, and single/double quotes.
func ParseEnvText(content string) map[string]string {
	out := make(map[string]string)
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	for _, rawLine := range strings.Split(normalized, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "export ") && len(line) > len("export ") {
			rest := strings.TrimSpace(line[len("export "):])
			if strings.Contains(rest, "=") {
				line = rest
			}
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		if key == "" {
			continue
		}
		val := strings.TrimSpace(v)
		if len(val) >= 2 {
			if (val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'') {
				val = val[1 : len(val)-1]
			}
		}
		out[key] = val
	}
	return out
}

// ParseEnvFile parses a .env or auth.env file. Missing files return an empty map and nil error.
func ParseEnvFile(path string) (map[string]string, error) {
	if strings.TrimSpace(path) == "" {
		return map[string]string{}, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]string{}, nil
		}
		return nil, fmt.Errorf("read env file %s: %w", path, err)
	}
	return ParseEnvText(string(data)), nil
}

// LoadOptions customizes Config loading for tests and alternate environments.
type LoadOptions struct {
	InDocker   *bool
	RepoRoot   string
	EnvFiles   []string
	LookupEnv  func(string) (string, bool)
	SkipBinRes bool
}

// Load resolves Config using process environment variables and optional .env / auth.env fallbacks.
// Precedence: process env > later EnvFiles > earlier EnvFiles > defaults.
func Load(opts ...LoadOptions) (*Config, error) {
	var opt LoadOptions
	if len(opts) > 0 {
		opt = opts[0]
	}

	lookup := opt.LookupEnv
	if lookup == nil {
		lookup = os.LookupEnv
	}

	inDocker := fileExists("/.dockerenv")
	if opt.InDocker != nil {
		inDocker = *opt.InDocker
	}

	repoRoot := strings.TrimSpace(opt.RepoRoot)
	if repoRoot == "" {
		repoRoot = detectRepoRoot()
	}

	// Pre-resolve file env layers in order (.env then auth.env, or caller-specified files)
	fileMap := make(map[string]string)
	envFiles := opt.EnvFiles
	if len(envFiles) == 0 {
		if repoRoot != "" {
			envFiles = append(envFiles, filepath.Join(repoRoot, ".env"))
		}
		// Preliminary DataDir to locate default auth.env
		preDataDir := "/data"
		if !inDocker {
			preDataDir = filepath.Join(repoRoot, "optimizer", "state")
		}
		envFiles = append(envFiles, filepath.Join(preDataDir, "auth.env"))
	}
	for _, p := range envFiles {
		m, err := ParseEnvFile(p)
		if err != nil {
			return nil, err
		}
		for k, v := range m {
			fileMap[k] = v
		}
	}

	getStr := func(key, def string) string {
		if v, ok := lookup(key); ok && strings.TrimSpace(v) != "" {
			return v
		}
		if v, ok := fileMap[key]; ok && strings.TrimSpace(v) != "" {
			return v
		}
		return def
	}
	getRaw := func(key, def string) string {
		if v, ok := lookup(key); ok && v != "" {
			return v
		}
		if v, ok := fileMap[key]; ok && v != "" {
			return v
		}
		return def
	}
	getInt := func(key string, def int) int {
		v := strings.TrimSpace(getStr(key, ""))
		if v == "" {
			return def
		}
		n, err := strconv.Atoi(v)
		if err != nil {
			return def
		}
		return n
	}
	getBool := func(key string, def bool) bool {
		v := strings.TrimSpace(getStr(key, ""))
		if v == "" {
			return def
		}
		switch strings.ToLower(v) {
		case "1", "true", "yes", "on":
			return true
		case "0", "false", "no", "off":
			return false
		default:
			return def
		}
	}

	runtimeMode := strings.ToLower(strings.TrimSpace(getStr("CF_OPT_RUNTIME", "")))
	if runtimeMode != "docker" && runtimeMode != "native" {
		if inDocker {
			runtimeMode = "docker"
		} else {
			runtimeMode = "native"
		}
	}

	defaultDataDir := "/data"
	defaultConfigDir := "/etc/cloudflared"
	if !inDocker {
		defaultDataDir = filepath.Join(repoRoot, "optimizer", "state")
		defaultConfigDir = filepath.Join(repoRoot, "config")
	}
	dataDir := getStr("CF_OPT_DATA_DIR", defaultDataDir)
	configDir := getStr("CF_OPT_CONFIG_DIR", defaultConfigDir)
	authEnvPath := getStr("CF_OPT_AUTH_FILE", filepath.Join(dataDir, "auth.env"))

	// If CF_OPT_DATA_DIR or CF_OPT_AUTH_FILE pointed elsewhere, read that auth.env too if not explicitly passed
	if len(opt.EnvFiles) == 0 && authEnvPath != "" {
		if m, err := ParseEnvFile(authEnvPath); err == nil {
			for k, v := range m {
				fileMap[k] = v
			}
		}
	}

	baseDomain := strings.ToLower(strings.TrimSpace(getStr("CF_OPT_BASE_DOMAIN", "example.com")))
	if baseDomain == "" {
		baseDomain = "example.com"
	}
	tunnelName := strings.TrimSpace(getStr("CF_OPT_TUNNEL_NAME", "nas-tunnel"))
	if tunnelName == "" {
		tunnelName = "nas-tunnel"
	}
	verifyHost := strings.TrimSpace(getStr("CF_OPT_VERIFY_HOST", "nas."+baseDomain))
	if verifyHost == "" {
		verifyHost = "nas." + baseDomain
	}

	protectedSet := map[string]struct{}{}
	protectedDefault := "cf-opt." + baseDomain + ",ssh." + baseDomain
	for _, h := range strings.Split(getStr("CF_OPT_PROTECTED_HOSTS", protectedDefault), ",") {
		hl := strings.ToLower(strings.TrimSpace(h))
		if hl != "" {
			protectedSet[hl] = struct{}{}
		}
	}
	if strings.HasPrefix(strings.ToLower(verifyHost), "cf-opt") {
		protectedSet[strings.ToLower(verifyHost)] = struct{}{}
	}

	managedSet := map[string]struct{}{}
	managedDefault := "nas." + baseDomain + ",cf-opt." + baseDomain + ",ssh." + baseDomain
	for _, h := range strings.Split(getStr("CF_OPT_MANAGED_HOSTS", managedDefault), ",") {
		hl := strings.ToLower(strings.TrimSpace(h))
		if hl != "" {
			managedSet[hl] = struct{}{}
		}
	}

	var cfBin, cfstBin, cfstDir, dockerSock string
	if !opt.SkipBinRes {
		cfBin = resolveCloudflaredBin(getStr("CF_OPT_CLOUDFLARED_BIN", ""), repoRoot)
		cfstBin = resolveCFSTBin(getStr("CF_OPT_CFST_BIN", ""), repoRoot)
		cfstDir = getStr("CF_OPT_CFST_DIR", "")
		if cfstDir == "" {
			if cfstBin != "" {
				cfstDir = filepath.Dir(cfstBin)
			} else {
				cfstDir = "/opt/cfst"
			}
		}
		dockerSock = resolveDockerSocket(getStr("CF_OPT_DOCKER_SOCKET", ""))
	}

	cfg := &Config{
		InDocker:             inDocker,
		RuntimeMode:          runtimeMode,
		DesktopMode:          getBool("CF_OPT_DESKTOP_MODE", false),
		AppPort:              getInt("CF_OPT_PORT", 18099),
		DNSPort:              getInt("CF_OPT_DNS_PORT", 18053),
		RepoRoot:             repoRoot,
		DataDir:              dataDir,
		ConfigDir:            configDir,
		WebDir:               strings.TrimSpace(getStr("CF_OPT_WEB_DIR", "")),
		AuthEnvPath:          authEnvPath,
		StatePath:            filepath.Join(dataDir, "state.json"),
		NodesConfigPath:      filepath.Join(dataDir, "nodes.json"),
		HubEnabled:           getBool("CF_OPT_HUB_ENABLED", false),
		HubSecret:            strings.TrimSpace(getStr("CF_OPT_HUB_SECRET", "")),
		HubReportURL:         strings.TrimRight(strings.TrimSpace(getStr("CF_OPT_HUB_URL", "")), "/"),
		NodeID:               strings.TrimSpace(getStr("CF_OPT_NODE_ID", "")),
		BaseDomain:           baseDomain,
		TunnelName:           tunnelName,
		VerifyHost:           verifyHost,
		CloudflaredBin:       cfBin,
		CFSTBin:              cfstBin,
		CFSTDir:              cfstDir,
		DockerSocket:         dockerSock,
		ProtectedHosts:       sortedKeys(protectedSet),
		ManagedHosts:         sortedKeys(managedSet),
		LANIP:                strings.TrimSpace(getStr("CF_OPT_LAN_IP", "192.168.1.100")),
		MetricsURL:           strings.TrimSpace(getStr("CF_OPT_METRICS_URL", "http://127.0.0.1:20241/metrics")),
		CloudflaredContainer: strings.TrimSpace(getStr("CF_OPT_CLOUDFLARED_CONTAINER", "cloudflared")),
		UpstreamDNS:          strings.TrimSpace(getStr("CF_OPT_UPSTREAM_DNS", "")),
		Password:             getRaw("CF_OPT_PASSWORD", ""),
		Token:                getRaw("CF_OPT_TOKEN", ""),
		CookieSecret:         getRaw("CF_OPT_COOKIE_SECRET", ""),
		LocalTokenOnly:       getBool("CF_OPT_LOCAL_TOKEN_ONLY", true),
	}
	return cfg, nil
}

// EnsureHubSecret ensures CF_OPT_HUB_SECRET exists and is persisted in authEnvPath
// with 0600 permissions while preserving all existing lines in authEnvPath.
// Priority matches Python config.ensure_hub_secret():
// 1. envSecret (non-empty override or os.Getenv("CF_OPT_HUB_SECRET"))
// 2. existing CF_OPT_HUB_SECRET in authEnvPath
// 3. newly generated 64-hex random secret (32 bytes)
// If fileSecret is empty or envSecret differs from fileSecret, authEnvPath is updated atomically.
func EnsureHubSecret(authEnvPath string, envSecretOverride ...string) (string, error) {
	var envSecret string
	if len(envSecretOverride) > 0 {
		envSecret = strings.TrimSpace(envSecretOverride[0])
	} else {
		envSecret = strings.TrimSpace(os.Getenv("CF_OPT_HUB_SECRET"))
	}

	var lines []string
	var fileSecret string
	foundIdx := -1

	if raw, err := os.ReadFile(authEnvPath); err == nil {
		normalized := strings.ReplaceAll(string(raw), "\r\n", "\n")
		normalized = strings.TrimSuffix(normalized, "\n")
		if normalized != "" {
			lines = strings.Split(normalized, "\n")
		}
		for idx, rawLine := range lines {
			s := strings.TrimSpace(rawLine)
			if s == "" || strings.HasPrefix(s, "#") || !strings.Contains(s, "=") {
				continue
			}
			k, v, _ := strings.Cut(s, "=")
			if strings.TrimSpace(k) == "CF_OPT_HUB_SECRET" {
				foundIdx = idx
				fileSecret = strings.TrimSpace(v)
				if len(fileSecret) >= 2 {
					if (fileSecret[0] == '"' && fileSecret[len(fileSecret)-1] == '"') ||
						(fileSecret[0] == '\'' && fileSecret[len(fileSecret)-1] == '\'') {
						fileSecret = fileSecret[1 : len(fileSecret)-1]
					}
				}
				break
			}
		}
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("read auth env %s: %w", authEnvPath, err)
	}

	secret := envSecret
	if secret == "" {
		secret = fileSecret
	}
	if secret == "" {
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			return "", fmt.Errorf("generate hub secret: %w", err)
		}
		secret = hex.EncodeToString(buf)
	}

	if fileSecret == "" || (envSecret != "" && fileSecret != envSecret) {
		newLine := "CF_OPT_HUB_SECRET=" + secret
		if foundIdx >= 0 {
			lines[foundIdx] = newLine
		} else {
			lines = append(lines, newLine)
		}
		content := strings.Join(lines, "\n") + "\n"
		if err := netutil.AtomicWriteFile(authEnvPath, []byte(content), 0o600); err != nil {
			return "", fmt.Errorf("write auth env %s: %w", authEnvPath, err)
		}
	}

	if len(envSecretOverride) == 0 {
		_ = os.Setenv("CF_OPT_HUB_SECRET", secret)
	}
	return secret, nil
}

func detectRepoRoot() string {
	wd, err := os.Getwd()
	if err != nil {
		return "."
	}
	return wd
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func sortedKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func resolveCloudflaredBin(explicit, repoRoot string) string {
	if explicit != "" {
		return explicit
	}
	exe := "cloudflared"
	if runtime.GOOS == "windows" {
		exe = "cloudflared.exe"
	}
	candidates := []string{
		filepath.Join(repoRoot, "build", exe),
		filepath.Join("/usr/local/bin", exe),
		filepath.Join("/opt/homebrew/bin", exe),
	}
	for _, p := range candidates {
		if fileExists(p) {
			return p
		}
	}
	if p, err := exec.LookPath(exe); err == nil {
		return p
	}
	return exe
}

func resolveCFSTBin(explicit, repoRoot string) string {
	if explicit != "" {
		return explicit
	}
	exe := "cfst"
	if runtime.GOOS == "windows" {
		exe = "cfst.exe"
	}
	candidates := []string{
		filepath.Join(repoRoot, "optimizer", "bin", exe),
		filepath.Join(repoRoot, "build", exe),
		filepath.Join("/usr/local/bin", exe),
		filepath.Join("/opt/cfst", exe),
	}
	for _, p := range candidates {
		if fileExists(p) {
			return p
		}
	}
	if p, err := exec.LookPath(exe); err == nil {
		return p
	}
	return ""
}

func resolveDockerSocket(explicit string) string {
	if explicit != "" {
		return explicit
	}
	candidates := []string{"/var/run/docker.sock"}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates,
			filepath.Join(home, ".docker", "run", "docker.sock"),
			filepath.Join(home, ".docker", "docker.sock"),
		)
	}
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return "/var/run/docker.sock"
}
