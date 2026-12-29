package runtime

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	stdruntime "runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"cf-tunnel-kit/internal/config"
	"cf-tunnel-kit/internal/proc"
)

const (
	maxCloudflaredLogBytes  = 5 * 1024 * 1024
	defaultWatchdogInterval = 2500 * time.Millisecond
)

// Controller abstracts cloudflared/optimizer lifecycle management across docker and native modes.
type Controller interface {
	Mode() string
	Start() (bool, string)
	Stop()
	RestartContainer(name string, stopTimeout int) (bool, string)
	ListContainers() []ContainerInfo
}

// NewController constructs the appropriate runtime Controller from Config.
func NewController(cfg *config.Config) Controller {
	if cfg == nil {
		return NewDockerController("", "cloudflared", nil)
	}
	if strings.EqualFold(cfg.RuntimeMode, "docker") {
		return NewDockerController(cfg.DockerSocket, cfg.CloudflaredContainer, nil)
	}
	return NewNativeProcessController(NativeOptions{
		CloudflaredBin: cfg.CloudflaredBin,
		ConfigDir:      cfg.ConfigDir,
		DataDir:        cfg.DataDir,
		MetricsURL:     cfg.MetricsURL,
	})
}

// ReadEdgeEnvFile parses config/edge.env returning CF_PROTOCOL, CF_EDGE_IP_VERSION, CF_EDGES.
func ReadEdgeEnvFile(envPath string) map[string]string {
	values := map[string]string{
		"CF_PROTOCOL":        "auto",
		"CF_EDGE_IP_VERSION": "auto",
		"CF_EDGES":           "",
	}
	raw, err := os.ReadFile(envPath)
	if err != nil {
		return values
	}
	normalized := strings.ReplaceAll(string(raw), "\r\n", "\n")
	for _, rawLine := range strings.Split(normalized, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || !strings.Contains(line, "=") {
			continue
		}
		k, v, _ := strings.Cut(line, "=")
		key := strings.TrimSpace(k)
		if _, ok := values[key]; ok {
			val := strings.TrimSpace(v)
			val = strings.Trim(val, `"'`)
			values[key] = val
		}
	}
	return values
}

// BuildCloudflaredArgs constructs cloudflared CLI flags from config.yml, edge.env, and metricsURL.
func BuildCloudflaredArgs(configDir, metricsURL string) []string {
	if strings.TrimSpace(metricsURL) == "" {
		metricsURL = "http://127.0.0.1:20241/metrics"
	}
	parsed, err := url.Parse(metricsURL)
	metricsHost := "127.0.0.1"
	metricsPort := "20241"
	if err == nil && parsed != nil {
		if h := parsed.Hostname(); h != "" {
			metricsHost = h
		}
		if p := parsed.Port(); p != "" {
			metricsPort = p
		}
	}
	metricsAddr := fmt.Sprintf("%s:%s", metricsHost, metricsPort)
	cfgYML := filepath.ToSlash(filepath.Join(configDir, "config.yml"))
	edgeCfg := ReadEdgeEnvFile(filepath.Join(configDir, "edge.env"))

	args := []string{
		"tunnel",
		"--no-autoupdate",
		"--metrics", metricsAddr,
		"--config", cfgYML,
	}

	proto := strings.ToLower(strings.TrimSpace(edgeCfg["CF_PROTOCOL"]))
	if proto != "" && proto != "auto" {
		args = append(args, "--protocol", proto)
	}
	ipv := strings.ToLower(strings.TrimSpace(edgeCfg["CF_EDGE_IP_VERSION"]))
	if ipv != "" && ipv != "auto" {
		args = append(args, "--edge-ip-version", ipv)
	}
	for _, ep := range strings.Split(edgeCfg["CF_EDGES"], ",") {
		ep = strings.TrimSpace(ep)
		if ep != "" {
			args = append(args, "--edge", ep)
		}
	}
	args = append(args, "run")
	return args
}

// DockerController manages containers over Docker Unix socket with CLI fallback.
type DockerController struct {
	SocketPath    string
	ContainerName string
	Docker        *DockerClient
	lookPathFn    func(string) (string, error)
	runCmdFn      func(ctx context.Context, name string, args ...string) (string, string, error)
}

// NewDockerController creates a DockerController.
func NewDockerController(socketPath, containerName string, client *DockerClient) *DockerController {
	if strings.TrimSpace(socketPath) == "" {
		socketPath = "/var/run/docker.sock"
	}
	if strings.TrimSpace(containerName) == "" {
		containerName = "cloudflared"
	}
	if client == nil {
		client = NewDockerClient(socketPath)
	}
	return &DockerController{
		SocketPath:    socketPath,
		ContainerName: containerName,
		Docker:        client,
		lookPathFn:    exec.LookPath,
		runCmdFn:      defaultRunCmd,
	}
}

func defaultRunCmd(ctx context.Context, name string, args ...string) (string, string, error) {
	cmd := proc.CommandContext(ctx, name, args...)
	var outBuf, errBuf strings.Builder
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	return outBuf.String(), errBuf.String(), err
}

func (d *DockerController) Mode() string { return "docker" }

func (d *DockerController) Start() (bool, string) {
	return true, "managed by docker"
}

func (d *DockerController) Stop() {}

func (d *DockerController) socketExists() bool {
	if stdruntime.GOOS == "windows" {
		return false
	}
	info, err := os.Stat(d.SocketPath)
	return err == nil && !info.IsDir()
}

// RestartContainer restarts the target container (defaults to d.ContainerName, e.g. cloudflared;
// callers may also pass optimizer container name).
func (d *DockerController) RestartContainer(name string, stopTimeout int) (bool, string) {
	target := strings.TrimSpace(name)
	if target == "" {
		target = d.ContainerName
	}
	if stopTimeout <= 0 {
		stopTimeout = 5
	}

	var sockErrMsg string
	if d.socketExists() && d.Docker != nil {
		ok, msg := d.Docker.RestartContainer(target, stopTimeout)
		if ok {
			return true, msg
		}
		sockErrMsg = msg
	}

	dockerBin, err := d.lookPathFn("docker")
	if err != nil || dockerBin == "" {
		if sockErrMsg != "" {
			return false, sockErrMsg
		}
		return false, fmt.Sprintf("docker socket unavailable (%s) and docker CLI not found", d.SocketPath)
	}

	ctx1, cancel1 := context.WithTimeout(context.Background(), time.Duration(max(20, stopTimeout+15))*time.Second)
	defer cancel1()
	_, errStr, err := d.runCmdFn(ctx1, dockerBin, "restart", "-t", strconv.Itoa(stopTimeout), target)
	if err == nil {
		return true, "restarted via docker cli"
	}

	// Fallback: kill + start
	ctxKill, cancelKill := context.WithTimeout(context.Background(), 15*time.Second)
	_, _, _ = d.runCmdFn(ctxKill, dockerBin, "kill", target)
	cancelKill()

	ctxStart, cancelStart := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancelStart()
	_, startErrStr, startErr := d.runCmdFn(ctxStart, dockerBin, "start", target)
	if startErr == nil {
		return true, "restarted via docker cli (kill+start)"
	}

	detail := strings.TrimSpace(startErrStr)
	if detail == "" {
		detail = strings.TrimSpace(errStr)
	}
	if detail == "" && startErr != nil {
		detail = startErr.Error()
	}
	return false, truncateStr(detail, 200)
}

// ListContainers returns running containers via Docker Unix socket or CLI fallback.
func (d *DockerController) ListContainers() []ContainerInfo {
	if d.socketExists() && d.Docker != nil {
		items, err := d.Docker.ListContainers()
		if err == nil {
			return items
		}
	}
	dockerBin, err := d.lookPathFn("docker")
	if err != nil || dockerBin == "" {
		return []ContainerInfo{}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	outStr, _, err := d.runCmdFn(ctx, dockerBin, "ps", "--no-trunc", "--format", "{{json .}}")
	if err != nil {
		return []ContainerInfo{}
	}

	type cliRow struct {
		Names    string `json:"Names"`
		Image    string `json:"Image"`
		Status   string `json:"Status"`
		Networks string `json:"Networks"`
		Ports    string `json:"Ports"`
	}

	items := make([]ContainerInfo, 0)
	for _, line := range strings.Split(outStr, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var raw cliRow
		if err := json.Unmarshal([]byte(line), &raw); err != nil {
			continue
		}
		var names []string
		if raw.Names != "" {
			names = []string{"/" + strings.TrimPrefix(raw.Names, "/")}
		} else {
			names = []string{}
		}
		items = append(items, ContainerInfo{
			Names:      names,
			Image:      raw.Image,
			Status:     raw.Status,
			HostConfig: ContainerHostConfig{NetworkMode: raw.Networks},
			Ports:      ParseDockerCLIPorts(raw.Ports),
		})
	}
	return items
}

// ParseDockerCLIPorts parses `docker ps` Ports string (e.g. "0.0.0.0:18080->8080/tcp, [::]:18080->8080/tcp").
func ParseDockerCLIPorts(portsStr string) []ContainerPort {
	items := make([]ContainerPort, 0)
	for _, part := range strings.Split(portsStr, ",") {
		part = strings.TrimSpace(part)
		if !strings.Contains(part, "->") {
			continue
		}
		left, right, _ := strings.Cut(part, "->")
		privStr := strings.SplitN(right, "/", 2)[0]
		proto := "tcp"
		if strings.Contains(right, "/") {
			proto = strings.ToLower(strings.SplitN(right, "/", 2)[1])
		}
		idx := strings.LastIndex(left, ":")
		if idx < 0 {
			continue
		}
		pubPort, err1 := strconv.Atoi(strings.TrimSpace(left[idx+1:]))
		privPort, err2 := strconv.Atoi(strings.TrimSpace(privStr))
		if err1 != nil || err2 != nil {
			continue
		}
		items = append(items, ContainerPort{
			PublicPort:  pubPort,
			PrivatePort: privPort,
			Type:        proto,
		})
	}
	return items
}

// NativeOptions configures NativeProcessController.
type NativeOptions struct {
	CloudflaredBin   string
	ConfigDir        string
	DataDir          string
	MetricsURL       string
	ExtraArgs        []string
	WatchdogInterval time.Duration
	StartupGrace     time.Duration
	LogRotateBytes   int64
}

type procRun struct {
	cmd     *exec.Cmd
	doneCh  chan struct{}
	mu      sync.Mutex
	exitErr error
}

// NativeProcessController supervises a native cloudflared child process with watchdog & log rotation.
type NativeProcessController struct {
	CloudflaredBin   string
	ConfigDir        string
	DataDir          string
	MetricsURL       string
	ExtraArgs        []string
	LogPath          string
	watchdogInterval time.Duration
	startupGrace     time.Duration
	logRotateBytes   int64

	mu           sync.Mutex
	run          *procRun
	pid          int
	logFile      *os.File
	restarting   bool
	stopCh       chan struct{}
	watchdogDone chan struct{}
}

// NewNativeProcessController creates a NativeProcessController.
func NewNativeProcessController(opts NativeOptions) *NativeProcessController {
	metricsURL := strings.TrimSpace(opts.MetricsURL)
	if metricsURL == "" {
		metricsURL = "http://127.0.0.1:20241/metrics"
	}
	wdInterval := opts.WatchdogInterval
	if wdInterval <= 0 {
		wdInterval = defaultWatchdogInterval
	}
	grace := opts.StartupGrace
	if grace <= 0 {
		grace = 500 * time.Millisecond
	}
	rotBytes := opts.LogRotateBytes
	if rotBytes <= 0 {
		rotBytes = maxCloudflaredLogBytes
	}
	return &NativeProcessController{
		CloudflaredBin:   opts.CloudflaredBin,
		ConfigDir:        opts.ConfigDir,
		DataDir:          opts.DataDir,
		MetricsURL:       metricsURL,
		ExtraArgs:        opts.ExtraArgs,
		LogPath:          filepath.Join(opts.DataDir, "cloudflared.log"),
		watchdogInterval: wdInterval,
		startupGrace:     grace,
		logRotateBytes:   rotBytes,
	}
}

func (n *NativeProcessController) Mode() string { return "native" }

// PID returns the current child process PID (0 if not running).
func (n *NativeProcessController) PID() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.isRunningLocked() {
		return 0
	}
	return n.pid
}

// IsRunning reports whether the supervised child process is currently alive.
func (n *NativeProcessController) IsRunning() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.isRunningLocked()
}

func (n *NativeProcessController) isRunningLocked() bool {
	if n.run == nil {
		return false
	}
	select {
	case <-n.run.doneCh:
		return false
	default:
		return true
	}
}

// Start launches cloudflared (if not already running) and starts the 2.5s watchdog loop.
func (n *NativeProcessController) Start() (bool, string) {
	n.mu.Lock()
	var ok bool
	var msg string
	if n.isRunningLocked() {
		ok = true
		msg = fmt.Sprintf("already running pid=%d", n.pid)
	} else {
		ok, msg = n.spawnLocked()
	}
	if n.stopCh == nil {
		n.stopCh = make(chan struct{})
		n.watchdogDone = make(chan struct{})
		stopCh := n.stopCh
		doneCh := n.watchdogDone
		go n.watchdogLoop(stopCh, doneCh)
	}
	n.mu.Unlock()
	return ok, msg
}

// Stop stops the watchdog loop and terminates cloudflared cleanly, reaping its PID.
func (n *NativeProcessController) Stop() {
	n.mu.Lock()
	stopCh := n.stopCh
	wdDone := n.watchdogDone
	n.stopCh = nil
	n.watchdogDone = nil
	n.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if wdDone != nil {
		<-wdDone
	}

	n.mu.Lock()
	n.terminateLocked()
	n.mu.Unlock()
}

// RestartContainer terminates the running child process (reaping its PID) and respawns it.
func (n *NativeProcessController) RestartContainer(_ string, _ int) (bool, string) {
	n.mu.Lock()
	n.restarting = true
	n.terminateLocked()
	ok, msg := n.spawnLocked()
	n.restarting = false
	n.mu.Unlock()
	return ok, msg
}

// ListContainers returns an empty slice in native mode (host process discovery handles native ports).
func (n *NativeProcessController) ListContainers() []ContainerInfo {
	return []ContainerInfo{}
}

func (n *NativeProcessController) spawnLocked() (bool, string) {
	cfgYML := filepath.Join(n.ConfigDir, "config.yml")
	if len(n.ExtraArgs) == 0 {
		if info, err := os.Stat(cfgYML); err != nil || info.IsDir() {
			return false, fmt.Sprintf("未找到 %s，请先运行安装引导", cfgYML)
		}
	}

	binPath := strings.TrimSpace(n.CloudflaredBin)
	if binPath == "" {
		return false, "未找到 cloudflared 可执行文件"
	}
	if info, err := os.Stat(binPath); err != nil || info.IsDir() {
		resolved, lookErr := exec.LookPath(binPath)
		if lookErr != nil {
			return false, fmt.Sprintf("未找到 cloudflared 可执行文件: %s", binPath)
		}
		binPath = resolved
	}

	var args []string
	if len(n.ExtraArgs) > 0 {
		args = append([]string(nil), n.ExtraArgs...)
	} else {
		args = BuildCloudflaredArgs(n.ConfigDir, n.MetricsURL)
	}

	if err := os.MkdirAll(n.DataDir, 0o755); err != nil {
		return false, fmt.Sprintf("创建日志目录失败: %v", err)
	}

	// Rotate cloudflared.log -> cloudflared.log.bak when size exceeds 5 MB (Contract #31)
	if info, err := os.Stat(n.LogPath); err == nil && info.Size() > n.logRotateBytes {
		bak := n.LogPath + ".bak"
		_ = os.Remove(bak)
		_ = os.Rename(n.LogPath, bak)
	}

	fh, err := os.OpenFile(n.LogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return false, fmt.Sprintf("打开日志文件失败: %v", err)
	}
	_, _ = fmt.Fprintf(fh, "\n--- [cf-optimizer] starting: %s %s ---\n", binPath, strings.Join(args, " "))

	cmd := proc.Command(binPath, args...)
	cmd.Stdout = fh
	cmd.Stderr = fh

	if err := cmd.Start(); err != nil {
		_ = fh.Close()
		return false, fmt.Sprintf("启动 cloudflared 失败: %v", err)
	}

	run := &procRun{
		cmd:    cmd,
		doneCh: make(chan struct{}),
	}
	n.run = run
	n.pid = cmd.Process.Pid
	n.logFile = fh

	// Dedicated reaper goroutine ensures Wait() is always called (no zombies) and never locks n.mu.
	go func(r *procRun) {
		err := r.cmd.Wait()
		r.mu.Lock()
		r.exitErr = err
		r.mu.Unlock()
		close(r.doneCh)
	}(run)

	// Unlock temporarily while waiting for startup grace period.
	n.mu.Unlock()
	select {
	case <-run.doneCh:
		// Exited within startup grace period
		run.mu.Lock()
		exitErr := run.exitErr
		run.mu.Unlock()

		n.mu.Lock()
		n.closeLogLocked()
		n.run = nil
		n.pid = 0
		tail := n.readLogTail(8)
		code := -1
		if exitErr != nil {
			if ee, ok := exitErr.(*exec.ExitError); ok {
				code = ee.ExitCode()
			}
		} else {
			code = 0
		}
		return false, fmt.Sprintf("cloudflared 立即退出 (code=%d): %s", code, tail)
	case <-time.After(n.startupGrace):
		n.mu.Lock()
		if !n.isRunningLocked() {
			n.closeLogLocked()
			n.run = nil
			n.pid = 0
			return false, fmt.Sprintf("cloudflared 立即退出: %s", n.readLogTail(8))
		}
		return true, fmt.Sprintf("started pid=%d", n.pid)
	}
}

func (n *NativeProcessController) terminateLocked() {
	run := n.run
	if run != nil && run.cmd != nil && run.cmd.Process != nil {
		// Check if still running before sending signals
		select {
		case <-run.doneCh:
		default:
			_ = proc.TerminateProcess(run.cmd.Process)
			select {
			case <-run.doneCh:
			case <-time.After(2 * time.Second):
				_ = proc.KillProcess(run.cmd.Process)
				<-run.doneCh
			}
		}
	}
	n.closeLogLocked()
	n.run = nil
	n.pid = 0
}

func (n *NativeProcessController) closeLogLocked() {
	if n.logFile != nil {
		_ = n.logFile.Close()
		n.logFile = nil
	}
}

func (n *NativeProcessController) readLogTail(lines int) string {
	data, err := os.ReadFile(n.LogPath)
	if err != nil {
		return ""
	}
	parts := strings.Split(strings.TrimRight(string(data), "\r\n"), "\n")
	if len(parts) > lines {
		parts = parts[len(parts)-lines:]
	}
	joined := strings.Join(parts, " | ")
	if len(joined) > 300 {
		joined = joined[len(joined)-300:]
	}
	return joined
}

func (n *NativeProcessController) watchdogLoop(stopCh <-chan struct{}, doneCh chan struct{}) {
	defer close(doneCh)
	ticker := time.NewTicker(n.watchdogInterval)
	defer ticker.Stop()

	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			n.mu.Lock()
			if !n.restarting && !n.isRunningLocked() {
				_, _ = n.spawnLocked()
			}
			n.mu.Unlock()
		}
	}
}

// RunWithSignalShutdown blocks until SIGINT/SIGTERM (or ctx cancellation), then stops ctrl cleanly.
func RunWithSignalShutdown(ctx context.Context, ctrl Controller, onShutdown func()) {
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	select {
	case <-ctx.Done():
	case <-sigCh:
	}

	if onShutdown != nil {
		onShutdown()
	}
	if ctrl != nil {
		ctrl.Stop()
	}
}
