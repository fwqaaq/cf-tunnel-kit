package runtime

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestDockerClientUnixSocketAndKillFallback(t *testing.T) {
	tmpDir := t.TempDir()
	sockPath := filepath.Join(tmpDir, "docker.sock")

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	var mu sync.Mutex
	var calls []string

	mux := http.NewServeMux()
	mux.HandleFunc("/containers/json", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls = append(calls, r.Method+" "+r.URL.RequestURI())
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode([]ContainerInfo{
			{
				Names:      []string{"/cloudflared"},
				Image:      "cloudflare/cloudflared:latest",
				Status:     "Up 2 hours",
				HostConfig: ContainerHostConfig{NetworkMode: "host"},
				Ports:      []ContainerPort{},
			},
		})
	})
	mux.HandleFunc("/containers/cloudflared/stop", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls = append(calls, r.Method+" "+r.URL.RequestURI())
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/containers/cloudflared/start", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls = append(calls, r.Method+" "+r.URL.RequestURI())
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/containers/cf-optimizer/stop", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls = append(calls, r.Method+" "+r.URL.RequestURI())
		mu.Unlock()
		// Simulate stop failure -> triggers /kill fallback
		w.WriteHeader(http.StatusInternalServerError)
	})
	mux.HandleFunc("/containers/cf-optimizer/kill", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls = append(calls, r.Method+" "+r.URL.RequestURI())
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/containers/cf-optimizer/start", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls = append(calls, r.Method+" "+r.URL.RequestURI())
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})

	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	cli := NewDockerClient(sockPath, 5*time.Second)

	containers, err := cli.ListContainers()
	if err != nil {
		t.Fatalf("ListContainers error: %v", err)
	}
	if len(containers) != 1 || containers[0].Names[0] != "/cloudflared" {
		t.Fatalf("unexpected containers: %+v", containers)
	}

	ok, msg := cli.RestartContainer("cloudflared", 5)
	if !ok {
		t.Fatalf("RestartContainer(cloudflared) failed: %s", msg)
	}

	ok2, msg2 := cli.RestartContainer("cf-optimizer", 5)
	if !ok2 {
		t.Fatalf("RestartContainer(cf-optimizer) failed: %s", msg2)
	}

	mu.Lock()
	gotCalls := append([]string(nil), calls...)
	mu.Unlock()

	wantCalls := []string{
		"GET /containers/json",
		"POST /containers/cloudflared/stop?t=5",
		"POST /containers/cloudflared/start",
		"POST /containers/cf-optimizer/stop?t=5",
		"POST /containers/cf-optimizer/kill",
		"POST /containers/cf-optimizer/start",
	}
	if !reflect.DeepEqual(gotCalls, wantCalls) {
		t.Fatalf("docker socket calls mismatch:\ngot:  %v\nwant: %v", gotCalls, wantCalls)
	}
}

func TestDockerClientKillFallbackOnTimeout(t *testing.T) {
	cli := NewDockerClient("/nonexistent.sock")
	var calls []string
	cli.requestFn = func(_ context.Context, method, reqPath string, _ time.Duration) (int, string, error) {
		calls = append(calls, method+" "+reqPath)
		if strings.Contains(reqPath, "/stop") {
			return 0, "", context.DeadlineExceeded
		}
		return http.StatusNoContent, "", nil
	}

	ok, _ := cli.RestartContainer("cloudflared", 5)
	if !ok {
		t.Fatal("expected RestartContainer to succeed via kill+start fallback")
	}
	want := []string{
		"POST /containers/cloudflared/stop?t=5",
		"POST /containers/cloudflared/kill",
		"POST /containers/cloudflared/start",
	}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("got calls %v, want %v", calls, want)
	}
}

func TestDockerControllerCLIFallbackAndParsePorts(t *testing.T) {
	ports := ParseDockerCLIPorts("0.0.0.0:18080->8080/tcp, [::]:18080->8080/tcp, 8443/tcp")
	if len(ports) != 2 || ports[0].PublicPort != 18080 || ports[0].PrivatePort != 8080 || ports[0].Type != "tcp" {
		t.Fatalf("unexpected parsed ports: %+v", ports)
	}

	var cmds []string
	dc := NewDockerController("/nonexistent-docker.sock", "cloudflared", nil)
	dc.lookPathFn = func(name string) (string, error) {
		if name == "docker" {
			return "/usr/bin/docker", nil
		}
		return "", fmt.Errorf("not found")
	}
	dc.runCmdFn = func(_ context.Context, name string, args ...string) (string, string, error) {
		cmds = append(cmds, name+" "+strings.Join(args, " "))
		if len(args) > 0 && args[0] == "restart" {
			return "", "restart failed", fmt.Errorf("exit 1")
		}
		if len(args) > 0 && args[0] == "ps" {
			return `{"Names":"sub2api","Image":"weishaw/sub2api:latest","Status":"Up 1d","Networks":"bridge","Ports":"0.0.0.0:18080->8080/tcp"}`, "", nil
		}
		return "", "", nil
	}

	ok, msg := dc.RestartContainer("", 5)
	if !ok || !strings.Contains(msg, "kill+start") {
		t.Fatalf("expected kill+start fallback success, got ok=%v msg=%q", ok, msg)
	}
	if len(cmds) != 3 {
		t.Fatalf("expected 3 CLI calls (restart, kill, start), got %v", cmds)
	}

	list := dc.ListContainers()
	if len(list) != 1 || list[0].Names[0] != "/sub2api" || len(list[0].Ports) != 1 {
		t.Fatalf("unexpected CLI ListContainers output: %+v", list)
	}
}

func TestBuildCloudflaredArgs(t *testing.T) {
	cfgDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(cfgDir, "config.yml"), []byte("tunnel: t1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	edgeEnv := "CF_PROTOCOL=http2\nCF_EDGE_IP_VERSION=4\nCF_EDGES=198.41.200.33:7844,[2606:4700:a8::1]:7844\n"
	if err := os.WriteFile(filepath.Join(cfgDir, "edge.env"), []byte(edgeEnv), 0o600); err != nil {
		t.Fatal(err)
	}

	args := BuildCloudflaredArgs(cfgDir, "http://127.0.0.1:20241/metrics")
	want := []string{
		"tunnel", "--no-autoupdate", "--metrics", "127.0.0.1:20241",
		"--config", filepath.ToSlash(filepath.Join(cfgDir, "config.yml")),
		"--protocol", "http2",
		"--edge-ip-version", "4",
		"--edge", "198.41.200.33:7844",
		"--edge", "[2606:4700:a8::1]:7844",
		"run",
	}
	if !reflect.DeepEqual(args, want) {
		t.Fatalf("args mismatch:\ngot:  %v\nwant: %v", args, want)
	}
}

func TestNativeProcessControllerLifecycleWatchdogAndLogRotation(t *testing.T) {
	tmpDir := t.TempDir()
	cfgDir := filepath.Join(tmpDir, "config")
	dataDir := filepath.Join(tmpDir, "state")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "config.yml"), []byte("tunnel: t1\ningress:\n  - service: http_status:404\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Pre-populate oversized cloudflared.log to verify rotation -> cloudflared.log.bak
	logPath := filepath.Join(dataDir, "cloudflared.log")
	if err := os.WriteFile(logPath, make([]byte, 2048), 0o644); err != nil {
		t.Fatal(err)
	}

	ctrl := NewNativeProcessController(NativeOptions{
		CloudflaredBin:   "/bin/sh",
		ConfigDir:        cfgDir,
		DataDir:          dataDir,
		ExtraArgs:        []string{"-c", "exec sleep 30"},
		WatchdogInterval: 100 * time.Millisecond,
		StartupGrace:     100 * time.Millisecond,
		LogRotateBytes:   1024,
	})
	defer ctrl.Stop()

	ok, msg := ctrl.Start()
	if !ok {
		t.Fatalf("Start failed: %s", msg)
	}
	if !ctrl.IsRunning() {
		t.Fatal("expected IsRunning() == true")
	}

	// Verify log rotated to cloudflared.log.bak
	if _, err := os.Stat(logPath + ".bak"); err != nil {
		t.Fatalf("expected rotated log file %s.bak to exist: %v", logPath, err)
	}

	pid1 := ctrl.PID()
	if pid1 <= 0 {
		t.Fatalf("expected positive pid, got %d", pid1)
	}

	// Restart should spawn a new PID
	ok2, msg2 := ctrl.RestartContainer("cloudflared", 5)
	if !ok2 {
		t.Fatalf("RestartContainer failed: %s", msg2)
	}
	pid2 := ctrl.PID()
	if pid2 <= 0 || pid2 == pid1 {
		t.Fatalf("expected new pid != %d, got %d", pid1, pid2)
	}

	// Kill child externally and verify watchdog restarts it automatically
	procHandle, err := os.FindProcess(pid2)
	if err != nil {
		t.Fatalf("FindProcess: %v", err)
	}
	_ = procHandle.Kill()

	deadline := time.Now().Add(3 * time.Second)
	var pid3 int
	for time.Now().Before(deadline) {
		pid3 = ctrl.PID()
		if ctrl.IsRunning() && pid3 > 0 && pid3 != pid2 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ctrl.IsRunning() || pid3 == 0 || pid3 == pid2 {
		t.Fatalf("expected watchdog to respawn process with new PID, running=%v pid3=%d (old=%d)", ctrl.IsRunning(), pid3, pid2)
	}

	// Orderly shutdown via RunWithSignalShutdown + context cancel
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		RunWithSignalShutdown(ctx, ctrl, nil)
		close(done)
	}()
	cancel()
	<-done

	if ctrl.IsRunning() {
		t.Fatal("expected IsRunning() == false after Stop")
	}
}
