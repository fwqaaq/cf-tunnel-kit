package routes

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cf-tunnel-kit/internal/config"
	"cf-tunnel-kit/internal/runtime"
	"cf-tunnel-kit/internal/tunnel"
)

type fakeCtrl struct {
	restarts int
}

func (f *fakeCtrl) Mode() string          { return "docker" }
func (f *fakeCtrl) Start() (bool, string) { return true, "ok" }
func (f *fakeCtrl) Stop()                 {}
func (f *fakeCtrl) ListContainers() []runtime.ContainerInfo {
	return nil
}
func (f *fakeCtrl) RestartContainer(string, int) (bool, string) {
	f.restarts++
	return true, "restarted"
}

func TestOperationTrackerLifecycleAndEviction(t *testing.T) {
	tr := NewOperationTracker(3, 60*time.Second)

	op1 := tr.Submit("upsert", func() OpResult {
		return OpResult{OK: true, Value: "actor=hub-oracle"}
	}, 20*time.Millisecond, "hub-oracle")
	if op1.Status != "running" || !strings.HasPrefix(op1.OpID, "op_") {
		t.Fatalf("unexpected initial op1: %+v", op1)
	}

	op2 := tr.Submit("delete", func() OpResult {
		return OpResult{OK: false, Error: "boom"}
	}, 5*time.Millisecond, "hub-oracle")

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		g1, ok1 := tr.Get(op1.OpID)
		g2, ok2 := tr.Get(op2.OpID)
		if ok1 && ok2 && g1.Status == "done" && g2.Status == "failed" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	g1, _ := tr.Get(op1.OpID)
	g2, _ := tr.Get(op2.OpID)
	if g1.Status != "done" || g1.Result == nil || !g1.Result.OK {
		t.Fatalf("expected op1 done/ok, got %+v", g1)
	}
	if g2.Status != "failed" || g2.Error != "boom" {
		t.Fatalf("expected op2 failed/boom, got %+v", g2)
	}

	// Fill up to cap=3 -> op1 (oldest) evicted when op4 is submitted
	op3 := tr.Submit("a", func() OpResult { return OpResult{OK: true} }, 0, "hub")
	op4 := tr.Submit("b", func() OpResult { return OpResult{OK: true} }, 0, "hub")
	time.Sleep(20 * time.Millisecond)

	present := 0
	for _, id := range []string{op1.OpID, op2.OpID, op3.OpID, op4.OpID} {
		if _, ok := tr.Get(id); ok {
			present++
		}
	}
	if present != 3 {
		t.Fatalf("expected maxSize=3 retained ops, got %d", present)
	}
}

func TestRoutesManagerProtectedGuardUpsertDeleteAndRollback(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := config.NewStateStore(filepath.Join(tmpDir, "state.json"))
	if err != nil {
		t.Fatalf("NewStateStore failed: %v", err)
	}

	initialYML := strings.Join([]string{
		"tunnel: tid-1",
		"credentials-file: /etc/cloudflared/tid-1.json",
		"ingress:",
		"  - hostname: cf-opt.example.com",
		"    service: http://127.0.0.1:18099",
		"  - hostname: nas.example.com",
		"    service: http://127.0.0.1:5666",
		"  - service: http_status:404",
		"",
	}, "\n")
	if err := os.WriteFile(filepath.Join(tmpDir, "config.yml"), []byte(initialYML), 0600); err != nil {
		t.Fatalf("write config.yml failed: %v", err)
	}

	var dnsCalls []string
	var syncCalls []int
	ctrl := &fakeCtrl{}
	mgr := NewRoutesManager(RoutesManagerOptions{
		ConfigDir:  tmpDir,
		BaseDomain: "example.com",
		TunnelName: "nas-tunnel",
		AppPort:    18099,
		Controller: ctrl,
		Validator:  func(context.Context, string, string) (bool, string) { return true, "ok" },
		DNSRouter: func(_ context.Context, _, _, hostname string, _ bool) (bool, string) {
			dnsCalls = append(dnsCalls, hostname)
			return true, "ok"
		},
		RemoteSyncer: func(_ context.Context, _ string, parsed tunnel.ConfigYML) (bool, string) {
			syncCalls = append(syncCalls, len(parsed.Routes))
			return true, "synced"
		},
		MetricsReader: func(context.Context, string, time.Duration) config.TunnelLiveMetrics {
			return config.TunnelLiveMetrics{Populated: true, Reachable: true, HAConnections: 4}
		},
		SleepFn: func(time.Duration) {},
	})

	// 1. Protected route requires confirmProtected=true
	protRes := mgr.UpsertRoute(context.Background(), store, "cf-opt.example.com", "http://127.0.0.1:18099", "", false, "", false, true, false, true, time.Second, "hub")
	if protRes.OK || !protRes.NeedsConfirm {
		t.Fatalf("expected NeedsConfirm for protected route, got %+v", protRes)
	}

	// 2. Normal route upsert succeeds, triggers DNS + remote sync + restart
	upRes := mgr.UpsertRoute(context.Background(), store, "subapi", "http://127.0.0.1:8080", "", false, "", false, true, false, true, time.Second, "hub")
	if !upRes.OK || upRes.Hostname != "subapi.example.com" {
		t.Fatalf("expected upsert success, got %+v", upRes)
	}
	if len(dnsCalls) != 1 || dnsCalls[0] != "subapi.example.com" {
		t.Fatalf("unexpected dnsCalls: %+v", dnsCalls)
	}
	if len(syncCalls) != 1 || syncCalls[0] != 3 {
		t.Fatalf("unexpected syncCalls: %+v", syncCalls)
	}

	// 3. Upsert failure when remote sync fails -> must roll back config.yml
	mgrFailSync := NewRoutesManager(RoutesManagerOptions{
		ConfigDir:  tmpDir,
		BaseDomain: "example.com",
		Controller: ctrl,
		Validator:  func(context.Context, string, string) (bool, string) { return true, "ok" },
		DNSRouter:  func(context.Context, string, string, string, bool) (bool, string) { return true, "ok" },
		RemoteSyncer: func(context.Context, string, tunnel.ConfigYML) (bool, string) {
			return false, "api err"
		},
		SleepFn: func(time.Duration) {},
	})
	failRes := mgrFailSync.UpsertRoute(context.Background(), store, "web", "http://127.0.0.1:8088", "", false, "", false, false, false, true, time.Second, "hub")
	if failRes.OK || !failRes.RolledBack {
		t.Fatalf("expected rollback on sync fail, got %+v", failRes)
	}
	hostsAfterFail := mgr.GetHostnames()
	for _, h := range hostsAfterFail {
		if h == "web.example.com" {
			t.Fatalf("web.example.com should have been rolled back: %+v", hostsAfterFail)
		}
	}

	// 4. Delete protected route fails without confirm, non-protected route deletes cleanly
	delProt := mgr.DeleteRoute(context.Background(), store, "cf-opt.example.com", false, true, time.Second, "hub")
	if delProt.OK || !delProt.NeedsConfirm {
		t.Fatalf("expected NeedsConfirm on protected delete, got %+v", delProt)
	}
	delOK := mgr.DeleteRoute(context.Background(), store, "subapi.example.com", false, true, time.Second, "hub")
	if !delOK.OK {
		t.Fatalf("expected delete success, got %+v", delOK)
	}
	for _, h := range mgr.GetHostnames() {
		if h == "subapi.example.com" {
			t.Fatalf("subapi.example.com should be deleted")
		}
	}
}
