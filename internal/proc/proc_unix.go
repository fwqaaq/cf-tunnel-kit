//go:build !windows

package proc

import (
	"context"
	"os"
	"os/exec"
	"syscall"
)

// ConfigureCmd prepares an exec.Cmd with platform-specific process attributes.
// On non-Windows platforms this is a no-op.
func ConfigureCmd(cmd *exec.Cmd) {
	_ = cmd
}

// Command creates an exec.Cmd configured for the current platform.
func Command(name string, args ...string) *exec.Cmd {
	cmd := exec.Command(name, args...)
	ConfigureCmd(cmd)
	return cmd
}

// CommandContext creates an exec.Cmd bound to ctx and configured for the current platform.
func CommandContext(ctx context.Context, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, name, args...)
	ConfigureCmd(cmd)
	return cmd
}

// TerminateProcess sends SIGTERM for graceful shutdown on Unix-like systems.
func TerminateProcess(p *os.Process) error {
	if p == nil {
		return nil
	}
	return p.Signal(syscall.SIGTERM)
}

// KillProcess forcefully kills the process with SIGKILL.
func KillProcess(p *os.Process) error {
	if p == nil {
		return nil
	}
	return p.Signal(syscall.SIGKILL)
}
