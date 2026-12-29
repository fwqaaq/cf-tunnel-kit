//go:build windows

package proc

import (
	"context"
	"os"
	"os/exec"
	"syscall"
)

const createNoWindow = 0x08000000

// ConfigureCmd sets CREATE_NO_WINDOW on Windows so subprocesses never flash a console window.
func ConfigureCmd(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.CreationFlags |= createNoWindow
}

// Command creates an exec.Cmd configured with CREATE_NO_WINDOW on Windows.
func Command(name string, args ...string) *exec.Cmd {
	cmd := exec.Command(name, args...)
	ConfigureCmd(cmd)
	return cmd
}

// CommandContext creates an exec.Cmd bound to ctx and configured with CREATE_NO_WINDOW on Windows.
func CommandContext(ctx context.Context, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, name, args...)
	ConfigureCmd(cmd)
	return cmd
}

// TerminateProcess terminates the process on Windows.
func TerminateProcess(p *os.Process) error {
	if p == nil {
		return nil
	}
	return p.Kill()
}

// KillProcess forcefully kills the process on Windows.
func KillProcess(p *os.Process) error {
	if p == nil {
		return nil
	}
	return p.Kill()
}
