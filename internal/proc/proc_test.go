package proc

import (
	"context"
	"testing"
)

func TestCommandCreation(t *testing.T) {
	cmd := Command("echo", "hello")
	if cmd == nil {
		t.Fatal("Command returned nil")
	}
	if len(cmd.Args) < 2 || cmd.Args[1] != "hello" {
		t.Fatalf("unexpected args: %v", cmd.Args)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cmdCtx := CommandContext(ctx, "echo", "ctx")
	if cmdCtx == nil {
		t.Fatal("CommandContext returned nil")
	}
}
