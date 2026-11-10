package server

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yujiangjunqizhu/nemesis/config"
)

func TestNewExecutorSelection(t *testing.T) {
	cases := []struct {
		mode string
		kind string
	}{
		{"local", "local"},
		{"docker", "docker"},
		{"ssh", "ssh"},
		{"", "auto"},
		{"auto", "auto"},
		{"nonsense", "auto"},
	}
	for _, c := range cases {
		if got := newExecutor(config.Executor{Mode: c.mode, SSH: "u@h"}).Kind(); got != c.kind {
			t.Errorf("mode %q → kind %q, want %q", c.mode, got, c.kind)
		}
	}
}

func TestLocalExecutorRun(t *testing.T) {
	out, err := (localExecutor{}).Run(context.Background(), "printf '%s' hi")
	if err != nil {
		t.Fatalf("local run: %v", err)
	}
	if out != "hi" {
		t.Errorf("local run output = %q", out)
	}
}

func TestLocalExecutorCopyIn(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	dst := filepath.Join(dir, "sub", "dst")
	if err := os.WriteFile(src, []byte("payload"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := (localExecutor{}).CopyIn(context.Background(), src, dst); err != nil {
		t.Fatalf("copy: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil || string(got) != "payload" {
		t.Fatalf("copied content = %q, err=%v", got, err)
	}
	if info, err := os.Stat(dst); err != nil || info.Mode().Perm()&0o111 == 0 {
		t.Errorf("copy should preserve the executable bit: %v %v", info, err)
	}
}

func TestSSHExecutorWithoutHostIsUnavailable(t *testing.T) {
	x := sshExecutor{}
	if x.Reachable(context.Background()) {
		t.Error("ssh executor without a host must not be reachable")
	}
	if _, err := x.Run(context.Background(), "true"); err == nil || !strings.Contains(err.Error(), "NEMESIS_EXECUTOR_SSH") {
		t.Errorf("expected a configuration error, got %v", err)
	}
	if !strings.Contains(x.Hint(), "NEMESIS_EXECUTOR_SSH") {
		t.Errorf("hint should name the env var: %s", x.Hint())
	}
}

func TestRuntimeArchNormalises(t *testing.T) {
	switch got := runtimeArch(); got {
	case "x86_64", "aarch64":
	case "":
		t.Fatal("arch must not be empty")
	}
}
