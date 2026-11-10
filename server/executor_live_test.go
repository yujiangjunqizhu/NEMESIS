//go:build !windows

package server

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestLiveDockerExecutor exercises the real executor container (skipped unless
// NEMESIS_EXECUTOR_LIVE=1). It proves the abstraction talks to Docker, reports
// the arch, copies files in, and — the regression this change fixes — that env
// assignments precede `timeout` so crash replay actually starts the target.
func TestLiveDockerExecutor(t *testing.T) {
	if os.Getenv("NEMESIS_EXECUTOR_LIVE") != "1" {
		t.Skip("set NEMESIS_EXECUTOR_LIVE=1 to run against the real executor")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	ex := dockerExecutor{container: "nemesis-executor"}
	if !ex.Reachable(ctx) {
		t.Skip("nemesis-executor is not running")
	}
	if out, err := ex.Run(ctx, "printf ok"); err != nil || strings.TrimSpace(out) != "ok" {
		t.Fatalf("Run: out=%q err=%v", out, err)
	}
	arch, err := ex.Arch(ctx)
	if err != nil || strings.TrimSpace(arch) == "" {
		t.Fatalf("Arch: %q err=%v", arch, err)
	}

	// Regression: `timeout N VAR=val cmd` fails with exit 127. The helper must
	// put the assignment before timeout; if it regresses this output changes.
	repro := binaryReproCommand("/bin/true", nil, "NEMESIS_REPRO_ENV='1' ", "", false)
	out, err := ex.Run(ctx, repro)
	if err != nil {
		t.Fatalf("repro run failed: %v (%s)", err, out)
	}
	if strings.Contains(out, "failed to run command") || !strings.Contains(out, "__NEMESIS_EXIT=0") {
		t.Fatalf("env assignment ended up in the wrong position: %s", out)
	}

	dir := "/tmp/nemesis-exec-test-" + newFuzzRunID()
	defer func() {
		c, stop := context.WithTimeout(context.Background(), 20*time.Second)
		defer stop()
		_, _ = ex.Run(c, "rm -rf "+shellQuote(dir))
	}()
	if _, err := ex.Run(ctx, "mkdir -p "+shellQuote(dir)); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	src := filepath.Join(t.TempDir(), "sample")
	if err := os.WriteFile(src, []byte("hello-executor"), 0o755); err != nil {
		t.Fatal(err)
	}
	dst := dir + "/sample"
	if err := ex.CopyIn(ctx, src, dst); err != nil {
		t.Fatalf("CopyIn: %v", err)
	}
	got, err := ex.Run(ctx, "cat "+shellQuote(dst))
	if err != nil || got != "hello-executor" {
		t.Fatalf("copied content = %q err=%v", got, err)
	}
}
