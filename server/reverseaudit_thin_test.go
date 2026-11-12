package server

import (
	"os"
	"path/filepath"
	"testing"
)

func TestREAAnalyzablePathPassesThroughNonFat(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "plain")
	if err := os.WriteFile(p, []byte("not a mach-o"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := reaAnalyzablePath(t.TempDir(), p); got != p {
		t.Fatalf("非 fat 文件被改写：%s", got)
	}
}

func TestREAAnalyzablePathMissingFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "missing")
	if got := reaAnalyzablePath(t.TempDir(), p); got != p {
		t.Fatalf("不存在的文件被改写：%s", got)
	}
}
