package server

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerateHarnessModes(t *testing.T) {
	for _, mode := range []string{"bytes", "cstring", "file", "none"} {
		code, gotMode, err := generateHarness("parse_packet", mode, "libfoo.so")
		if err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		if gotMode != mode {
			t.Fatalf("%s: mode = %q", mode, gotMode)
		}
		for _, want := range []string{"LLVMFuzzerTestOneInput", "parse_packet", "libfoo.so", "#include <stdint.h>"} {
			if !strings.Contains(code, want) {
				t.Errorf("%s: code missing %q", mode, want)
			}
		}
	}
	if _, _, err := generateHarness("not a name", "bytes", "x"); err == nil {
		t.Fatal("非 C 标识符应被拒绝")
	}
	if _, _, err := generateHarness("ok", "argv", "x"); err == nil {
		t.Fatal("未知 mode 应被拒绝")
	}
}

func TestGenerateHarnessEscapesArtifactName(t *testing.T) {
	code, _, err := generateHarness("f", "bytes", "a\n#include <evil.h>")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(code, "\n#include <evil.h>") {
		t.Fatalf("产物名里的换行没有被压平：\n%s", code)
	}
}

// 生成的代码必须至少能过编译器语法检查；否则模板里一个 %% 写错就会在用户
// 点「跑 source 模式」时才炸。
func TestGeneratedHarnessCompiles(t *testing.T) {
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("cc 不可用")
	}
	for _, mode := range []string{"bytes", "cstring", "file", "none"} {
		code, _, err := generateHarness("parse_packet", mode, "libfoo.so")
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), mode+".c")
		if err := os.WriteFile(path, []byte(code), 0o644); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(cc, "-fsyntax-only", path).CombinedOutput()
		if err != nil {
			t.Fatalf("%s 生成的代码无法编译：%v\n%s\n%s", mode, err, out, code)
		}
	}
}
