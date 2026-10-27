//go:build windows

package server

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/yujiangjunqizhu/nemesis/db"
)

// TestWindowsObserveCDB exercises the real server-side path on Windows:
// runWindowsObservation -> wrapper exe -> cdb_observe.ps1 -> cdb.exe.
//
// It needs cdb.exe (Windows SDK Debugging Tools). The CI windows-debugger job
// sets NEMESIS_CDB; a local Windows host can set it too. Without cdb the test
// skips rather than pretending to pass.
func TestWindowsObserveCDB(t *testing.T) {
	cdb := os.Getenv("NEMESIS_CDB")
	candidates := []string{
		cdb,
		filepath.Join(os.Getenv("ProgramFiles(x86)"), "Windows Kits", "10", "Debuggers", "x64", "cdb.exe"),
		filepath.Join(os.Getenv("ProgramFiles"), "Windows Kits", "10", "Debuggers", "x64", "cdb.exe"),
	}
	cdb = ""
	for _, p := range candidates {
		if p == "" {
			continue
		}
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			cdb = p
			break
		}
	}
	if cdb == "" {
		t.Skip("cdb.exe 不可用（设置 NEMESIS_CDB 或安装 Windows SDK Debugging Tools）")
	}
	ps1, err := filepath.Abs(filepath.Join("..", "scripts", "windows", "cdb_observe.ps1"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(ps1); err != nil {
		t.Skipf("cdb_observe.ps1 不存在：%v", err)
	}

	// Wrapper must be a real executable: Go's exec on Windows is happiest with
	// an .exe, and this also mirrors what an operator configures through
	// NEMESIS_WIN_OBSERVE_CMD.
	dir := t.TempDir()
	src := filepath.Join(dir, "wrapper.go")
	wrapperSrc := `package main
import (
    "os"
    "os/exec"
)
func main() {
    cmd := exec.Command("powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ` + strconvQuote(ps1) + `, "-RequestPath", os.Args[1])
    cmd.Stdout = os.Stdout
    cmd.Stderr = os.Stderr
    if err := cmd.Run(); err != nil { os.Exit(1) }
}
`
	if err := os.WriteFile(src, []byte(wrapperSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	wrapper := filepath.Join(dir, "wrapper.exe")
	if out, err := exec.Command("go", "build", "-o", wrapper, src).CombinedOutput(); err != nil {
		t.Fatalf("编译 wrapper 失败：%v\n%s", err, out)
	}

	t.Setenv("NEMESIS_CDB", cdb)
	t.Setenv(winObserveEnv, wrapper)

	target := filepath.Join(os.Getenv("SystemRoot"), "System32", "notepad.exe")
	probe := (&Server{}).runWindowsObservation(context.Background(),
		&db.Artifact{ID: 1, Path: target, Format: "pe"},
		&observeRequest{
			Arguments:  []string{},
			DurationMS: intp(20000),
			MaxEvents:  intp(5),
		},
		[]observeBreakpoint{{Kind: "function", Name: "ntdll!RtlUserThreadStart"}})
	if probe.Status != "ok" {
		t.Fatalf("观察失败：%+v", probe)
	}
	var payload struct {
		Process struct {
			Outcome string `json:"outcome"`
		} `json:"process"`
		Events []json.RawMessage `json:"events"`
	}
	if err := json.Unmarshal(probe.Payload, &payload); err != nil {
		t.Fatalf("payload 无法解析：%v", err)
	}
	if len(payload.Events) == 0 {
		t.Fatalf("没有断点事件：%s", probe.Payload)
	}
	t.Logf("outcome=%s events=%d", payload.Process.Outcome, len(payload.Events))
}

// strconvQuote keeps the generated wrapper source readable without importing
// strconv into the whole test file.
func strconvQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
