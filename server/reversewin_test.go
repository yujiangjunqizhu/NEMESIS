package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yujiangjunqizhu/nemesis/db"
)

func writeWrapper(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "wrapper.sh")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

const winPayloadFixture = `{
  "target": {"architecture": "x86_64"},
  "debugger": {"path": "cdb.exe", "version": "10.0"},
  "process": {"pid": 42, "outcome": "exited", "exit_status": 0, "elapsed_ms": 12, "stdout": "hello", "stderr": ""},
  "breakpoints": [{"locations": [{"load_address": "0x140001000", "file_address": "0x140001000"}]}],
  "events": [{"sequence": 1, "symbol": "main", "registers": [], "backtrace": []}]
}`

func TestWindowsObserveUnconfigured(t *testing.T) {
	t.Setenv(winObserveEnv, "")
	probe := (&Server{}).runWindowsObservation(context.Background(),
		&db.Artifact{ID: 1, Path: `C:\samples\a.exe`, Format: "pe"},
		&observeRequest{}, []observeBreakpoint{{Kind: "function", Name: "main"}})
	if probe.Status != "unavailable" || probe.Code != "windows_debugger_unconfigured" {
		t.Fatalf("未配置 wrapper 应为 windows_debugger_unconfigured，实际 %+v", probe)
	}
	if probe.Remediation == "" {
		t.Fatal("未配置时应给出配置提示")
	}
}

func TestWindowsObserveRejectsNonPE(t *testing.T) {
	wrapper := writeWrapper(t, "cat <<'EOF'\n"+winPayloadFixture+"\nEOF")
	t.Setenv(winObserveEnv, wrapper)
	probe := (&Server{}).runWindowsObservation(context.Background(),
		&db.Artifact{ID: 1, Path: "/tmp/a.elf", Format: "elf"},
		&observeRequest{}, []observeBreakpoint{{Kind: "function", Name: "main"}})
	if probe.Status != "unavailable" || probe.Code != "unsupported_format" {
		t.Fatalf("非 PE 应被拒绝，实际 %+v", probe)
	}
}

func TestWindowsObserveWrapperContract(t *testing.T) {
	capture := filepath.Join(t.TempDir(), "request.json")
	wrapper := writeWrapper(t, `cp "$1" "$NEMESIS_TEST_CAPTURE"
cat <<'EOF'
`+winPayloadFixture+`
EOF`)
	t.Setenv(winObserveEnv, wrapper)
	t.Setenv("NEMESIS_TEST_CAPTURE", capture)

	probe := (&Server{}).runWindowsObservation(context.Background(),
		&db.Artifact{ID: 7, Path: `C:\samples\a.exe`, SHA256: "deadbeef", Format: "pe"},
		&observeRequest{
			Arguments:   []string{"--flag", "value"},
			Environment: map[string]string{"K": "V"},
			DurationMS:  intp(2500),
			MaxEvents:   intp(7),
		},
		[]observeBreakpoint{{Kind: "function", Name: "main"}})
	if probe.Status != "ok" {
		t.Fatalf("wrapper 返回合法 JSON 时应成功，实际 %+v", probe)
	}
	if probe.Provider != "cdb-external" {
		t.Fatalf("provider = %q", probe.Provider)
	}
	var payload map[string]any
	if err := json.Unmarshal(probe.Payload, &payload); err != nil {
		t.Fatalf("payload 无法解析：%v", err)
	}
	if _, ok := payload["events"]; !ok {
		t.Fatalf("payload 丢了 events：%s", probe.Payload)
	}

	raw, err := os.ReadFile(capture)
	if err != nil {
		t.Fatalf("wrapper 没有收到请求文件：%v", err)
	}
	var req winObserveRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		t.Fatalf("请求 JSON 无法解析：%v", err)
	}
	if req.ArtifactPath != `C:\samples\a.exe` || req.ArtifactSHA256 != "deadbeef" {
		t.Fatalf("产物身份没有传到 wrapper：%+v", req)
	}
	if len(req.Breakpoints) != 1 || req.Breakpoints[0] != "main" {
		t.Fatalf("断点没有传到 wrapper：%+v", req.Breakpoints)
	}
	if len(req.Arguments) != 2 || req.Environment["K"] != "V" {
		t.Fatalf("参数/环境没有传到 wrapper：%+v", req)
	}
	if req.DurationMS != 2500 || req.MaxEvents != 7 {
		t.Fatalf("时长/事件上限没有传到 wrapper：%+v", req)
	}
}

func TestWindowsObserveWrapperErrors(t *testing.T) {
	wrapper := writeWrapper(t, `echo "wrapper exploded" >&2; exit 3`)
	t.Setenv(winObserveEnv, wrapper)
	probe := (&Server{}).runWindowsObservation(context.Background(),
		&db.Artifact{ID: 1, Path: `C:\a.exe`, Format: "pe"},
		&observeRequest{}, []observeBreakpoint{{Kind: "function", Name: "main"}})
	if probe.Status != "error" || !strings.Contains(probe.Message, "wrapper exploded") {
		t.Fatalf("wrapper 失败应带 stderr，实际 %+v", probe)
	}

	badJSON := writeWrapper(t, `echo not-json`)
	t.Setenv(winObserveEnv, badJSON)
	probe = (&Server{}).runWindowsObservation(context.Background(),
		&db.Artifact{ID: 1, Path: `C:\a.exe`, Format: "pe"},
		&observeRequest{}, []observeBreakpoint{{Kind: "function", Name: "main"}})
	if probe.Status != "error" || !strings.Contains(probe.Message, "合法观察 JSON") {
		t.Fatalf("非法 JSON 应报解析错误，实际 %+v", probe)
	}
}

func TestWindowsObserveCapability(t *testing.T) {
	t.Setenv(winObserveEnv, "")
	item := windowsObserveCapability()
	if item.Available || item.Hint == "" {
		t.Fatalf("未配置时能力卡应不可用并给提示：%+v", item)
	}
	item = windowsObserveCapability()
	_ = item
	t.Setenv(winObserveEnv, writeWrapper(t, "exit 0"))
	item = windowsObserveCapability()
	if !item.Available || item.Detail == "" {
		t.Fatalf("配置好 wrapper 后应显示可用：%+v", item)
	}
}
