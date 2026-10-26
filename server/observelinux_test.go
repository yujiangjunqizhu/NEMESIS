package server

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/yujiangjunqizhu/nemesis/db"
)

func TestGDBBreakpointSpec(t *testing.T) {
	if got := gdbBreakpointSpec("copy_name"); got != "copy_name" {
		t.Fatalf("符号名不该加前缀，实际 %q", got)
	}
	if got := gdbBreakpointSpec("0x401000"); got != "*0x401000" {
		t.Fatalf("裸地址需要 * 前缀，实际 %q", got)
	}
	if got := gdbBreakpointSpec(" 0X401000 "); got != "*0X401000" {
		t.Fatalf("地址归一化失败，实际 %q", got)
	}
}

// 非 Linux 主机不再直接拒绝：能连上执行器时应把观察路由进去。这里用不存在的
// 路径确保无论执行器是否在线都不会真的跑起来，只验证不再返回旧的
// unsupported_platform。
func TestGDBObservationOffLinuxRoutesToExecutor(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("linux 上走真实观察")
	}
	s := &Server{}
	got := s.runGDBObservation(context.Background(),
		&db.Artifact{ID: 1, Path: "/nonexistent/nemesis-observe-probe", Format: "elf"},
		&observeRequest{},
		[]observeBreakpoint{{Kind: "function", Name: "main"}})
	if got.Code == "unsupported_platform" {
		t.Fatalf("非 Linux 应尝试路由到执行器，实际 %+v", got)
	}
	if got.Status == "ok" {
		t.Fatalf("不存在的样本不应观察成功：%+v", got)
	}
}

// 真实链路：编译一个带符号的 ELF，跑 gdb 观察一次，检查 payload 能被
// reverseobservations 的解析器读懂（事件、符号、返回值），这样 Linux 与 macOS
// 才能共用同一套落库/对齐逻辑。Linux 且装有 gdb/cc 时才执行。
func TestGDBObservationLinux(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("仅 Linux 执行")
	}
	if _, err := exec.LookPath("gdb"); err != nil {
		t.Skip("gdb 不可用")
	}
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("cc 不可用")
	}
	script := os.Getenv("NEMESIS_GDB_SCRIPT")
	if script == "" {
		_, file, _, ok := runtime.Caller(0)
		if !ok {
			t.Skip("无法定位测试源文件")
		}
		script = filepath.Join(filepath.Dir(file), "..", "scripts", "gdb_observe.py")
	}
	if _, err := os.Stat(script); err != nil {
		t.Skipf("观察脚本不存在：%v", err)
	}

	dir := t.TempDir()
	src := filepath.Join(dir, "t.c")
	if err := os.WriteFile(src, []byte(`
#include <stdio.h>
#include <string.h>
__attribute__((noinline)) void copy_name(const char *in){char b[8];strcpy(b,in);printf("copied %s\n",b);}
int main(int argc,char**argv){if(argc>1) copy_name(argv[1]); return 7;}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "t")
	if out, err := exec.Command(cc, "-g", "-O0", "-no-pie", "-o", bin, src).CombinedOutput(); err != nil {
		t.Skipf("编译夹具失败：%v %s", err, out)
	}

	old := gdbObserveScriptPath
	gdbObserveScriptPath = func() string { return script }
	t.Cleanup(func() { gdbObserveScriptPath = old })

	s := &Server{}
	probe := s.runGDBObservation(context.Background(),
		&db.Artifact{ID: 1, Path: bin, Format: "elf"},
		&observeRequest{
			Arguments:         []string{"AAAA"},
			DurationMS:        intp(3000),
			MaxEvents:         intp(10),
			ArgumentRegisters: intp(2),
			BacktraceFrames:   intp(2),
		},
		[]observeBreakpoint{{Kind: "function", Name: "copy_name"}})
	if probe.Status != "ok" {
		t.Fatalf("观察应成功，实际 %+v", probe)
	}

	var payload reaObservePayload
	if err := json.Unmarshal(probe.Payload, &payload); err != nil {
		t.Fatalf("payload 无法解析：%v", err)
	}
	if payload.Process.Outcome != "exited" || payload.Process.ExitStatus == nil || *payload.Process.ExitStatus != 7 {
		t.Fatalf("进程结果不符：%+v", payload.Process)
	}
	if len(payload.Events) != 1 {
		t.Fatalf("应命中一次 copy_name，实际 %d 次", len(payload.Events))
	}
	ev := payload.Events[0]
	if ev.Symbol == nil || *ev.Symbol != "copy_name" {
		t.Fatalf("符号解析失败：%+v", ev.Symbol)
	}
	if len(ev.Registers) != 2 || ev.Registers[0].Name != "x0" && ev.Registers[0].Name != "rdi" {
		t.Fatalf("参数寄存器不符：%+v", ev.Registers)
	}
	if len(ev.Backtrace) == 0 {
		t.Fatal("应至少有一帧回溯")
	}
	if len(payload.Breakpoints) != 1 || len(payload.Breakpoints[0].Locations) != 1 {
		t.Fatalf("断点位置缺失：%+v", payload.Breakpoints)
	}
	if _, ok := parseHexVA(payload.Breakpoints[0].Locations[0].LoadAddress); !ok {
		t.Fatalf("断点地址不是合法 VA：%+v", payload.Breakpoints[0].Locations[0])
	}
}
