package server

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/yujiangjunqizhu/nemesis/config"
	"github.com/yujiangjunqizhu/nemesis/db"
)

// =====================================================================
// 逆向工作台：Linux 真机观察（GDB）
// =====================================================================
//
// macOS 走 REA 的 LLDB provider；Linux 没有等价的一次性 MCP 工具，所以由平台
// 直接跑 GDB，并输出与 REA 同形的 payload——落库、slide、静态/动态对齐都复用
// reverseobservations.go，不需要为第二个平台再写一套存储。

const (
	gdbObserveDefaultDurationMS = 10_000
	gdbObserveDefaultMaxEvents  = 1_000
)

// gdbObserveScriptPath is a variable so tests can point at the repo copy.
var gdbObserveScriptPath = func() string {
	return filepath.Join(config.BaseDir(), "scripts", "gdb_observe.py")
}

// gdbBreakpointSpec turns a symbol or "0x..." address into what GDB expects.
// A bare hex address is not a symbol, so it must be prefixed with `*`.
func gdbBreakpointSpec(name string) string {
	name = strings.TrimSpace(name)
	if strings.HasPrefix(name, "0x") || strings.HasPrefix(name, "0X") {
		return "*" + name
	}
	return name
}

type gdbObserveResult struct {
	Error   string `json:"error"`
	Message string `json:"message"`
	Process struct {
		PID       int     `json:"pid"`
		Outcome   string  `json:"outcome"`
		ExitCode  *int    `json:"exit_status"`
		ElapsedMS float64 `json:"elapsed_ms"`
	} `json:"process"`
	Events []json.RawMessage `json:"events"`
}

// runGDBObservation launches gdb once and returns a probe whose payload matches
// REA's observe shape. It never panics on a missing engine: capability gaps are
// reported as `unavailable` with a remediation.
func (s *Server) runGDBObservation(ctx context.Context, a *db.Artifact, req *observeRequest, bps []observeBreakpoint) *db.ArtifactProbe {
	probe := &db.ArtifactProbe{ArtifactID: a.ID, Operation: "observe-native-calls", Provider: "gdb"}
	if runtime.GOOS != "linux" {
		probe.Status = "unavailable"
		probe.Code = "unsupported_platform"
		probe.Message = "Linux 观察需要平台运行在 Linux 主机上"
		return probe
	}
	if a.Format != "" && !strings.HasPrefix(a.Format, "elf") {
		probe.Status = "unavailable"
		probe.Code = "unsupported_format"
		probe.Message = "GDB 观察只支持 ELF，当前格式：" + a.Format
		return probe
	}
	gdbPath, err := exec.LookPath("gdb")
	if err != nil {
		probe.Status = "unavailable"
		probe.Code = "debugger_missing"
		probe.Message = "找不到 gdb"
		probe.Remediation = "安装 gdb（Debian/Ubuntu: apt-get install gdb）后重试"
		return probe
	}
	script := gdbObserveScriptPath()
	if _, err := os.Stat(script); err != nil {
		probe.Status = "unavailable"
		probe.Code = "debugger_script_missing"
		probe.Message = "GDB 观察脚本不在安装目录里：" + script
		return probe
	}

	var specs []string
	for _, bp := range bps {
		if bp.Kind != "function" {
			continue
		}
		specs = append(specs, gdbBreakpointSpec(bp.Name))
	}
	if len(specs) == 0 {
		probe.Status = "unavailable"
		probe.Code = "unsupported_breakpoint"
		probe.Message = "Linux 观察目前只支持函数断点"
		return probe
	}
	specJSON, _ := json.Marshal(specs)
	arguments := req.Arguments
	if arguments == nil {
		arguments = []string{}
	}
	env := req.Environment
	if env == nil {
		env = map[string]string{}
	}
	argsJSON, _ := json.Marshal(arguments)
	envJSON, _ := json.Marshal(env)

	workdir := strings.TrimSpace(req.WorkingDirectory)
	if workdir == "" {
		workdir = filepath.Dir(a.Path)
	}

	tempDir, err := os.MkdirTemp("", "nemesis-gdb-*")
	if err != nil {
		probe.Status = "error"
		probe.Message = "无法创建观察目录：" + err.Error()
		return probe
	}
	defer os.RemoveAll(tempDir)
	outPath := filepath.Join(tempDir, "observation.json")

	duration := bounded(req.DurationMS, gdbObserveDefaultDurationMS, 100, observeMaxDurationMS)
	maxEvents := bounded(req.MaxEvents, gdbObserveDefaultMaxEvents, 1, observeMaxEventsLimit)
	argRegs := bounded(req.ArgumentRegisters, observeDefaultArgRegs, 0, observeMaxArgRegs)
	frames := bounded(req.BacktraceFrames, 0, 0, observeMaxBacktrace)

	cmd := exec.CommandContext(ctx, gdbPath, "-q", "-nx", "--batch", "-x", script)
	isolateProcessGroup(cmd)
	cmd.Dir = tempDir
	cmd.Env = append(os.Environ(),
		"NEMESIS_GDB_OUT="+outPath,
		"NEMESIS_GDB_TARGET="+a.Path,
		"NEMESIS_GDB_BREAKPOINTS="+string(specJSON),
		"NEMESIS_GDB_ARGS="+string(argsJSON),
		"NEMESIS_GDB_ENV="+string(envJSON),
		"NEMESIS_GDB_WORKDIR="+workdir,
		"NEMESIS_GDB_DURATION_MS="+strconv.Itoa(duration),
		"NEMESIS_GDB_MAX_EVENTS="+strconv.Itoa(maxEvents),
		"NEMESIS_GDB_ARG_REGS="+strconv.Itoa(argRegs),
		"NEMESIS_GDB_FRAMES="+strconv.Itoa(frames),
	)
	stdout := &cappedBuffer{limit: 64 << 10}
	stderr := &cappedBuffer{limit: 64 << 10}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	_ = cmd.Run() // the JSON file is the source of truth; gdb may exit nonzero

	payload, readErr := os.ReadFile(outPath)
	if readErr != nil {
		probe.Status = "error"
		probe.Message = "GDB 没有产出观察结果"
		if detail := strings.TrimSpace(stderr.String()); detail != "" {
			probe.Message += "：" + firstLine(detail, 200)
		}
		return probe
	}
	var result gdbObserveResult
	if err := json.Unmarshal(payload, &result); err != nil {
		probe.Status = "error"
		probe.Message = "GDB 输出无法解析：" + err.Error()
		return probe
	}
	if result.Error != "" {
		probe.Status = "error"
		probe.Code = result.Error
		probe.Message = result.Message
		return probe
	}

	probe.Status = "ok"
	probe.Payload = json.RawMessage(payload)
	if result.Process.Outcome != "" && result.Process.Outcome != "exited" {
		probe.Message = "观察结束：" + result.Process.Outcome
	}
	return probe
}
