package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/yujiangjunqizhu/nemesis/db"
)

// =====================================================================
// Linux ELF 观察：macOS 宿主经执行器容器运行 GDB
// =====================================================================
//
// 平台跑在 macOS 时，本机没有 GDB，也没有 /proc；但 Linux 执行器容器里有。
// 这里把样本与 gdb_observe.py 送进容器，跑完把同形 JSON 拿回来——落库、slide、
// 静态/动态对齐都复用现有逻辑，不需要第二套存储。
//
// 安全边界：样本仍然是只读挂载或显式 docker cp 进去的，执行发生在一次性容器里；
// 样本摘要先核对再运行。

const gdbExecutorMaxPayload = 64 << 10

func (s *Server) runGDBObservationInExecutor(ctx context.Context, a *db.Artifact, req *observeRequest, bps []observeBreakpoint, probe *db.ArtifactProbe) *db.ArtifactProbe {
	if !s.executorReachable(ctx) {
		probe.Status = "unavailable"
		probe.Code = "executor_unavailable"
		probe.Message = "Linux 观察需要 GDB；本机不是 Linux，且 Linux 执行器没有运行"
		probe.Remediation = s.executor().Hint()
		return probe
	}
	if out, _ := s.executorRun(ctx, "command -v gdb"); strings.TrimSpace(out) == "" {
		probe.Status = "unavailable"
		probe.Code = "debugger_missing"
		probe.Message = "执行器里找不到 gdb；Linux 观察需要 GDB"
		probe.Remediation = s.executor().Hint()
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
	specJSON, _ := json.Marshal(specs)
	if len(argsJSON)+len(envJSON)+len(specJSON) > gdbExecutorMaxPayload {
		probe.Status = "error"
		probe.Message = "参数/环境/断点 JSON 超过 64 KiB，无法经执行器传递"
		return probe
	}

	dir := "/tmp/nemesis-gdb-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	cleanup := func() { _, _ = s.executorRun(context.Background(), "rm -rf "+shellQuote(dir)) }
	if out, err := s.executorRun(ctx, "mkdir -p "+shellQuote(dir)); err != nil && strings.TrimSpace(out) == "" {
		probe.Status = "error"
		probe.Message = "无法创建执行器观察目录：" + err.Error()
		return probe
	}
	defer cleanup()

	// argv[0] 的 basename 会决定程序行为（sudo/sudoedit、busybox 等）。
	// 不能一律复制成 target，否则本来能触发的路径会被改成另一个程序名。
	targetName := filepath.Base(strings.TrimRight(a.Path, `/\`))
	if targetName == "" || targetName == "." || targetName == string(filepath.Separator) {
		targetName = "target"
	}
	target, msg := s.stageBinaryTarget(ctx, a, a.Path, filepath.Join(dir, targetName))
	if msg != "" {
		probe.Status = "error"
		probe.Message = msg
		return probe
	}

	if err := s.executor().CopyIn(ctx, script, dir+"/gdb_observe.py"); err != nil {
		probe.Status = "error"
		probe.Message = "复制 GDB 脚本到执行器失败：" + firstLine(err.Error(), 300)
		return probe
	}

	duration := bounded(req.DurationMS, gdbObserveDefaultDurationMS, 100, observeMaxDurationMS)
	maxEvents := bounded(req.MaxEvents, gdbObserveDefaultMaxEvents, 1, observeMaxEventsLimit)
	argRegs := bounded(req.ArgumentRegisters, observeDefaultArgRegs, 0, observeMaxArgRegs)
	frames := bounded(req.BacktraceFrames, 0, 0, observeMaxBacktrace)

	outPath := dir + "/observation.json"
	// GDB 的脚本从环境读配置；工作目录固定为容器内目录，宿主路径在容器里不存在。
	envPrefix := strings.Join([]string{
		"NEMESIS_GDB_OUT=" + shellQuote(outPath),
		"NEMESIS_GDB_TARGET=" + shellQuote(target),
		"NEMESIS_GDB_BREAKPOINTS=" + shellQuote(string(specJSON)),
		"NEMESIS_GDB_ARGS=" + shellQuote(string(argsJSON)),
		"NEMESIS_GDB_ENV=" + shellQuote(string(envJSON)),
		"NEMESIS_GDB_WORKDIR=" + shellQuote(dir),
		"NEMESIS_GDB_DURATION_MS=" + strconv.Itoa(duration),
		"NEMESIS_GDB_MAX_EVENTS=" + strconv.Itoa(maxEvents),
		"NEMESIS_GDB_ARG_REGS=" + strconv.Itoa(argRegs),
		"NEMESIS_GDB_FRAMES=" + strconv.Itoa(frames),
	}, " ")
	gdbCmd := envPrefix + " gdb -q -nx --batch -x " + shellQuote(dir+"/gdb_observe.py") + " 2>&1"
	gdbOut, _ := s.executorRun(ctx, gdbCmd)

	payload, catErr := s.executorRun(ctx, "cat "+shellQuote(outPath))
	if catErr != nil || strings.TrimSpace(payload) == "" {
		probe.Status = "error"
		probe.Message = "GDB 没有产出观察结果"
		if detail := firstLine(gdbOut, 300); detail != "" {
			probe.Message += "：" + detail
		}
		return probe
	}

	var result gdbObserveResult
	if err := json.Unmarshal([]byte(payload), &result); err != nil {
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
	probe.Message = fmt.Sprintf("在 Linux 执行器中观察（GDB %d 个断点）", len(specs))
	if result.Process.Outcome != "" && result.Process.Outcome != "exited" {
		probe.Message = "观察结束：" + result.Process.Outcome
	}
	return probe
}
