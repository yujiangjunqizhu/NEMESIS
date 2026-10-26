package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/yujiangjunqizhu/nemesis/db"
)

// =====================================================================
// Windows 真机观察：外部 CDB wrapper
// =====================================================================
//
// 平台本身不实现 Windows 调试协议：目标机、CDB/WinDbg、样本投送方式都取决于
// 操作者的环境（物理机、VM、WinRM、共享目录）。这里定义一个最小协议，把「跑一次
// CDB 并把结果变成同形 JSON」交给外部 wrapper：
//
//	NEMESIS_WIN_OBSERVE_CMD=/abs/path/to/wrapper
//	wrapper <request.json>  ->  stdout: observation JSON
//
// 请求 JSON 含 artifact_path / artifact_sha256 / arguments / environment /
// breakpoints / duration_ms / max_events。返回 JSON 与 GDB/LLDB 同形：
// target/debugger/process/breakpoints/events。平台只校验与落库，不猜 CDB 输出。
//
// 没有 wrapper 时接口返回 windows_debugger_unconfigured，并给出配置入口；绝不把
// 一次未执行的观察标成成功。

const winObserveEnv = "NEMESIS_WIN_OBSERVE_CMD"

// winObserveRequest is the contract handed to the wrapper.
type winObserveRequest struct {
	ArtifactPath     string            `json:"artifact_path"`
	ArtifactSHA256   string            `json:"artifact_sha256,omitempty"`
	Arguments        []string          `json:"arguments"`
	Environment      map[string]string `json:"environment"`
	Breakpoints      []string          `json:"breakpoints"`
	DurationMS       int               `json:"duration_ms"`
	MaxEvents        int               `json:"max_events"`
	WorkingDirectory string            `json:"working_directory,omitempty"`
}

func windowsObserveConfigured() (string, bool) {
	path := strings.TrimSpace(os.Getenv(winObserveEnv))
	if path == "" {
		return "", false
	}
	if !filepath.IsAbs(path) {
		return path, false
	}
	st, err := os.Stat(path)
	if err != nil || st.IsDir() {
		return path, false
	}
	return path, true
}

func windowsObserveCapability() reverseCapability {
	item := reverseCapability{Key: "windows", Label: "Windows 真机动态（外部 CDB）"}
	path, ok := windowsObserveConfigured()
	switch {
	case path == "":
		item.Hint = "设置 NEMESIS_WIN_OBSERVE_CMD 指向 wrapper；协议见 USAGE-DYNAMIC.md"
	case !ok:
		item.Hint = "NEMESIS_WIN_OBSERVE_CMD 必须是存在的绝对路径"
	default:
		item.Available = true
		item.Detail = path
	}
	return item
}

func (s *Server) runWindowsObservation(ctx context.Context, a *db.Artifact, req *observeRequest, bps []observeBreakpoint) *db.ArtifactProbe {
	probe := &db.ArtifactProbe{ArtifactID: a.ID, Operation: "observe-native-calls", Provider: "cdb-external"}
	wrapper, ok := windowsObserveConfigured()
	if !ok {
		probe.Status = "unavailable"
		probe.Code = "windows_debugger_unconfigured"
		probe.Message = "Windows 观察需要外部 CDB wrapper；当前没有配置"
		probe.Remediation = "设置 NEMESIS_WIN_OBSERVE_CMD 指向 wrapper，协议见 USAGE-DYNAMIC.md 第 6 节"
		return probe
	}
	if !strings.HasPrefix(strings.ToLower(a.Format), "pe") {
		probe.Status = "unavailable"
		probe.Code = "unsupported_format"
		probe.Message = "Windows 观察只接受 PE，当前格式：" + a.Format
		return probe
	}

	var specs []string
	for _, bp := range bps {
		if bp.Kind == "function" {
			specs = append(specs, bp.Name)
		}
	}
	if len(specs) == 0 {
		probe.Status = "unavailable"
		probe.Code = "unsupported_breakpoint"
		probe.Message = "Windows 观察目前只支持函数断点"
		return probe
	}

	duration := bounded(req.DurationMS, gdbObserveDefaultDurationMS, 100, observeMaxDurationMS)
	maxEvents := bounded(req.MaxEvents, gdbObserveDefaultMaxEvents, 1, observeMaxEventsLimit)
	arguments := req.Arguments
	if arguments == nil {
		arguments = []string{}
	}
	env := req.Environment
	if env == nil {
		env = map[string]string{}
	}
	body, err := json.Marshal(winObserveRequest{
		ArtifactPath:     a.Path,
		ArtifactSHA256:   a.SHA256,
		Arguments:        arguments,
		Environment:      env,
		Breakpoints:      specs,
		DurationMS:       duration,
		MaxEvents:        maxEvents,
		WorkingDirectory: strings.TrimSpace(req.WorkingDirectory),
	})
	if err != nil {
		probe.Status = "error"
		probe.Message = "无法编码 Windows 观察请求：" + err.Error()
		return probe
	}

	tempDir, err := os.MkdirTemp("", "nemesis-win-*")
	if err != nil {
		probe.Status = "error"
		probe.Message = "无法创建观察目录：" + err.Error()
		return probe
	}
	defer os.RemoveAll(tempDir)
	requestPath := filepath.Join(tempDir, "request.json")
	if err := os.WriteFile(requestPath, body, 0o600); err != nil {
		probe.Status = "error"
		probe.Message = "无法写入观察请求：" + err.Error()
		return probe
	}

	runCtx, cancel := context.WithTimeout(ctx, time.Duration(duration)*time.Millisecond+90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, wrapper, requestPath)
	isolateProcessGroup(cmd)
	stdout := &cappedBuffer{limit: 4 << 20}
	stderr := &cappedBuffer{limit: 64 << 10}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	runErr := cmd.Run()

	payload := strings.TrimSpace(stdout.String())
	if payload == "" {
		probe.Status = "error"
		probe.Message = "wrapper 没有返回观察 JSON"
		if detail := strings.TrimSpace(stderr.String()); detail != "" {
			probe.Message += "：" + firstLine(detail, 300)
		} else if runErr != nil {
			probe.Message += "：" + firstLine(runErr.Error(), 200)
		}
		return probe
	}

	var result gdbObserveResult
	if err := json.Unmarshal([]byte(payload), &result); err != nil {
		probe.Status = "error"
		probe.Message = "wrapper 返回的不是合法观察 JSON：" + err.Error()
		return probe
	}
	if result.Error != "" {
		probe.Status = "error"
		probe.Code = result.Error
		probe.Message = strings.TrimSpace(result.Message)
		if probe.Message == "" {
			probe.Message = "wrapper 报告观察失败"
		}
		return probe
	}

	probe.Status = "ok"
	probe.Payload = json.RawMessage(payload)
	probe.Message = fmt.Sprintf("Windows 外部观察完成（%d 个断点）", len(specs))
	if result.Process.Outcome != "" && result.Process.Outcome != "exited" {
		probe.Message = "观察结束：" + result.Process.Outcome
	}
	return probe
}
