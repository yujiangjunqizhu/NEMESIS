package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/yujiangjunqizhu/nemesis/db"
)

// =====================================================================
// 逆向工作台：受控运行（macOS sandbox-exec / Linux bubblewrap）
// =====================================================================
//
// observe-native-calls 会把样本真的跑起来，而且 REA 的观察进程依赖 `ps` 做进程归属
// 跟踪——沙箱里 `ps`（setuid 平台二进制）连 exec 都不被允许，所以整条 LLDB 观察
// 没法套 sandbox-exec。这个端点补上另一半能力：不挂调试器，只按策略把样本跑一次，
// 断网/只读由内核强制执行，输出与退出码照常回传。

const (
	containedRunDefaultMS    = 5_000
	containedRunMaxMS        = 60_000
	containedRunOutputBudget = 256 << 10
	containedRunLabel        = "contained-run"
)

type containedRunRequest struct {
	Arguments   []string          `json:"arguments"`
	Environment map[string]string `json:"environment"`
	DurationMS  int               `json:"duration_ms"`
	// Policy: off | network-off | read-only。空 = read-only。
	Policy string `json:"policy"`
}

// containedSandboxCommand resolves a policy into the argv prefix that wraps the
// target. macOS uses sandbox-exec; Linux uses bubblewrap (bwrap), which enforces
// the same two properties through namespaces: an unshared network namespace and a
// read-only root with only the per-run directory writable.
func containedSandboxCommand(policy, workdir string) (string, []string, error) {
	return containedSandboxCommandFor(runtime.GOOS, policy, workdir)
}

func containedSandboxCommandFor(goos, policy, workdir string) (string, []string, error) {
	policy = strings.ToLower(strings.TrimSpace(policy))
	if policy == "" {
		policy = observeSandboxReadOnly
	}
	switch policy {
	case observeSandboxOff, observeSandboxNetworkOff, observeSandboxReadOnly:
	default:
		return "", nil, fmt.Errorf("未知的沙箱策略 %q（可选 off / network-off / read-only）", policy)
	}
	if policy == observeSandboxOff {
		return policy, nil, nil
	}

	switch goos {
	case "darwin":
		profile, err := darwinSandboxProfile(policy)
		if err != nil {
			return "", nil, err
		}
		return policy, []string{"sandbox-exec", "-p", profile}, nil
	case "linux":
		bwrap, err := exec.LookPath("bwrap")
		if err != nil {
			return "", nil, fmt.Errorf("Linux 受控运行需要 bubblewrap（bwrap）：" +
				"Debian/Ubuntu 执行 apt-get install bubblewrap；" +
				"容器还需允许用户命名空间（--security-opt seccomp=unconfined 或 privileged）")
		}
		prefix := []string{bwrap}
		if policy == observeSandboxReadOnly {
			prefix = append(prefix, "--ro-bind", "/", "/")
		} else {
			prefix = append(prefix, "--bind", "/", "/")
		}
		prefix = append(prefix,
			"--dev", "/dev",
			"--proc", "/proc",
			"--tmpfs", "/tmp",
			"--bind", workdir, workdir,
			"--chdir", workdir,
			"--unshare-net",
			"--die-with-parent",
			"--",
		)
		return policy, prefix, nil
	default:
		return "", nil, fmt.Errorf("当前平台不支持受控运行沙箱（支持 macOS 与 Linux）")
	}
}

// cappedBuffer keeps at most limit bytes and remembers that it dropped the rest.
type cappedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	remaining := c.limit - c.buf.Len()
	if remaining <= 0 {
		c.truncated = true
		return len(p), nil
	}
	if len(p) > remaining {
		_, _ = c.buf.Write(p[:remaining])
		c.truncated = true
		return len(p), nil
	}
	return c.buf.Write(p)
}

func (c *cappedBuffer) String() string { return c.buf.String() }

// sandboxDeniedHint reports whether the captured output looks like the sandbox did
// its job. It is a hint for the UI, not proof: programs also hit EPERM on their own.
func sandboxDeniedHint(stderr string) bool {
	lower := strings.ToLower(stderr)
	return strings.Contains(lower, "operation not permitted") ||
		strings.Contains(lower, "sandbox") && strings.Contains(lower, "deny")
}

func (s *Server) reverseRunArtifact(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, _ := pathInt(r, "id")
	a, err := pg.GetArtifact(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if a == nil {
		writeErr(w, 404, "产物不存在")
		return
	}
	if _, err := resolveArtifactPath(s.reverseRoot(), a.Path); err != nil {
		writeErr(w, 400, "产物路径已不在允许分析的目录内")
		return
	}

	var req containedRunRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, 400, "无效的请求体")
		return
	}
	durationMS := req.DurationMS
	if durationMS <= 0 {
		durationMS = containedRunDefaultMS
	}
	durationMS = clampInt(durationMS, 100, containedRunMaxMS)

	// 每次运行一个独立工作目录：只读策略只放行临时目录，把 cwd 放进来，样本用相对
	// 路径写文件时落在沙箱里，而不是撞 EPERM 之后什么都观察不到。
	workdir, err := os.MkdirTemp("", "nemesis-run-*")
	if err != nil {
		writeErr(w, 500, "无法创建运行目录："+err.Error())
		return
	}
	defer os.RemoveAll(workdir)

	policy, prefix, err := containedSandboxCommand(req.Policy, workdir)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(durationMS)*time.Millisecond+2*time.Second)
	defer cancel()

	args := append([]string{}, req.Arguments...)
	name, cmdArgs := a.Path, args
	if len(prefix) > 0 {
		name = prefix[0]
		cmdArgs = append(append([]string{}, prefix[1:]...), a.Path)
		cmdArgs = append(cmdArgs, args...)
	}
	cmd := exec.CommandContext(ctx, name, cmdArgs...)
	isolateProcessGroup(cmd)
	cmd.Dir = workdir
	env := os.Environ()
	for k, v := range req.Environment {
		if strings.TrimSpace(k) == "" || strings.ContainsRune(k, '=') {
			continue
		}
		env = append(env, k+"="+v)
	}
	cmd.Env = env

	stdout := &cappedBuffer{limit: containedRunOutputBudget}
	stderr := &cappedBuffer{limit: containedRunOutputBudget}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	started := time.Now()
	runErr := cmd.Run()
	elapsed := time.Since(started)
	timedOut := errors.Is(ctx.Err(), context.DeadlineExceeded)
	exitCode := 0
	if cmd.ProcessState != nil {
		exitCode = cmd.ProcessState.ExitCode()
	}

	status := "ok"
	message := ""
	if runErr != nil && cmd.ProcessState == nil {
		// 进程根本没起来（权限、架构、路径），这算执行失败。
		status = "error"
		message = "无法启动样本：" + runErr.Error()
	}
	payload := map[string]any{
		"policy":           policy,
		"command":          append([]string{a.Path}, args...),
		"exit_code":        exitCode,
		"timed_out":        timedOut,
		"duration_ms":      elapsed.Milliseconds(),
		"stdout":           stdout.String(),
		"stderr":           stderr.String(),
		"stdout_truncated": stdout.truncated,
		"stderr_truncated": stderr.truncated,
		"sandbox_denied":   len(prefix) > 0 && sandboxDeniedHint(stderr.String()),
		"message":          message,
	}
	body, _ := json.Marshal(payload)
	probe := &db.ArtifactProbe{
		ArtifactID: a.ID, Operation: containedRunLabel, Status: status,
		Message: message, Provider: "direct", Payload: body,
	}
	if len(prefix) > 0 {
		probe.Provider = filepath.Base(prefix[0])
	}
	if len(prefix) == 0 {
		probe.Provider = "direct"
	} else {
		probe.Provider = filepath.Base(prefix[0])
	}
	if err := pg.SaveArtifactProbe(probe); err != nil {
		// 落库失败不该吞掉这次运行的结果：用户要的是输出。
		fmt.Fprintf(os.Stderr, "[reverse] save contained-run probe: %v\n", err)
	}
	writeJSON(w, 200, payload)
}
