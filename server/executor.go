package server

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/yujiangjunqizhu/nemesis/config"
)

// =====================================================================
// 执行器抽象：平台原生动态能力（fuzz / GDB 观察 / 能力探测）落在哪台机器
// =====================================================================
//
// 这三类工作都要求「执行环境与目标同构」，而它们历史上直接写死了
// `docker exec nemesis-executor`。于是 README 里描述的远程执行器只对 REA MCP
// 生效，fuzz/observe 在远程执行器、纯 compose 部署（平台容器里没有 docker CLI
// 和 socket）、以及本机直装场景下都不可用。
//
// 这里把「在哪执行」收敛成一个接口，后端三种：
//   docker  本地 Docker 容器（默认，也是历史行为）
//   ssh     远程主机（执行器在另一台机器 / 平台在容器里但有 ssh 客户端）
//   local   直接在后端进程所在机器执行（平台自身就在 Linux 执行器里时最合适）
//
// 默认 auto：探活到本地 docker 容器就用 docker，否则退回 local。显式
// NEMESIS_EXECUTOR_MODE 优先（见 config.ExecutorConfig）。

const (
	// defaultExecutorTimeout 只兜住「调用方没设期限」的情形；调用方 ctx 更短时以它为准。
	defaultExecutorTimeout = 12 * time.Minute
	executorProbeTimeout   = 5 * time.Second
	executorCopyTimeout    = 2 * time.Minute
)

// Executor runs shell commands and copies files into the dynamic-analysis host.
type Executor interface {
	// Kind names the backend (docker/ssh/local) for capability messages.
	Kind() string
	// Reachable reports whether the backend is usable right now.
	Reachable(ctx context.Context) bool
	// Run executes cmd through a POSIX shell and returns combined stdout+stderr.
	Run(ctx context.Context, cmd string) (string, error)
	// CopyIn makes hostPath available at remotePath on the executor.
	CopyIn(ctx context.Context, hostPath, remotePath string) error
	// Arch reports the executor's CPU architecture (uname -m), for target checks.
	Arch(ctx context.Context) (string, error)
	// Hint tells an operator how to make this backend available.
	Hint() string
}

// executor returns (and lazily builds) the process-wide executor. The settings
// are read once; changing env/config requires a restart, which matches the rest
// of the runtime configuration.
func (s *Server) executor() Executor {
	s.execMu.Lock()
	defer s.execMu.Unlock()
	if s.execInst == nil {
		s.execInst = newExecutor(config.ExecutorConfig())
	}
	return s.execInst
}

func newExecutor(c config.Executor) Executor {
	switch c.Mode {
	case "local":
		return localExecutor{}
	case "ssh":
		return sshExecutor{host: strings.TrimSpace(c.SSH), dir: c.SSHDir}
	case "docker":
		return dockerExecutor{container: c.Container}
	default: // auto
		return &autoExecutor{
			docker: dockerExecutor{container: c.Container},
			local:  localExecutor{},
		}
	}
}

// withExecutorDeadline keeps the caller's deadline when it has one, else applies
// a generous fallback so a hung backend can't block forever.
func withExecutorDeadline(ctx context.Context) (context.Context, context.CancelFunc) {
	if _, ok := ctx.Deadline(); ok {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, defaultExecutorTimeout)
}

// --- docker ---------------------------------------------------------

type dockerExecutor struct{ container string }

func (d dockerExecutor) Kind() string { return "docker" }

func (d dockerExecutor) Reachable(ctx context.Context) bool {
	c, cancel := context.WithTimeout(ctx, executorProbeTimeout)
	defer cancel()
	if _, err := exec.LookPath("docker"); err != nil {
		return false
	}
	out, err := exec.CommandContext(c, "docker", "ps",
		"--filter", "name="+d.container, "--format", "{{.Names}}").Output()
	return err == nil && strings.TrimSpace(string(out)) != ""
}

func (d dockerExecutor) Run(ctx context.Context, cmd string) (string, error) {
	c, cancel := withExecutorDeadline(ctx)
	defer cancel()
	out, err := exec.CommandContext(c, "docker", "exec", d.container, "sh", "-c", cmd).CombinedOutput()
	return string(out), dockerCommandError(err)
}

func (d dockerExecutor) CopyIn(ctx context.Context, hostPath, remotePath string) error {
	c, cancel := context.WithTimeout(ctx, executorCopyTimeout)
	defer cancel()
	out, err := exec.CommandContext(c, "docker", "cp", hostPath, d.container+":"+remotePath).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s（%s）", dockerCommandError(err), firstLine(string(out), 200))
	}
	return nil
}

func (d dockerExecutor) Arch(ctx context.Context) (string, error) {
	out, err := d.Run(ctx, "uname -m")
	return strings.TrimSpace(out), err
}

func (d dockerExecutor) Hint() string {
	return "启动执行器：docker compose -f docker-compose.executor.yml up -d --build executor（容器名 " + d.container + "）"
}

// dockerCommandError turns "docker: executable file not found in $PATH" into an
// actionable message: the backend was started from a GUI/launchd session whose
// PATH lacks Docker.
func dockerCommandError(err error) error {
	if err == nil {
		return nil
	}
	if strings.Contains(err.Error(), "executable file not found") {
		return fmt.Errorf("docker 命令不存在（后端进程的 PATH 里没有 docker）；请从带 docker 的 shell 启动后端，或设置 NEMESIS_EXECUTOR_MODE=local/ssh")
	}
	return err
}

// --- local ----------------------------------------------------------

type localExecutor struct{}

func (localExecutor) Kind() string { return "local" }

func (localExecutor) Reachable(context.Context) bool { return true }

func (l localExecutor) Run(ctx context.Context, cmd string) (string, error) {
	c, cancel := withExecutorDeadline(ctx)
	defer cancel()
	out, err := exec.CommandContext(c, "sh", "-c", cmd).CombinedOutput()
	if err != nil && strings.Contains(err.Error(), "executable file not found") {
		return string(out), fmt.Errorf("本机缺少 sh；设置 NEMESIS_EXECUTOR_MODE=docker/ssh 指向执行器")
	}
	return string(out), err
}

func (l localExecutor) CopyIn(_ context.Context, hostPath, remotePath string) error {
	in, err := os.Open(hostPath)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(remotePath), 0o755); err != nil {
		return err
	}
	out, err := os.Create(remotePath)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	info, err := in.Stat()
	if err != nil {
		return err
	}
	return os.Chmod(remotePath, info.Mode().Perm())
}

func (localExecutor) Arch(context.Context) (string, error) { return runtimeArch(), nil }

func (localExecutor) Hint() string {
	return "本机直接执行（NEMESIS_EXECUTOR_MODE=local）；需要本机有 gdb / clang / AFL++"
}

func runtimeArch() string {
	switch runtime.GOARCH {
	case "amd64":
		return "x86_64"
	case "arm64":
		return "aarch64"
	default:
		return runtime.GOARCH
	}
}

// --- ssh ------------------------------------------------------------

type sshExecutor struct {
	host string
	dir  string
}

func (x sshExecutor) Kind() string { return "ssh" }

func (x sshExecutor) baseArgs() ([]string, error) {
	host := strings.TrimSpace(x.host)
	if host == "" {
		return nil, fmt.Errorf("SSH 执行器未配置：设置 NEMESIS_EXECUTOR_SSH=user@host")
	}
	if strings.HasPrefix(host, "-") {
		return nil, fmt.Errorf("非法的 SSH 目标 %q", host)
	}
	return []string{
		"-T",
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=8",
		"-o", "LogLevel=ERROR",
		host,
	}, nil
}

func (x sshExecutor) Reachable(ctx context.Context) bool {
	args, err := x.baseArgs()
	if err != nil {
		return false
	}
	c, cancel := context.WithTimeout(ctx, executorProbeTimeout+3*time.Second)
	defer cancel()
	return exec.CommandContext(c, "ssh", append(args, "true")...).Run() == nil
}

func (x sshExecutor) Run(ctx context.Context, cmd string) (string, error) {
	args, err := x.baseArgs()
	if err != nil {
		return "", err
	}
	c, cancel := withExecutorDeadline(ctx)
	defer cancel()
	// OpenSSH joins the remote argv with spaces, so the shell command must be
	// quoted as ONE argument; otherwise `sh -c echo hi` loses the payload.
	out, err := exec.CommandContext(c, "ssh", append(args, "sh", "-c", shellQuote(cmd))...).CombinedOutput()
	return string(out), err
}

func (x sshExecutor) CopyIn(ctx context.Context, hostPath, remotePath string) error {
	args, err := x.baseArgs()
	if err != nil {
		return err
	}
	parent := filepath.ToSlash(filepath.Dir(remotePath))
	if _, err := x.Run(ctx, "mkdir -p "+shellQuote(parent)); err != nil {
		return fmt.Errorf("远程创建目录失败：%w", err)
	}
	c, cancel := context.WithTimeout(ctx, executorCopyTimeout)
	defer cancel()
	sshTarget := args[len(args)-1]
	out, err := exec.CommandContext(c, "scp",
		"-q", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "-o", "LogLevel=ERROR",
		hostPath, sshTarget+":"+remotePath).CombinedOutput()
	if err != nil {
		return fmt.Errorf("scp 失败：%s", firstLine(string(out)+" "+err.Error(), 300))
	}
	return nil
}

func (x sshExecutor) Arch(ctx context.Context) (string, error) {
	out, err := x.Run(ctx, "uname -m")
	return strings.TrimSpace(out), err
}

func (x sshExecutor) Hint() string {
	if strings.TrimSpace(x.host) == "" {
		return "设置 NEMESIS_EXECUTOR_SSH=user@host（并预置免交互密钥），执行器需有 gdb/clang/AFL++"
	}
	return "SSH 执行器 " + x.host + "（需免交互密钥，远端有 gdb/clang/AFL++）"
}

// --- auto -----------------------------------------------------------

// autoExecutor prefers a reachable local Docker executor and falls back to the
// machine the backend runs on. This keeps the historical macOS+Docker setup and
// makes the all-in-one compose image (no docker CLI/socket) work when the image
// carries the tools.
type autoExecutor struct {
	docker dockerExecutor
	local  localExecutor

	// Re-probe docker at most once per interval: a `docker ps` per shell command
	// would be wasteful, but a permanent decision would ignore a container the
	// operator starts after the backend.
	mu        sync.Mutex
	checked   bool
	checkedAt time.Time
	useDocker bool
}

const autoExecutorReprobe = 30 * time.Second

func (a *autoExecutor) Kind() string {
	return "auto"
}

func (a *autoExecutor) Reachable(ctx context.Context) bool {
	// local is always available; this only answers "can we run somewhere".
	return true
}

func (a *autoExecutor) pick(ctx context.Context) Executor {
	a.mu.Lock()
	if !a.checked || time.Since(a.checkedAt) > autoExecutorReprobe {
		a.useDocker = a.docker.Reachable(ctx)
		a.checked = true
		a.checkedAt = time.Now()
	}
	useDocker := a.useDocker
	a.mu.Unlock()
	if useDocker {
		return a.docker
	}
	return a.local
}

func (a *autoExecutor) Run(ctx context.Context, cmd string) (string, error) {
	return a.pick(ctx).Run(ctx, cmd)
}

func (a *autoExecutor) CopyIn(ctx context.Context, hostPath, remotePath string) error {
	return a.pick(ctx).CopyIn(ctx, hostPath, remotePath)
}

func (a *autoExecutor) Arch(ctx context.Context) (string, error) {
	return a.pick(ctx).Arch(ctx)
}

func (a *autoExecutor) Hint() string {
	return a.docker.Hint() + "；或设置 NEMESIS_EXECUTOR_MODE=local 在本机执行"
}
