package server

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// 输出必须截断而不是无限攒：样本可以刷出几百 MB 的 stdout，落库和返回都撑不住。
func TestCappedBufferTruncates(t *testing.T) {
	b := &cappedBuffer{limit: 8}
	n, err := b.Write([]byte("12345"))
	if err != nil || n != 5 {
		t.Fatalf("write: %d %v", n, err)
	}
	n, err = b.Write([]byte("67890"))
	if err != nil || n != 5 {
		t.Fatalf("write: %d %v", n, err)
	}
	if got := b.String(); got != "12345678" {
		t.Fatalf("截断后应保留前 8 字节，实际 %q", got)
	}
	if !b.truncated {
		t.Fatal("超出上限后应置 truncated")
	}
	// 满了以后仍要报告"全部消耗"，否则 os/exec 的拷贝协程会把它当成写失败。
	if n, err := b.Write([]byte("x")); err != nil || n != 1 {
		t.Fatalf("满后写入应吞掉并返回 len，实际 %d %v", n, err)
	}
}

// 沙箱拦截通常只在 stderr 留下 EPERM；这个提示只是给 UI 的线索，不能当证据。
func TestSandboxDeniedHint(t *testing.T) {
	if !sandboxDeniedHint("open: Operation not permitted") {
		t.Fatal("EPERM 应被识别为疑似拦截")
	}
	if sandboxDeniedHint("") || sandboxDeniedHint("hello world") {
		t.Fatal("普通输出不该误报")
	}
	if !strings.Contains(strings.ToLower(observeSandboxReadOnly), "read-only") {
		t.Fatal("默认策略名应保持稳定")
	}
}

// 受控运行的策略要在两个平台上都落到真正的强制机制：macOS 是 sandbox-exec，
// Linux 是 bubblewrap。这里不执行它们，只钉住命令组装——尤其是只读/断网的边界
// 不能被悄悄降级成"直接跑"。
func TestContainedSandboxCommand(t *testing.T) {
	if _, prefix, err := containedSandboxCommandFor("linux", "off", "/tmp/x"); err != nil || len(prefix) != 0 {
		t.Fatalf("off 应无包装，实际 %v %v", prefix, err)
	}
	if _, _, err := containedSandboxCommandFor("windows", "read-only", "/tmp/x"); err == nil {
		t.Fatal("不支持的平台必须报错，不能静默放行")
	}
	if _, _, err := containedSandboxCommandFor("linux", "bogus", "/tmp/x"); err == nil {
		t.Fatal("未知策略必须报错")
	}

	_, prefix, err := containedSandboxCommandFor("darwin", "read-only", "/tmp/x")
	if err != nil || len(prefix) < 3 || prefix[0] != "sandbox-exec" || prefix[1] != "-p" {
		t.Fatalf("macOS 应使用 sandbox-exec，实际 %v %v", prefix, err)
	}
	if !strings.Contains(strings.Join(prefix, " "), "deny network*") {
		t.Fatalf("macOS 只读 profile 必须断网：%v", prefix)
	}

	// 用假的 bwrap 占位，验证 Linux 分支的命令形态。
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "bwrap"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))

	_, prefix, err = containedSandboxCommandFor("linux", "read-only", "/tmp/run-x")
	joined := strings.Join(prefix, " ")
	if err != nil || prefix[0] != filepath.Join(dir, "bwrap") {
		t.Fatalf("Linux 应使用 bwrap，实际 %v %v", prefix, err)
	}
	for _, want := range []string{"--ro-bind / /", "--unshare-net", "--bind /tmp/run-x /tmp/run-x", "--die-with-parent", "--"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("只读命令缺少 %q：%s", want, joined)
		}
	}

	_, prefix, err = containedSandboxCommandFor("linux", "network-off", "/tmp/run-x")
	if err != nil || !strings.Contains(strings.Join(prefix, " "), "--bind / /") {
		t.Fatalf("network-off 应保留可写根目录，实际 %v %v", prefix, err)
	}

	// bwrap 缺失时必须给出可执行的补救，而不是返回一个没有沙箱的命令。
	empty := t.TempDir()
	t.Setenv("PATH", empty)
	if _, _, err := containedSandboxCommandFor("linux", "read-only", "/tmp/x"); err == nil ||
		!strings.Contains(err.Error(), "bubblewrap") {
		t.Fatalf("缺少 bwrap 时应明确报错，实际 %v", err)
	}
}

// 只验证命令组装还不够：Linux 上必须真的由内核拦住写与外联。这个测试只在装有
// bubblewrap 且允许用户命名空间的 Linux 上运行（容器需要 --privileged 或
// seccomp=unconfined），否则跳过。
func TestContainedSandboxLinuxEnforcement(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("仅 Linux")
	}
	if _, err := exec.LookPath("bwrap"); err != nil {
		t.Skip("bwrap 不可用")
	}
	workdir := t.TempDir()
	_, probePrefix, err := containedSandboxCommandFor("linux", "network-off", workdir)
	if err != nil {
		t.Skipf("bwrap 不可用：%v", err)
	}
	if err := exec.Command(probePrefix[0], append(probePrefix[1:], "/bin/true")...).Run(); err != nil {
		t.Skipf("用户命名空间不可用：%v", err)
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("需要 python3 做连接探测")
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port

	// 不能硬写 /root：GitHub runner 以非 root 用户运行，/root 本来就不可写，
	// 会把“沙箱是否放行家目录”误判成失败。用当前用户 HOME 下的探针。
	home := os.Getenv("HOME")
	if home == "" {
		t.Skip("HOME 未设置，无法探测家目录写入")
	}
	homeProbe := filepath.Join(home, fmt.Sprintf("nemesis-sbx-probe-%d", os.Getpid()))
	_ = os.Remove(homeProbe)
	defer os.Remove(homeProbe)
	script := fmt.Sprintf(`
echo x > %s 2>/dev/null; echo home:$?
echo x > %s/probe 2>/dev/null; echo work:$?
%s -c "import socket,sys; s=socket.socket(); s.settimeout(1); sys.exit(0 if s.connect_ex(('127.0.0.1',%d))==0 else 3)"; echo net:$?
`, shellQuote(homeProbe), shellQuote(workdir), shellQuote(python), port)

	run := func(policy string) (string, error) {
		_, prefix, err := containedSandboxCommandFor("linux", policy, workdir)
		if err != nil {
			return "", err
		}
		args := append(append([]string{}, prefix[1:]...), "/bin/sh", "-c", script)
		out, runErr := exec.Command(prefix[0], args...).CombinedOutput()
		return string(out), runErr
	}

	out, _ := run("read-only")
	if !strings.Contains(out, "home:1") && !strings.Contains(out, "home:2") {
		t.Fatalf("只读策略必须拦住家目录写入，实际输出：%s", out)
	}
	if !strings.Contains(out, "work:0") {
		t.Fatalf("只读策略应放行工作目录，实际输出：%s", out)
	}
	if !strings.Contains(out, "net:3") {
		t.Fatalf("只读策略必须断网，实际输出：%s", out)
	}

	out, _ = run("network-off")
	if !strings.Contains(out, "home:0") {
		t.Fatalf("network-off 应保留可写根目录，实际输出：%s", out)
	}
	if !strings.Contains(out, "net:3") {
		t.Fatalf("network-off 必须断网，实际输出：%s", out)
	}
}
