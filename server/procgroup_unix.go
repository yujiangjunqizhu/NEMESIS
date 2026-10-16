//go:build !windows

package server

import (
	"os/exec"
	"syscall"
	"time"
)

// isolateProcessGroup 让子进程自成进程组，并在取消/超时时**整组**杀掉。
//
// 为什么必须这么做：REA 会把自己的分析引擎拉成**孙进程**（node → java Ghidra）。
// Go 的 exec.CommandContext 在 ctx 结束时只杀直接子进程，孙进程会被 init/launchd 领养，
// 变成继续占着 CPU、内存和临时项目目录的孤儿。实测：同一个 .node 文件累积了 4 个跑了
// 一天多的 Ghidra，每个都拽着一个 rea-ghidra-* 临时项目目录；它们还在和新的分析抢 CPU。
//
// Setpgid 让子进程成为组长，于是 -pid 就能一次杀光整组；只杀直接子进程治不了这个病。
func isolateProcessGroup(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		// 负 pid = 整个进程组。失败再退回单杀子进程，至少不留下直接子进程。
		if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil {
			return cmd.Process.Kill()
		}
		return nil
	}
	// 取消后给管道一点收尾时间：没有它，孙进程可能还握着 stdout，Wait 会一直挂着。
	cmd.WaitDelay = 5 * time.Second
}