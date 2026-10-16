//go:build !windows

package server

import (
	"log"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
)

// reapOrphanedAnalysisEngines 回收"被领养"的分析引擎进程。
//
// 为什么需要：REA 的 MCP 会话是一个 node 进程，它把分析引擎（Ghidra）拉成**孙进程**。
// 关会话时用到的外部库只做 `cmd.Process.Kill()` + `Wait()`——只杀直接子进程，孙进程
// 不被杀，被 launchd 领养后继续占着内存和 rea-ghidra-* 临时项目目录。实测：同一个
// .node 文件上累积了 4 个跑了 1 天 6 小时的 AnalyzeHeadless，每个都拽着一个项目目录。
//
// 库里没有注入进程组的入口（exec.Command，无 ctx、无 SysProcAttr），所以只能事后回收。
// CLI 那条路已经用 isolateProcessGroup 从源头堵住了，这里是给 MCP 会话那条路兜底。
//
// **三个条件同时满足才动手**，缺一不可：① 进程名是 AnalyzeHeadless；② 父进程已是 1
// （被领养 = 原来的 REA 会话确实没了，正常在跑的分析不会被误杀）；③ 命令行里出现本
// 仓库 rea 目录的路径。这样就只碰我们自己拉起来的那些。
func reapOrphanedAnalysisEngines() {
	reaRoot := reaRootDir()
	if reaRoot == "" {
		return
	}
	out, err := exec.Command("ps", "-Ao", "pid=,ppid=,command=").Output()
	if err != nil {
		return // 拿不到进程表就算了，这只是清理，不该影响任何功能
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 3 {
			continue
		}
		pid, err1 := strconv.Atoi(fields[0])
		ppid, err2 := strconv.Atoi(fields[1])
		if err1 != nil || err2 != nil {
			continue
		}
		cmdline := strings.Join(fields[2:], " ")
		if ppid != 1 || !strings.Contains(cmdline, "AnalyzeHeadless") || !strings.Contains(cmdline, reaRoot) {
			continue
		}
		if err := syscall.Kill(pid, syscall.SIGKILL); err == nil {
			log.Printf("[rea] 回收孤儿分析进程 pid=%d（原会话已退出，它还在占着内存与临时项目目录）", pid)
		}
	}
}