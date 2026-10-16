//go:build windows

package server

import "os/exec"

// Windows 上不做进程组处理，只为保持跨平台可编译。
//
// Windows 没有 POSIX 进程组，要做等价的事得用 Job Object（Go 标准库不直接提供）。
// 本平台的动态分析目标是 Linux/macOS 样本，而 Node 侧的分析引擎（Ghidra 等）在 Windows
// 上同样受 REA 自己管理，所以这里先留空——**不是"已经处理好了"**，是明确不做。
func isolateProcessGroup(_ *exec.Cmd) {}