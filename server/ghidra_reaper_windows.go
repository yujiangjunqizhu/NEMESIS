//go:build windows

package server

// Windows 上没有等价的回收手段，只为保持跨平台可编译。
// 见 ghidra_reaper_unix.go 里对"为什么需要回收"的说明——这里是明确不做，不是已经处理好了。
func reapOrphanedAnalysisEngines() {}