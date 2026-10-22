package server

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
)

// 连续无写回的工具调用要被提醒收口——实测一条意图可以在同一个断点上反复试错上百轮。
func TestSteerHooksStallNudgeFiresAndResetsOnWrite(t *testing.T) {
	var stall atomic.Int64
	h := steerHooks{stall: &stall, stallLimit: 3, drain: func() (string, bool) { return "", false }}

	for i := 0; i < 2; i++ {
		if blocked, _, _ := h.PreToolUse(context.Background(), "Bash", nil); blocked {
			t.Fatalf("第 %d 次不该拦", i+1)
		}
	}
	blocked, msg, _ := h.PreToolUse(context.Background(), "Bash", nil)
	if !blocked || !strings.Contains(msg, "进度提醒") {
		t.Fatalf("第 3 次应拦下并注入提醒，实际 blocked=%v msg=%q", blocked, msg)
	}
	if got := stall.Load(); got != 0 {
		t.Fatalf("提醒后计数应清零，实际 %d", got)
	}

	// 成功的写回清零。
	stall.Store(2)
	h.PostToolUse(context.Background(), "report_finding", nil, nil, false)
	if got := stall.Load(); got != 0 {
		t.Fatalf("成功写回应清零，实际 %d", got)
	}

	// 失败的写回不算推进。
	stall.Store(2)
	h.PostToolUse(context.Background(), "report_finding", nil, nil, true)
	if got := stall.Load(); got != 2 {
		t.Fatalf("失败的写回不该清零，实际 %d", got)
	}
}

// 阈值关闭（0）时完全不介入，避免把这条软提醒变成不可关闭的行为。
func TestSteerHooksStallNudgeDisabled(t *testing.T) {
	var stall atomic.Int64
	h := steerHooks{stall: &stall, stallLimit: 0, drain: func() (string, bool) { return "", false }}
	for i := 0; i < 20; i++ {
		if blocked, _, _ := h.PreToolUse(context.Background(), "Bash", nil); blocked {
			t.Fatalf("stallLimit=0 时不该拦")
		}
	}
}