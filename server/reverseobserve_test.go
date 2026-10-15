package server

import (
	"encoding/json"
	"testing"
)

// REA 用 strictObject 校验输入，并且把 working_directory 当路径——空字符串不是
// 路径，会被判成 invalid_request。这个坑现场踩过一次：结构体没加 omitempty 就
// 会吐一个 ""，接口上表现为"输入非法"，跟断点内容毫无关系，很难查。
func TestObserveCLIInputOmitsEmptyPathFields(t *testing.T) {
	raw, err := observeCLIInput(&observeRequest{
		Breakpoints: []observeBreakpoint{{Kind: "function", Name: "open"}},
	})
	if err != nil {
		t.Fatalf("序列化失败：%v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("输出不是 JSON：%v", err)
	}
	if _, present := got["working_directory"]; present {
		t.Errorf("working_directory 不该出现（空值会被 REA 判成非法路径）：%s", raw)
	}
	// arguments / environment 相反：REA 的 default({}) 不是省略，而是必须给出对象。
	if _, ok := got["arguments"]; !ok {
		t.Errorf("arguments 必须存在（空数组）：%s", raw)
	}
	if _, ok := got["environment"]; !ok {
		t.Errorf("environment 必须存在（空对象）：%s", raw)
	}
}

// 边界值必须被夹到 REA 声明的区间内，否则又是一个 invalid_request。
func TestObserveCLIInputClampsBounds(t *testing.T) {
	huge := 999999
	zero := 0
	raw, err := observeCLIInput(&observeRequest{
		Breakpoints:       []observeBreakpoint{{Kind: "function", Name: "main"}},
		DurationMS:        &huge,
		MaxEvents:         &huge,
		ArgumentRegisters: &huge,
		BacktraceFrames:   &huge,
		WorkingDirectory:  "   ",
	})
	if err != nil {
		t.Fatalf("序列化失败：%v", err)
	}
	var got observeRequest
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("回读失败：%v", err)
	}
	if got.DurationMS == nil || *got.DurationMS != observeMaxDurationMS {
		t.Errorf("duration_ms 未夹到上限：%v", got.DurationMS)
	}
	if got.MaxEvents == nil || *got.MaxEvents != observeMaxEventsLimit {
		t.Errorf("max_events 未夹到上限：%v", got.MaxEvents)
	}
	if got.ArgumentRegisters == nil || *got.ArgumentRegisters != observeMaxArgRegs {
		t.Errorf("argument_registers 未夹到上限：%v", got.ArgumentRegisters)
	}
	if got.BacktraceFrames == nil || *got.BacktraceFrames != observeMaxBacktrace {
		t.Errorf("backtrace_frames 未夹到上限：%v", got.BacktraceFrames)
	}

	// 显式传 0 表示"一个都别记"，不能被当成"未指定"而回落到默认值。
	raw, _ = observeCLIInput(&observeRequest{
		Breakpoints:       []observeBreakpoint{{Kind: "function", Name: "main"}},
		ArgumentRegisters: &zero,
	})
	got = observeRequest{}
	_ = json.Unmarshal(raw, &got)
	if got.ArgumentRegisters == nil || *got.ArgumentRegisters != 0 {
		t.Errorf("显式 0 应保持 0，得到 %v", got.ArgumentRegisters)
	}
}

// 目标选择器带 class 时，line 级字段不能混进来：REA 按 kind 分支校验。
func TestObserveBreakpointKindsStayDisjoint(t *testing.T) {
	raw, err := observeCLIInput(&observeRequest{
		Breakpoints: []observeBreakpoint{
			{Kind: "objc-method", Selector: "dataTaskWithRequest:completionHandler:", ClassName: "NSURLSession", MethodType: "instance"},
		},
	})
	if err != nil {
		t.Fatalf("序列化失败：%v", err)
	}
	var got struct {
		Breakpoints []map[string]any `json:"breakpoints"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("回读失败：%v", err)
	}
	if len(got.Breakpoints) != 1 {
		t.Fatalf("期望 1 个断点，得到 %d", len(got.Breakpoints))
	}
	bp := got.Breakpoints[0]
	if _, present := bp["name"]; present {
		t.Errorf("objc-method 断点不该带 name：%v", bp)
	}
	if bp["method_type"] != "instance" {
		t.Errorf("method_type 丢失：%v", bp)
	}
}
