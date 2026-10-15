package server

import (
	"encoding/json"
	"net/http"
	"strings"
)

// =====================================================================
// 对话式逆向：把智能体的 REA 调用摊成面板数据
// =====================================================================
//
// 右侧面板展示的是**智能体实际做了什么**，而不是另跑一套探测——所以数据源是这条
// 会话自己的 conversation_activities：tool_use 行存调用的入参，tool_result 行存
// 输出（agent/capture.go:101,111）。
//
// 结构/符号/反汇编不在这里返回：那是产物的属性而不是某次对话的产物，已有
// /api/reverse/artifacts/{id}/listing 在登记时就解析好了，面板直接用它。

const (
	// reaToolPrefix 是智能体侧看到的 REA 工具全名（mcp__<server>__<tool>）。
	reaToolPrefix = "mcp__rea__"
	// extraToolWrapper 是技能门控引入的一层包装：REA 工具在解锁前是不可见的，
	// 智能体要经这个工具转手调用，真实工具名在入参的 tool_name 字段里。
	// 实测（第一次真跑）工具行的 tool 列就是它，而不是 mcp__rea__*。
	extraToolWrapper = "ExecuteExtraTool"
	// observeRunsReturned 限制回传的观察次数：单次 observe 可能带上万个事件，
	// 面板只需要最近几次，全量回传会把响应撑爆。
	observeRunsReturned = 5
)

// resolveToolName returns the REA tool actually invoked, plus the arguments that
// were passed to it. For the wrapper that means unwrapping {tool_name, params};
// for a direct call it is the tool name itself.
func resolveToolName(tool, detail string) (name string, args string) {
	short := strings.TrimPrefix(tool, reaToolPrefix)
	if short != extraToolWrapper {
		return short, detail
	}
	var call struct {
		ToolName string          `json:"tool_name"`
		Params   json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal([]byte(detail), &call); err != nil || call.ToolName == "" {
		return short, detail
	}
	params := string(call.Params)
	if params == "" {
		params = "{}"
	}
	return strings.TrimPrefix(call.ToolName, reaToolPrefix), params
}

// isREATool reports whether a (possibly unwrapped) tool is one of REA's. Used to
// LABEL timeline rows, not to filter them — the panel should show the agent's real
// work either way.
func isREATool(name string) bool {
	if name == "" || name == extraToolWrapper || name == "Skill" {
		return false
	}
	// 常见的内置工具不是 REA 的；其余按"不在内置名单里"当成 REA 的（REA 的工具名
	// 没有统一前缀能识别——包装器把前缀吃掉了）。
	switch name {
	case "Bash", "Read", "Write", "Edit", "MultiEdit", "LS", "Glob", "Grep",
		"TodoWrite", "SearchExtraTools", "ExecuteExtraTool", "WebFetch", "web_search":
		return false
	}
	return true
}

type reaTimelineEntry struct {
	Seq       int64  `json:"seq"`
	Tool      string `json:"tool"` // 全名，如 mcp__rea__observe_native_calls
	Name      string `json:"name"` // 裸名，供面板过滤
	Summary   string `json:"summary,omitempty"`
	Args      string `json:"args,omitempty"`
	IsError   bool   `json:"is_error"`
	HasResult bool   `json:"has_result"`
	// IsREA 区分"走 REA 的逆向调用"和"智能体自己用别的工具干的活"。面板该展示
	// 智能体实际做了什么，所以非 REA 的也留着（一个 186MB 的 NSIS 样本，REA 的 PE
	// 工具因超限拒绝，真正解出块链的是 25 次 Bash——只显示 REA 会让面板像没干活）。
	IsREA     bool   `json:"is_rea"`
	CreatedAt string `json:"created_at,omitempty"`
}

type reaObserveRun struct {
	Seq int64 `json:"seq"`
	// Normalized 原样透传 REA 的 normalized_result，前端可直接套已有的
	// ObserveResult 类型渲染，不需要在两边各建模一次。
	Normalized json.RawMessage `json:"normalized,omitempty"`
	// Result 是那些不返回证据信封、只回 {"result": …} 的工具（如 open_binary）。
	Result json.RawMessage `json:"result,omitempty"`
	Error  string          `json:"error,omitempty"`
}

type reaPanel struct {
	ArtifactID *int64             `json:"artifact_id,omitempty"`
	Timeline   []reaTimelineEntry `json:"timeline"`
	Observe    []reaObserveRun    `json:"observe"`
}

// reaToolResult splits a REA tool output. REA has two success shapes: the full
// evidence envelope (observe_native_calls → normalized_result) and a bare
// {"result": …} (open_binary). Both are accepted rather than assuming one; a
// structured refusal carries code/message instead.
func reaToolResult(text string) (normalized, bare json.RawMessage, code, message string) {
	var env struct {
		NormalizedResult json.RawMessage `json:"normalized_result"`
		Result           json.RawMessage `json:"result"`
		Code             string          `json:"code"`
		Message          string          `json:"message"`
		Error            string          `json:"error"`
	}
	if err := json.Unmarshal([]byte(text), &env); err != nil {
		return nil, nil, "", ""
	}
	if env.Message == "" {
		env.Message = env.Error
	}
	return env.NormalizedResult, env.Result, env.Code, env.Message
}

// pgConversationREA serves the live panel: REA tool calls made in this conversation,
// paired with their results, plus the observe runs already parsed out.
func (s *Server) pgConversationREA(w http.ResponseWriter, r *http.Request) {
	pg, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	acts, err := pg.ConvToolActivities(c.ID, 0)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	panel := reaPanel{ArtifactID: c.ArtifactID, Timeline: []reaTimelineEntry{}, Observe: []reaObserveRun{}}
	// tool_use_id → 在 Timeline 中的下标。REA 的调用与结果成对出现且 use 在前，
	// 但仍用 map 配对而不是靠相邻，免得中间插进一条别的记录就错位。
	byUseID := map[string]int{}
	// acts 按 id 升序，所以这里也是升序；最后再截取"最近几次"。
	var observeRuns []reaObserveRun

	for _, a := range acts {
		switch a.Kind {
		case "tool_use":
			name, args := resolveToolName(a.Tool, a.Detail)
			byUseID[a.ToolUseID] = len(panel.Timeline)
			panel.Timeline = append(panel.Timeline, reaTimelineEntry{
				Seq: a.ID, Tool: a.Tool, Name: name, Summary: a.Summary, Args: args,
				IsREA: isREATool(name), CreatedAt: a.CreatedAt.Format("15:04:05"),
			})
		case "tool_result":
			idx, seen := byUseID[a.ToolUseID]
			if !seen {
				// 结果没有配对的调用（历史被截断，或那条调用不是 REA 的）：
				// 跳过而不是硬塞，否则时间线里会冒出无来源的行。
				continue
			}
			panel.Timeline[idx].IsError = a.IsError
			panel.Timeline[idx].HasResult = true

			// 结果行的 tool 列也是包装器名，真实工具名只能取自配对上的那条调用。
			if panel.Timeline[idx].Name != "observe_native_calls" {
				continue
			}
			run := reaObserveRun{Seq: panel.Timeline[idx].Seq}
			normalized, bare, code, message := reaToolResult(a.Detail)
			switch {
			case len(normalized) > 0:
				run.Normalized = normalized
			case len(bare) > 0:
				run.Result = bare
			default:
				// 没跑成也要把原因带回来：断点解析不到、样本没执行到、引擎缺失
				// 都是有用的结论，不能在面板上变成一片空白。
				run.Error = firstNonEmpty(message, code, a.Summary)
			}
			observeRuns = append(observeRuns, run)
		}
	}

	// 只回传最近几次：单次 observe 可能带上万个事件，全量回传会把响应撑爆。
	if len(observeRuns) > observeRunsReturned {
		observeRuns = observeRuns[len(observeRuns)-observeRunsReturned:]
	}
	panel.Observe = append(panel.Observe, observeRuns...)
	writeJSON(w, 200, panel)
}
