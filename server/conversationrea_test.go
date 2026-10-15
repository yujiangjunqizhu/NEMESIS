package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/yujiangjunqizhu/nemesis/db"
)

// REA 有两种成功形状：完整证据信封（observe_native_calls → normalized_result）和
// 裸的 {"result": …}（open_binary）。只认其中一种，另一半就会在面板上凭空消失。
func TestREAToolResultShapes(t *testing.T) {
	envelope := `{"evidence_id":"ev_1","operation":"observe_native_calls",
		"normalized_result":{"events":[{"sequence":0,"registers":[{"name":"x0","value":"0x1"}]}]}}`
	normalized, bare, _, _ := reaToolResult(envelope)
	if len(normalized) == 0 || len(bare) != 0 {
		t.Fatalf("证据信封应从 normalized_result 取，得到 normalized=%s bare=%s", normalized, bare)
	}

	direct := `{"result":{"path":"/tmp/x","format":"mach-o"}}`
	normalized, bare, _, _ = reaToolResult(direct)
	if len(normalized) != 0 || len(bare) == 0 {
		t.Fatalf("裸结果应从 result 取，得到 normalized=%s bare=%s", normalized, bare)
	}

	refusal := `{"code":"provider_unavailable","message":"引擎没装"}`
	normalized, bare, code, message := reaToolResult(refusal)
	if len(normalized) != 0 || len(bare) != 0 {
		t.Fatalf("结构化拒绝不该被当成结果：normalized=%s bare=%s", normalized, bare)
	}
	if code != "provider_unavailable" || message != "引擎没装" {
		t.Errorf("拒绝原因要原样带出：code=%q message=%q", code, message)
	}

	// 非 JSON（工具被截断、或返回了纯文本说明）不能 panic。
	if n, b, _, _ := reaToolResult("not json at all"); len(n) != 0 || len(b) != 0 {
		t.Errorf("非 JSON 应返回空，得到 normalized=%s bare=%s", n, b)
	}
}

// REA 的工具是技能门控的：智能体不直接调 mcp__rea__*，而是经 ExecuteExtraTool
// 转一手，真实工具名在入参的 tool_name 里。这条包装是第一次真跑才暴露的——只按
// 'mcp__rea__%' 过滤会一条都拿不到，面板永远是空的。
func TestResolveToolName(t *testing.T) {
	name, args, wrapped := resolveToolName("ExecuteExtraTool",
		`{"params":{"path":"/samples/acme"},"tool_name":"mcp__rea__open_binary"}`)
	if name != "open_binary" {
		t.Errorf("应解出裸工具名，得到 %q", name)
	}
	if !strings.Contains(args, "/samples/acme") {
		t.Errorf("应保留真实入参（而不是包装器的），得到 %q", args)
	}
	// 包装标记是"这是 REA 工具"的可靠信号：技能门控的工具只能经它调用。
	if !wrapped {
		t.Error("经 ExecuteExtraTool 的调用应标成 wrapped")
	}

	// 直接调用（工具已被全局放行时）走另一条路。
	name, _, wrapped = resolveToolName("mcp__rea__list_strings", `{"x":1}`)
	if name != "list_strings" {
		t.Errorf("直调应原样取后缀名，得到 %q", name)
	}
	if !wrapped {
		t.Error("带 mcp__rea__ 前缀的直调也应算 REA")
	}

	// 平台自己的工具不该因为"不在名单里"就被当成 REA —— 排除法会漏（实测漏了
	// TaskOutput 与 insert_assets）。
	for _, plat := range []string{"TaskOutput", "insert_assets", "Bash", "Skill"} {
		if _, _, w := resolveToolName(plat, `{}`); w {
			t.Errorf("%s 是平台工具，不该标成 REA", plat)
		}
		if isREATool(plat) {
			t.Errorf("%s 是平台工具，isREATool 不该为真", plat)
		}
	}

	// 包装器入参坏了也不能让整条时间线挂掉。
	if name, _, w := resolveToolName("ExecuteExtraTool", "not json"); name != "ExecuteExtraTool" || w {
		t.Errorf("坏入参应退回原名且不标 REA，得到 %q wrapped=%v", name, w)
	}

	// 没有 params 时给一个空对象，别把 "null" 当 JSON 传下去。
	if _, args, _ := resolveToolName("ExecuteExtraTool", `{"tool_name":"mcp__rea__close_binary"}`); args != "{}" {
		t.Errorf("缺 params 应给 {}，得到 %q", args)
	}
}

// 非 REA 的工具不该混进面板：技能解锁和 Bash 是旁支，不是逆向工作本身。
func TestIsREATool(t *testing.T) {
	for _, tc := range []struct {
		name string
		want bool
	}{
		{"open_binary", true},
		{"observe_native_calls", true},
		{"Skill", false},
		{"Bash", false},
		{"ExecuteExtraTool", false}, // 没解开包装的，不该当工具名
		{"", false},
	} {
		if got := isREATool(tc.name); got != tc.want {
			t.Errorf("isREATool(%q)=%v，期望 %v", tc.name, got, tc.want)
		}
	}
}

func TestConversationREAPanel(t *testing.T) {
	s, _ := newRetestServer(t)

	artifact, err := s.m.pg.UpsertArtifact(&db.Artifact{
		Name: "panel-fixture", Path: "/tmp/panel-fixture", SHA256: "aa11bb22cc33dd44", SizeBytes: 1234,
	})
	if err != nil {
		t.Fatal(err)
	}
	conv, err := s.m.pg.CreateConversation("reverse", "面板测试", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.SetConversationArtifact(conv.ID, &artifact.ID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(`DELETE FROM conversations WHERE id=$1`, conv.ID)
		_, _ = s.m.pg.Exec(`DELETE FROM artifacts WHERE id=$1`, artifact.ID)
	})

	observe := `{"evidence_id":"ev_1","operation":"observe_native_calls","normalized_result":
		{"debugger":{"version":"lldb-2103.0.34.103"},"process":{"pid":42,"outcome":"duration-elapsed"},
		 "breakpoints":[{"index":0,"request":{"kind":"function","name":"open"},"location_count":8}],
		 "events":[{"sequence":0,"elapsed_ms":12,"thread_id":7,"breakpoint_index":0,"symbol":"open",
		   "load_address":"0x18f2b3c40","registers":[{"name":"x0","value":"0x100621ab0"}],
		   "backtrace":[{"symbol":"_resolve_and_stat_path","load_address":"0x18f2b3d10"}]}]}}`
	// 用 append 拿到的真实 id 当 tool_use_id，配对不靠相邻。
	appendActivity := func(a db.Activity) int64 {
		t.Helper()
		id, err := s.m.pg.AppendConvActivity(conv.ID, a)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	appendActivity(db.Activity{Kind: "tool_use", Tool: "ExecuteExtraTool", ToolUseID: "u1",
		Summary: "ExecuteExtraTool", Detail: `{"params":{"path":"/tmp/panel-fixture"},"tool_name":"mcp__rea__open_binary"}`})
	appendActivity(db.Activity{Kind: "tool_result", Tool: "ExecuteExtraTool", ToolUseID: "u1",
		Detail: `{"result":{"path":"/tmp/panel-fixture","format":"mach-o"}}`})
	appendActivity(db.Activity{Kind: "tool_use", Tool: "ExecuteExtraTool", ToolUseID: "u2",
		Summary: "ExecuteExtraTool", Detail: `{"params":{"breakpoints":[{"kind":"function","name":"open"}]},"tool_name":"mcp__rea__observe_native_calls"}`})
	appendActivity(db.Activity{Kind: "tool_result", Tool: "ExecuteExtraTool", ToolUseID: "u2",
		Detail: observe})
	// 失败的观察：原因必须回到面板，而不是变成一片空白。
	appendActivity(db.Activity{Kind: "tool_use", Tool: "ExecuteExtraTool", ToolUseID: "u3",
		Summary: "ExecuteExtraTool", Detail: `{"params":{},"tool_name":"mcp__rea__observe_native_calls"}`})
	appendActivity(db.Activity{Kind: "tool_result", Tool: "ExecuteExtraTool", ToolUseID: "u3",
		IsError: true, Detail: `{"code":"unsupported_target","message":"不是 Mach-O"}`})
	// 技能解锁与 Bash 是旁支，但它们也是"智能体做过的事"，要留在时间线里并标成非 REA。
	appendActivity(db.Activity{Kind: "tool_use", Tool: "Skill", ToolUseID: "u8",
		Detail: `{"name":"reverse-engineer-anything"}`})
	appendActivity(db.Activity{Kind: "tool_result", Tool: "Skill", ToolUseID: "u8",
		Detail: `Skill "reverse-engineer-anything" loaded.`})
	appendActivity(db.Activity{Kind: "tool_use", Tool: "Bash", ToolUseID: "u9",
		Detail: `{"command":"ls"}`})
	appendActivity(db.Activity{Kind: "tool_result", Tool: "Bash", ToolUseID: "u9", Detail: `a b c`})

	w := retestRequest(s.pgConversationREA, http.MethodGet, conv.ID, "")
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body)
	}
	var panel reaPanel
	if err := json.Unmarshal(w.Body.Bytes(), &panel); err != nil {
		t.Fatal(err)
	}

	if panel.ArtifactID == nil || *panel.ArtifactID != artifact.ID {
		t.Errorf("面板要带回绑定的产物 id，得到 %v", panel.ArtifactID)
	}
	if len(panel.Timeline) != 5 {
		t.Fatalf("时间线应含全部 5 次工具调用（3 REA + Skill + Bash），得到 %d：%+v", len(panel.Timeline), panel.Timeline)
	}
	// 面板要展示"智能体实际做了什么"，所以非 REA 的工具也留着，但必须标出来——
	// 只显示 REA 会让面板像没干活（实测：186MB 的 NSIS 样本，REA 因超限拒绝，
	// 真正解出块链的是 25 次 Bash）。
	var reaCount, otherCount int
	for _, e := range panel.Timeline {
		if e.Name == extraToolWrapper {
			t.Errorf("未解包装的工具名不该出现在时间线里：%+v", e)
		}
		if e.IsREA {
			reaCount++
		} else {
			otherCount++
		}
		if !e.HasResult {
			t.Errorf("每条调用都应配到结果：%+v", e)
		}
	}
	if reaCount != 3 {
		t.Errorf("应标出 3 条 REA 调用，得到 %d", reaCount)
	}
	if otherCount != 2 {
		t.Errorf("应标出 2 条非 REA 调用（Skill/Bash），得到 %d", otherCount)
	}
	for _, e := range panel.Timeline {
		if (e.Name == "Skill" || e.Name == "Bash") && e.IsREA {
			t.Errorf("%s 不该被标成 REA 调用：%+v", e.Name, e)
		}
	}
	if panel.Timeline[1].Name != "observe_native_calls" || panel.Timeline[1].IsError {
		t.Errorf("第 2 条应是成功的 observe：%+v", panel.Timeline[1])
	}
	if !panel.Timeline[2].IsError {
		t.Errorf("第 3 条应标为失败：%+v", panel.Timeline[2])
	}

	if len(panel.Observe) != 2 {
		t.Fatalf("应有 2 次观察（一成一败），得到 %d", len(panel.Observe))
	}
	// 正序：先成功的那次。
	ok := panel.Observe[0]
	if len(ok.Normalized) == 0 {
		t.Fatalf("成功的观察应带 normalized：%+v", ok)
	}
	var norm struct {
		Events []struct {
			Symbol    string                         `json:"symbol"`
			Registers []struct{ Name, Value string } `json:"registers"`
			Backtrace []struct {
				Symbol string `json:"symbol"`
			} `json:"backtrace"`
		} `json:"events"`
	}
	if err := json.Unmarshal(ok.Normalized, &norm); err != nil {
		t.Fatal(err)
	}
	if len(norm.Events) != 1 || norm.Events[0].Symbol != "open" {
		t.Fatalf("事件没解析出来：%s", ok.Normalized)
	}
	if len(norm.Events[0].Registers) != 1 || norm.Events[0].Registers[0].Name != "x0" {
		t.Errorf("寄存器没解析出来：%+v", norm.Events[0].Registers)
	}
	if len(norm.Events[0].Backtrace) != 1 || norm.Events[0].Backtrace[0].Symbol != "_resolve_and_stat_path" {
		t.Errorf("调用栈没解析出来：%+v", norm.Events[0].Backtrace)
	}
	if failed := panel.Observe[1]; failed.Error == "" {
		t.Errorf("失败的观察要带回原因：%+v", failed)
	}
}

// 没绑定产物的会话不该报错，只是面板不知道指向谁。
func TestConversationREAWithoutArtifact(t *testing.T) {
	s, _ := newRetestServer(t)
	conv, err := s.m.pg.CreateConversation("reverse", "无产物", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM conversations WHERE id=$1`, conv.ID) })

	w := retestRequest(s.pgConversationREA, http.MethodGet, conv.ID, "")
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body)
	}
	var panel reaPanel
	if err := json.Unmarshal(w.Body.Bytes(), &panel); err != nil {
		t.Fatal(err)
	}
	if panel.ArtifactID != nil {
		t.Errorf("未绑定时不该有 artifact_id：%v", panel.ArtifactID)
	}
	if len(panel.Timeline) != 0 || len(panel.Observe) != 0 {
		t.Errorf("空会话应给空面板：%+v", panel)
	}
}

// 产物身份要真的进到消息里，否则智能体不知道分析谁。
func TestComposeArtifactMessage(t *testing.T) {
	if got := composeArtifactMessage("看它的签名", nil); got != "看它的签名" {
		t.Errorf("无产物时应原样返回，得到 %q", got)
	}
	msg := composeArtifactMessage("看它的签名", &db.Artifact{
		Name: "acme", Path: "/samples/acme", SHA256: "deadbeef", SizeBytes: 2048,
		Format: "mach-o", Architecture: "arm64",
	})
	for _, want := range []string{"/samples/acme", "deadbeef", "acme", "看它的签名"} {
		if !strings.Contains(msg, want) {
			t.Errorf("消息里缺少 %q：\n%s", want, msg)
		}
	}
	// 用户的话要在产物清单之后，而不是被截断掉。
	if strings.Index(msg, "看它的签名") < strings.Index(msg, "sha256") {
		t.Errorf("用户消息应在产物信息之后：\n%s", msg)
	}
}
