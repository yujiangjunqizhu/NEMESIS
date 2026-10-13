package db

import (
	"regexp"
	"strings"
	"testing"
)

// REA 的 ~191 个工具没有 tools 表行，绕过按 agent 的启停，只受「命令拦截」规则约束。
// 因此这些规则一旦静默失效（正则不再命中，或误伤只读工具），是没有可见症状的：
// 前者等于把闸门悄悄打开，后者等于把逆向变成"191 次点头"从而被绕过。这里把两类
// 行为都钉住。
func TestREInterceptRulesGateLiveActionsOnly(t *testing.T) {
	rules := reInterceptRules()
	if len(rules) == 0 {
		t.Fatal("没有定义任何 RE 拦截规则")
	}
	compiled := make([]*regexp.Regexp, 0, len(rules))
	for _, r := range rules {
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			t.Fatalf("规则 %q 的正则编译失败: %v", r.Name, err)
		}
		if r.Message == "" {
			t.Errorf("规则 %q 缺少给用户看的 message", r.Name)
		}
		compiled = append(compiled, re)
	}
	gated := func(name string) bool {
		for _, re := range compiled {
			if re.MatchString(name) {
				return true
			}
		}
		return false
	}

	// 执行目标 / 抓运行时 / 读真实设备 / 落盘写入 —— 必须命中。远程执行器
	// （rea_win / rea_android …）上同名工具同样要被覆盖，否则新挂的执行器会成为后门。
	hit := []string{
		"mcp__rea__start_frida_session",
		"mcp__rea__resume_frida_session",
		"mcp__rea__load_frida_script",
		"mcp__rea__capture_process_scenario",
		"mcp__rea__capture_browser_scenario",
		"mcp__rea__capture_electron_scenario",
		"mcp__rea__capture_native_ui_scenario",
		"mcp__rea__observe_web_execution",
		"mcp__rea__observe_javascript_runtime",
		"mcp__rea__inspect_adb_device",
		"mcp__rea__pull_adb_package",
		"mcp__rea__pull_adb_file",
		"mcp__rea__capture_adb_screen",
		"mcp__rea__read_adb_logcat",
		"mcp__rea__extract_firmware",
		"mcp__rea__export_evidence_bundle",
		"mcp__rea__export_web_scripts",
		"mcp__rea_win__start_frida_session",
		"mcp__rea_win__capture_process_scenario",
		"mcp__rea_android__pull_adb_package",
		"mcp__rea_android__export_evidence_bundle",
	}
	for _, name := range hit {
		if !gated(name) {
			t.Errorf("应被拦截却放行: %s", name)
		}
	}

	// 只读分析（inspect_* / list_* / trace_* / 会话打开与关闭）不该拦住 —— 否则 191 个
	// 工具全变审批，逆向没法用，用户只能整体关掉闸门。
	miss := []string{
		"mcp__rea__inspect_binary_layout",
		"mcp__rea__inspect_artifact",
		"mcp__rea__open_binary",
		"mcp__rea__binary_session",
		"mcp__rea__list_adb_devices",
		"mcp__rea__trace_feature",
		"mcp__rea__decompile_jeb_item",
		"mcp__rea__close_frida_session",
		"mcp__rea__capture_web_screenshot",
		"mcp__browser__navigate",
	}
	for _, name := range miss {
		if gated(name) {
			t.Errorf("误拦只读/无关工具: %s", name)
		}
	}
}

// 规则必须锚定在 mcp__rea 前缀上：否则会波及名字里恰好含相同工具名的其它 MCP server。
func TestREInterceptRulesAnchoredToREANamespace(t *testing.T) {
	for _, r := range reInterceptRules() {
		if !strings.HasPrefix(r.Pattern, "^mcp__rea") {
			t.Errorf("规则 %q 未以 ^mcp__rea 锚定，可能误伤其它 MCP server: %s", r.Name, r.Pattern)
		}
	}
}
