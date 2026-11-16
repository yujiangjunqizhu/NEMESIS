package db

import (
	"bufio"
	"os"
	"regexp"
	"strings"
	"testing"
)

// REA 的工具没有 tools 表行，绕过按 agent 的启停，只受「命令拦截」规则约束。
// 因此这些规则一旦静默失效（正则不再命中，或误伤只读工具），是没有可见症状的：
// 前者等于把闸门悄悄打开，后者等于把逆向变成"255 次点头"从而被绕过。这里把两类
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

	// 执行/附加目标、抓运行时、读真实设备、落盘写入 —— 必须命中。远程执行器
	// （rea_win / rea_android …）上同名工具同样要被覆盖，否则新挂的执行器会成为后门。
	hit := []string{
		// Frida 系
		"mcp__rea__start_frida_session",
		"mcp__rea__resume_frida_session",
		"mcp__rea__load_frida_script",
		// 调试器系（上游新增，正是靠族规则才没漏）
		"mcp__rea__start_gdb_session",
		"mcp__rea__gdb_console",
		"mcp__rea__start_rizin_debug_session",
		"mcp__rea__rizin_debug_command",
		"mcp__rea__execute_rizin_command",
		"mcp__rea__cutter_command",
		// 设备写入/安装
		"mcp__rea__install_adb_package",
		"mcp__rea__push_adb_file",
		"mcp__rea__start_adb_app",
		// 运行时抓取
		"mcp__rea__capture_process_scenario",
		"mcp__rea__capture_browser_scenario",
		"mcp__rea__capture_web_screenshot",
		"mcp__rea__observe_web_execution",
		"mcp__rea__observe_native_calls",
		// 读真实设备
		"mcp__rea__inspect_adb_device",
		"mcp__rea__pull_adb_package",
		"mcp__rea__read_adb_logcat",
		// 落盘写入
		"mcp__rea__extract_artifact",
		"mcp__rea__extract_firmware",
		"mcp__rea__export_evidence_bundle",
		// 构建机执行/抓取（6.9.0 新增）
		"mcp__rea__act_on_build_computer",
		"mcp__rea__start_build_computer",
		"mcp__rea__start_build_capture",
		"mcp__rea__stop_build_capture",
		// 远程执行器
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

	// 只读分析与收尾动作不该拦：读/枚举、以及 close_/unload_ 这类清理。
	miss := []string{
		"mcp__rea__inspect_binary_layout",
		"mcp__rea__inspect_artifact",
		"mcp__rea__open_binary",
		"mcp__rea__binary_session",
		"mcp__rea__list_adb_devices",
		"mcp__rea__list_cutter_sessions",
		"mcp__rea__trace_feature",
		"mcp__rea__decompile_jeb_item",
		"mcp__rea__search_bytes",
		"mcp__rea__close_frida_session",
		"mcp__rea__close_gdb_session",
		"mcp__rea__unload_frida_script",
		"mcp__browser__navigate",
	}
	for _, name := range miss {
		if gated(name) {
			t.Errorf("误拦只读/收尾工具: %s", name)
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

// dynamicFamily 描述"哪些工具算危险动作"——与 reInterceptRules 的族一致。
// 它作用在裸工具名上（去掉 mcp__rea__ 前缀）。
var dynamicFamily = regexp.MustCompile(
	`^(start|resume|load|install|push)_|^act_on_build_|^stop_build_|_(console|command)$|^(capture|observe|pull_adb|read_adb|extract|export)_|^inspect_adb_device$`)

// 这条测试是给"下次升级 rea"用的护栏。规则原本是枚举工具名的，结果上游当初 207 个工具里
// 有 14 个动态工具漏在闸门外（其中 start_adb_app / capture_web_screenshot /
// observe_native_* / extract_artifact 在旧版就已存在）。改成族规则后，这里用一份真实
// 工具清单快照反过来验证：凡属危险族的工具都必须被命中。升级 rea 时刷新 testdata
// 快照，这条测试就会把任何新的动态工具逼到闸门面前。
func TestREInterceptRulesCoverDynamicFamilies(t *testing.T) {
	f, err := os.Open("testdata/rea-mcp-tools.txt")
	if err != nil {
		t.Skipf("工具清单快照缺失，跳过: %v", err)
	}
	defer f.Close()

	compiled := []*regexp.Regexp{}
	for _, r := range reInterceptRules() {
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			t.Fatalf("规则 %q 编译失败: %v", r.Name, err)
		}
		compiled = append(compiled, re)
	}
	gated := func(full string) bool {
		for _, re := range compiled {
			if re.MatchString(full) {
				return true
			}
		}
		return false
	}

	total, dynamic := 0, 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		full := strings.TrimSpace(sc.Text())
		if full == "" || strings.HasPrefix(full, "#") {
			continue
		}
		total++
		bare := strings.TrimPrefix(full, "mcp__rea__")
		if !dynamicFamily.MatchString(bare) {
			continue
		}
		dynamic++
		if !gated(full) {
			t.Errorf("危险族的工具没有被任何规则覆盖: %s（升级 rea 后新增的动态工具请补进 reInterceptRules）", full)
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("读取快照失败: %v", err)
	}
	if total == 0 {
		t.Fatal("快照是空的")
	}
	t.Logf("快照 %d 个工具，其中属危险族 %d 个，全部已被闸门覆盖", total, dynamic)
}

// 技能门控下智能体不直接调 mcp__rea__*，而是经 ExecuteExtraTool 转手，真实工具名
// 在入参 JSON 里。只按 tool_name 设闸等于没设——实测让智能体"用 observe_native_calls
// 观察样本"，它真把样本跑起来了而一张审批卡都没弹。这条测试就是那次事故的护栏。
func TestWrappedREInterceptRulesGateDynamicFamilies(t *testing.T) {
	rules := reWrappedInterceptRules()
	if len(rules) == 0 {
		t.Fatal("没有定义任何包装调用规则")
	}
	compiled := make([]*regexp.Regexp, 0, len(rules))
	for _, r := range rules {
		if r.MatchTarget != "tool_input" {
			t.Errorf("包装规则 %q 的 MatchTarget 应为 tool_input，得到 %q", r.Name, r.MatchTarget)
		}
		if r.Message == "" {
			t.Errorf("包装规则 %q 缺少 message", r.Name)
		}
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			t.Fatalf("包装规则 %q 编译失败: %v", r.Name, err)
		}
		compiled = append(compiled, re)
	}
	// 用智能体实际的入参形状（含冒号后的空格）构造样本，而不是紧凑 JSON。
	wrapped := func(tool string) string {
		return `{"params": {"path": "/tmp/x"}, "tool_name": "` + tool + `"}`
	}
	gated := func(tool string) bool {
		subject := wrapped(tool)
		for _, re := range compiled {
			if re.MatchString(subject) {
				return true
			}
		}
		return false
	}

	for _, tool := range []string{
		"mcp__rea__observe_native_calls",
		"mcp__rea__start_gdb_session",
		"mcp__rea__gdb_console",
		"mcp__rea__capture_process_scenario",
		"mcp__rea__extract_artifact",
		"mcp__rea_win__capture_process_scenario",
	} {
		if !gated(tool) {
			t.Errorf("包装调用应被拦截却放行: %s", tool)
		}
	}
	// 只读工具经包装调用同样不该拦，否则逆向会被审批卡淹没。
	for _, tool := range []string{
		"mcp__rea__open_binary",
		"mcp__rea__inspect_macho",
		"mcp__rea__list_strings",
		"mcp__rea__close_binary",
		"other_server__some_tool",
	} {
		if gated(tool) {
			t.Errorf("误拦只读工具: %s", tool)
		}
	}
}

// 包装规则必须作用在 tool_name 字段上，不能只对什么都匹配——否则每个
// ExecuteExtraTool 调用都会弹审批。
func TestWrappedREInterceptRulesRequireREANamespace(t *testing.T) {
	for _, r := range reWrappedInterceptRules() {
		if !strings.Contains(r.Pattern, `"?tool_name"?`) && !strings.Contains(r.Pattern, `tool_name`) {
			t.Errorf("包装规则 %q 没有锚定在 tool_name 字段上: %s", r.Name, r.Pattern)
		}
		if !strings.Contains(r.Pattern, "mcp__rea") {
			t.Errorf("包装规则 %q 没有限定 REA 命名空间: %s", r.Name, r.Pattern)
		}
	}
}
