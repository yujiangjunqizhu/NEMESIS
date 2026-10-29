package intercept

import (
	"reflect"
	"testing"
)

// 这道闸门是本次安全修复的核心。guard 在匹配拦截规则之前先问「这个工具进不进闸门
// 系统」，不在名单里的直接放行——所以名单错了，动词族规则写得再对也不会被查询。
// 实测踩过：REA 整族（以及转发它们的 ExecuteExtraTool）不在默认名单里，智能体把样本
// 跑起来而零审批。
func TestSplitEnabledTools(t *testing.T) {
	exact, prefixes := splitEnabledTools([]string{
		"Bash", "ExecuteExtraTool", "mcp__rea_*", "Write",
	})
	want := map[string]bool{"Bash": true, "ExecuteExtraTool": true, "Write": true}
	if !reflect.DeepEqual(exact, want) {
		t.Errorf("精确匹配集合不对：%v，期望 %v", exact, want)
	}
	if !reflect.DeepEqual(prefixes, []string{"mcp__rea_"}) {
		t.Errorf("前缀集合不对：%v", prefixes)
	}

	// 只有一个星、且在末尾。中间的星是字面量——宁可匹配不上（fail closed），
	// 也不该退化成"匹配一切"。
	exact, prefixes = splitEnabledTools([]string{"a*b", "*", "x*"})
	if exact["a*b"] != true {
		t.Errorf("中间的星应保持字面量：%v", exact)
	}
	if len(prefixes) != 1 || prefixes[0] != "x" {
		t.Errorf("单独的 '*' 不该产生空前缀：%v", prefixes)
	}
}

// 默认名单必须让 REA 整族（含包装器）进入闸门系统，否则规则是死代码。
func TestDefaultEnabledToolsAdmitREA(t *testing.T) {
	exact, prefixes := splitEnabledTools(defaultEnabledTools)
	i := &Interceptor{enabledTools: exact, enabledPrefixes: prefixes}

	for _, name := range []string{
		"ExecuteExtraTool", // 技能门控的包装器：真实工具名在入参里
		"mcp__rea__observe_native_calls",
		"mcp__rea__start_gdb_session",
		"mcp__rea__extract_artifact",
		"mcp__rea_win__capture_process_scenario", // 远程执行器同族
		"Bash",
	} {
		if enabled, err := i.IsToolEnabled(name); err != nil || !enabled {
			t.Errorf("%s 应进入闸门系统（否则对应规则永远不会被查询），enabled=%v err=%v", name, enabled, err)
		}
	}

	// 前缀是 mcp__rea_，不能宽到把别的 server 也吞进来。
	for _, name := range []string{
		"mcp__react__x",
		"mcp__read__y",
		"mcp__browser__navigate",
		"Read",
	} {
		if enabled, err := i.IsToolEnabled(name); err != nil || enabled {
			t.Errorf("%s 不该被 REA 前缀误伤，enabled=%v err=%v", name, enabled, err)
		}
	}
}
