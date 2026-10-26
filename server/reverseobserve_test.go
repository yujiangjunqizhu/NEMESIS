package server

import (
	"runtime"
	"strings"
	"testing"
)

// 符号表显示 `_main`，LLDB 只认 `main`（实测 `b _main` 得到 pending）。
// 用户在「结构」页签复制符号名过来，平台必须替他归一化，否则每次观察都"断点未解析"。
func TestNormalizeMachOFunctionName(t *testing.T) {
	cases := map[string]string{
		"_main":            "main",
		"main":             "main",
		"_getenv":          "getenv",
		"_copy_name":       "copy_name",
		"__stack_chk_fail": "__stack_chk_fail", // 双下划线是符号真名
		"_ZN3Foo3barEv":    "_ZN3Foo3barEv",    // Itanium C++ 修饰名
		"__Z3foov":         "__Z3foov",
		"":                 "",
		"_":                "_",
	}
	for in, want := range cases {
		if got := normalizeMachOFunctionName(in); got != want {
			t.Errorf("normalizeMachOFunctionName(%q) = %q, want %q", in, got, want)
		}
	}
}

// 运行观察会把样本真的跑起来，默认策略必须是"断网 + 只读"；显式 off 才不套沙箱。
// 这条钉住策略解析：默认值、off 的空 profile、只读 profile 至少包含断网与临时目录放行。
func TestObserveSandboxProfile(t *testing.T) {
	// 默认策略解析是平台相关的：macOS 返回 SBPL profile，其他平台必须明确报
	// “sandbox-exec 不可用”，不能静默放行。profile 内容本身用纯函数验证，
	// 这样 Linux CI 也能覆盖生成逻辑。
	if runtime.GOOS == "darwin" {
		policy, profile, err := observeSandboxProfile("")
		if err != nil {
			t.Fatalf("默认策略不该失败：%v", err)
		}
		if policy != observeSandboxReadOnly {
			t.Fatalf("默认策略应为 read-only，实际 %q", policy)
		}
		if !strings.Contains(profile, "deny network*") || !strings.Contains(profile, "deny file-write*") {
			t.Fatalf("只读 profile 必须同时断网与禁写：%s", profile)
		}
	} else if _, _, err := observeSandboxProfile(""); err == nil {
		t.Fatal("非 macOS 平台应明确报告 sandbox-exec 不可用")
	}

	profile, err := darwinSandboxProfile(observeSandboxReadOnly)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(profile, "deny network*") || !strings.Contains(profile, "deny file-write*") {
		t.Fatalf("只读 profile 必须同时断网与禁写：%s", profile)
	}
	if !strings.Contains(profile, "file-write*") || !strings.Contains(profile, "subpath") {
		t.Fatalf("只读 profile 必须给临时目录留写口：%s", profile)
	}

	policy, profile, err := observeSandboxProfile("off")
	if err != nil || policy != observeSandboxOff || profile != "" {
		t.Fatalf("off 应返回空 profile，实际 policy=%q profile=%q err=%v", policy, profile, err)
	}

	profile, err = darwinSandboxProfile(observeSandboxNetworkOff)
	if err != nil || !strings.Contains(profile, "deny network*") {
		t.Fatalf("network-off 应只断网，实际 profile=%q err=%v", profile, err)
	}
	if strings.Contains(profile, "deny file-write*") {
		t.Fatalf("network-off 不应禁写：%s", profile)
	}

	if _, _, err := observeSandboxProfile("bogus"); err == nil {
		t.Fatal("未知策略必须报错，不能静默退回默认")
	}
}
