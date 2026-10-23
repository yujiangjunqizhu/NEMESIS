package server

import "testing"

// 符号表显示 `_main`，LLDB 只认 `main`（实测 `b _main` 得到 pending）。
// 用户在「结构」页签复制符号名过来，平台必须替他归一化，否则每次观察都"断点未解析"。
func TestNormalizeMachOFunctionName(t *testing.T) {
	cases := map[string]string{
		"_main":              "main",
		"main":               "main",
		"_getenv":            "getenv",
		"_copy_name":         "copy_name",
		"__stack_chk_fail":   "__stack_chk_fail", // 双下划线是符号真名
		"_ZN3Foo3barEv":      "_ZN3Foo3barEv",    // Itanium C++ 修饰名
		"__Z3foov":           "__Z3foov",
		"":                   "",
		"_":                  "_",
	}
	for in, want := range cases {
		if got := normalizeMachOFunctionName(in); got != want {
			t.Errorf("normalizeMachOFunctionName(%q) = %q, want %q", in, got, want)
		}
	}
}