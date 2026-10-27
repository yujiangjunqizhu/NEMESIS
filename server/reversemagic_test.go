package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 格式探测不能只依赖 list-architectures：那是 macOS 原生工具（Hopper 系），拿一个
// Windows PE 问它得到的是 capability_unavailable，格式空着 → 探测计划落到"未知格式"
// 分支 → PE 专用探测永远不跑，而用户看到的原因还跟 PE 无关。实测踩过（某电商客户端 .exe）。
// 所以按魔数兜底，这条测试钉住各容器的魔数。
func TestDetectFormatByMagic(t *testing.T) {
	cases := []struct {
		name string
		head []byte
		want string
	}{
		{"PE", []byte{'M', 'Z', 0x90, 0x00}, "pe"},
		{"ELF", []byte{0x7f, 'E', 'L', 'F'}, "elf"},
		{"Mach-O 64 LE", []byte{0xcf, 0xfa, 0xed, 0xfe}, "mach-o"},
		{"Mach-O 32 LE", []byte{0xce, 0xfa, 0xed, 0xfe}, "mach-o"},
		{"Mach-O BE", []byte{0xfe, 0xed, 0xfa, 0xce}, "mach-o"},
		{"Mach-O fat", []byte{0xca, 0xfe, 0xba, 0xbe}, "mach-o-universal"},
		{"WASM", []byte{0x00, 'a', 's', 'm'}, "wasm"},
		{"ZIP", []byte{'P', 'K', 0x03, 0x04}, "zip"},
		{"认不出来", []byte{0x01, 0x02, 0x03, 0x04}, ""},
	}
	for _, c := range cases {
		p := filepath.Join(t.TempDir(), "f")
		if err := os.WriteFile(p, c.head, 0o600); err != nil {
			t.Fatal(err)
		}
		if got := detectFormatByMagic(p); got != c.want {
			t.Errorf("%s: 得到 %q，期望 %q", c.name, got, c.want)
		}
	}

	// 文件不存在或太短都不能 panic——它只是兜底，不该把探测整体搞挂。
	if got := detectFormatByMagic(filepath.Join(t.TempDir(), "不存在")); got != "" {
		t.Errorf("文件不存在应返回空，得到 %q", got)
	}
	short := filepath.Join(t.TempDir(), "short")
	if err := os.WriteFile(short, []byte{'M'}, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := detectFormatByMagic(short); got != "" {
		t.Errorf("文件太短应返回空，得到 %q", got)
	}
}

// APK 与普通 zip 魔数相同；探测计划必须用 JADX 的 android 操作，而不是把
// APK 丢给 objdump 得到一串不适用。
func TestProbePlanAPK(t *testing.T) {
	var hasAndroid, hasObjdump bool
	for _, p := range probePlan("apk") {
		if p.op == "inspect-android-package" {
			hasAndroid = true
		}
		if strings.HasPrefix(p.op, "inspect-with-objdump") {
			hasObjdump = true
		}
	}
	if !hasAndroid {
		t.Fatal("apk 探测计划必须包含 inspect-android-package")
	}
	if hasObjdump {
		t.Fatal("apk 不应跑 objdump 结构探测")
	}
}
