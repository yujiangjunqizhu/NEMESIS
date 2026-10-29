package server

import (
	"os/exec"
	"strings"
	"testing"
)

// 崩溃文件名由被 fuzz 的目标自己创建，是可注入的输入。这里验证它经过 shell 引用：
// 命令替换、反引号、分号都只能作为字面参数传给 gdb，而不是被 sh 执行。
func TestFuzzGDBCommandQuotesCrashPath(t *testing.T) {
	payload := "/tmp/fz_art/crash-$(touch /tmp/pwned);`id`"
	cmd := fuzzGDBCommand(payload)

	if !strings.Contains(cmd, shellQuote(payload)) {
		t.Fatalf("崩溃路径没有按 shell 规则引用：%s", cmd)
	}
	// 把 gdb 换成 printf 交给 sh 解析，确认参数原样到达，没有被替换执行。
	probe := "printf %s " + shellQuote(payload)
	out, err := exec.Command("sh", "-c", probe).Output()
	if err != nil {
		t.Fatalf("sh 解析失败：%v", err)
	}
	if string(out) != payload {
		t.Fatalf("参数被 shell 改写：%q", out)
	}
}

// 正常文件名也不能被过度转义。
func TestFuzzGDBCommandPlainPath(t *testing.T) {
	payload := "/tmp/fz_art/crash-abc123"
	cmd := fuzzGDBCommand(payload)
	if !strings.HasSuffix(cmd, "'"+payload+"' 2>&1") {
		t.Fatalf("普通路径应被单引号包裹：%s", cmd)
	}
}
