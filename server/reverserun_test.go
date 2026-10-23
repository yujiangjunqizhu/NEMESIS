package server

import (
	"strings"
	"testing"
)

// 输出必须截断而不是无限攒：样本可以刷出几百 MB 的 stdout，落库和返回都撑不住。
func TestCappedBufferTruncates(t *testing.T) {
	b := &cappedBuffer{limit: 8}
	n, err := b.Write([]byte("12345"))
	if err != nil || n != 5 {
		t.Fatalf("write: %d %v", n, err)
	}
	n, err = b.Write([]byte("67890"))
	if err != nil || n != 5 {
		t.Fatalf("write: %d %v", n, err)
	}
	if got := b.String(); got != "12345678" {
		t.Fatalf("截断后应保留前 8 字节，实际 %q", got)
	}
	if !b.truncated {
		t.Fatal("超出上限后应置 truncated")
	}
	// 满了以后仍要报告"全部消耗"，否则 os/exec 的拷贝协程会把它当成写失败。
	if n, err := b.Write([]byte("x")); err != nil || n != 1 {
		t.Fatalf("满后写入应吞掉并返回 len，实际 %d %v", n, err)
	}
}

// 沙箱拦截通常只在 stderr 留下 EPERM；这个提示只是给 UI 的线索，不能当证据。
func TestSandboxDeniedHint(t *testing.T) {
	if !sandboxDeniedHint("open: Operation not permitted") {
		t.Fatal("EPERM 应被识别为疑似拦截")
	}
	if sandboxDeniedHint("") || sandboxDeniedHint("hello world") {
		t.Fatal("普通输出不该误报")
	}
	if !strings.Contains(strings.ToLower(observeSandboxReadOnly), "read-only") {
		t.Fatal("默认策略名应保持稳定")
	}
}
