package server

import (
	"strings"
	"testing"
)

const diffLeft = `0000000000401136 <main>:
  401136:	f3 0f 1e fa          	endbr64
  40113a:	55                   	push   %rbp
  40113b:	e8 10 00 00 00       	call   0x401150 <helper>
0000000000401150 <helper>:
  401150:	b8 01 00 00 00       	mov    $0x1,%eax
  401155:	c3                   	ret
0000000000401160 <old_only>:
  401160:	c3                   	ret
`

const diffRight = `0000000000402136 <main>:
  402136:	f3 0f 1e fa          	endbr64
  40213a:	55                   	push   %rbp
  40213b:	e8 10 00 00 00       	call   0x402150 <helper>
0000000000402150 <helper>:
  402150:	b8 02 00 00 00       	mov    $0x2,%eax
  402155:	c3                   	ret
0000000000402160 <new_only>:
  402160:	c3                   	ret
`

// 地址整体平移（补丁重新链接）不该把函数判成"变了"；小立即数变化必须能识别。
func TestParseAndDiffFunctions(t *testing.T) {
	left := parseObjdumpFunctions(diffLeft)
	right := parseObjdumpFunctions(diffRight)
	if len(left) != 3 || len(right) != 3 {
		t.Fatalf("解析函数数不对：left=%d right=%d", len(left), len(right))
	}
	if left["main"].Hash != right["main"].Hash {
		t.Fatal("仅地址平移的 main 不应判为变化")
	}
	if left["helper"].Hash == right["helper"].Hash {
		t.Fatal("立即数从 1 变 2，helper 应判为变化")
	}
	added, removed, changed, unchanged := diffFunctions(left, right)
	if len(added) != 1 || added[0].Name != "new_only" {
		t.Fatalf("新增函数不对：%+v", added)
	}
	if len(removed) != 1 || removed[0].Name != "old_only" {
		t.Fatalf("移除函数不对：%+v", removed)
	}
	if len(changed) != 1 || changed[0].Name != "helper" {
		t.Fatalf("变化函数不对：%+v", changed)
	}
	if unchanged != 1 {
		t.Fatalf("未变函数应为 main，实际 %d", unchanged)
	}
}

func TestNormalizeInstruction(t *testing.T) {
	// Actual Mach-O objdump shape: address + 4-byte hex, spaces, tab, mnemonic.
	a := normalizeInstruction("10000047c: 94000027    \tbl\t0x100000518 <_strcpy+0x100000518>")
	c := normalizeInstruction("10000047c: 94000027    \tbl\t0x100000518 <_strcpy+0x100000518>")
	if a != c || !strings.Contains(a, "bl") {
		t.Fatalf("助记符被丢掉了：%q", a)
	}
	b := normalizeInstruction("10000047c: 94000027    \tbl\t0x100000618 <_strcpy+0x100000618>")
	if a != b {
		t.Fatalf("长地址未归一化：%q vs %q", a, b)
	}
	if normalizeInstruction("  401150:\tb8 01 00 00 00\tmov $0x1,%eax") ==
		normalizeInstruction("  401150:\tb8 02 00 00 00\tmov $0x2,%eax") {
		t.Fatal("小立即数差异不应被抹平")
	}
}
