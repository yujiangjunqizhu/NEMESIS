package server

import (
	"encoding/json"
	"testing"
)

// objdump 的文本输出随格式而变（Mach-O 是 "Idx Name Size VMA Type"，ELF 是
// "Idx Name Size VMA LMA File-off Algn"），而 REA 有意只保留原始输出、不解析。
// 平台侧要 diff 就得自己解析，所以这段最容易悄悄错——用两种真实表头各钉一遍。
func TestParseObjdumpSections(t *testing.T) {
	macho := `/path/to/x:	file format mach-o arm64

Sections:
Idx Name             Size     VMA              Type
  0 __text           00b5b734 0000000100001000 TEXT
  1 __symbol_stub1   000006c0 0000000100b5c740 TEXT
  2 __rodata         0035fc79 0000000100b5ce00 DATA
`
	elf := `a.out:     file format elf64-x86-64

Sections:
Idx Name               Size      VMA               LMA               File off  Algn
  0 .interp            0000001c  0000000000000318  0000000000000318  00000318  2**0
  1 .note.gnu.property 00000020  0000000000000338  0000000000000338  00000338  2**3
`
	cases := []struct {
		name string
		in   string
		want []objSection
	}{
		{"mach-o", macho, []objSection{
			{Name: "__text", Size: 0x00b5b734, VMA: 0x0000000100001000, Type: "TEXT"},
			{Name: "__symbol_stub1", Size: 0x000006c0, VMA: 0x0000000100b5c740, Type: "TEXT"},
			{Name: "__rodata", Size: 0x0035fc79, VMA: 0x0000000100b5ce00, Type: "DATA"},
		}},
		// ELF 的第五列是 LMA（纯十六进制），不能当成 TEXT/DATA 那种类型标签。
		{"elf", elf, []objSection{
			{Name: ".interp", Size: 0x1c, VMA: 0x318},
			{Name: ".note.gnu.property", Size: 0x20, VMA: 0x338},
		}},
		{"空输入", "", nil},
		{"只有表头", "Sections:\nIdx Name  Size  VMA  Type\n", nil},
	}
	for _, c := range cases {
		got := parseObjdumpSections(c.in)
		if len(got) != len(c.want) {
			t.Fatalf("%s: 解析出 %d 行，期望 %d 行（%+v）", c.name, len(got), len(c.want), got)
		}
		for i := range c.want {
			if got[i] != c.want[i] {
				t.Errorf("%s[%d] = %+v，期望 %+v", c.name, i, got[i], c.want[i])
			}
		}
	}
}

// 真实二进制里节名会重复（我们自己的构建就有多段 __rodata），所以按名字分组、组内按
// 出现顺序配对；多出来的一侧记成新增/移除，而不是错配。
func TestDiffSections(t *testing.T) {
	left := []objSection{
		{Name: "__text", Size: 100, VMA: 1000},
		{Name: "__rodata", Size: 10, VMA: 2000},
		{Name: "__rodata", Size: 20, VMA: 3000},
		{Name: "__gone", Size: 5, VMA: 4000},
	}
	right := []objSection{
		{Name: "__text", Size: 140, VMA: 1000},  // 变大 40
		{Name: "__rodata", Size: 10, VMA: 2000}, // 未变
		{Name: "__new", Size: 7, VMA: 5000},     // 新增
	}
	added, removed, changed, unchanged := diffSections(left, right)

	if len(changed) != 1 || changed[0].Name != "__text" || changed[0].SizeDelta != 40 {
		t.Errorf("变化项应为 __text Δ+40，得到 %+v", changed)
	}
	// 第二段 __rodata 只存在于左侧 → 移除；__gone 同理。
	if len(removed) != 2 {
		t.Errorf("应移除 2 项（第二段 __rodata 与 __gone），得到 %+v", removed)
	}
	if len(added) != 1 || added[0].Name != "__new" {
		t.Errorf("应新增 __new，得到 %+v", added)
	}
	if unchanged != 1 {
		t.Errorf("未变应为 1（第一段 __rodata），得到 %d", unchanged)
	}
}

// 两侧完全相同 → 没有差异项。相同摘要的对比不该报出假差异。
func TestDiffSectionsIdentical(t *testing.T) {
	secs := []objSection{{Name: "__text", Size: 1, VMA: 2}, {Name: "__data", Size: 3, VMA: 4}}
	added, removed, changed, unchanged := diffSections(secs, secs)
	if len(added)+len(removed)+len(changed) != 0 {
		t.Errorf("相同输入不应有差异: added=%v removed=%v changed=%v", added, removed, changed)
	}
	if unchanged != 2 {
		t.Errorf("未变应为 2，得到 %d", unchanged)
	}
}

// 上面那个测试只断言了 len(...)==0，而 len(nil)==0——所以"无差异"这条路在 Go 层面
// 一直是过的，真正害人的东西在**序列化之后的形态**：命名返回值的 nil 切片会被编成
// JSON null，前端拿它 .length 直接 TypeError，整页白屏（实测踩过）。
//
// 这个测试盯的就是那一层：无差异时序列化出来必须是 []，不能是 null。
func TestDiffSectionsNoChangeSerializesToEmptyArray(t *testing.T) {
	secs := []objSection{{Name: "__text", Size: 1, VMA: 2}}
	added, removed, changed, _ := diffSections(secs, secs)

	raw, err := json.Marshal(map[string]any{"added": added, "removed": removed, "changed": changed})
	if err != nil {
		t.Fatalf("序列化失败：%v", err)
	}
	var env map[string]json.RawMessage
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("反序列化失败：%v", err)
	}
	for _, k := range []string{"added", "removed", "changed"} {
		if string(env[k]) == "null" {
			t.Errorf("无差异时 %s 编成了 null——前端 .length 会崩，必须是 []", k)
		}
	}
}
