package server

import "testing"

// 下面两段样本是真实输出：Mach-O 那段抄自 samples/yuque-electron 经
// `rea inspect-with-objdump … symbols` 的结果，ELF 那段按 objdump -t 的列排布写。
// 解析器最容易悄悄错的地方是列宽假设——所以两种格式各钉一遍。
func TestParseObjdumpSymbols(t *testing.T) {
	macho := `/tmp/x:	file format mach-o arm64

SYMBOL TABLE:
0000000005614542      d  *UND* .hidden radr://5614542
0000000100000000 g     F __TEXT,__text __mh_execute_header
0000000000000000         *UND* _ElectronInitializeICUandStartNode
0000000100e9d7a0 l     O __TEXT,__rodata _$f32.358637bd
`
	elf := `a.out:     file format elf64-x86-64

SYMBOL TABLE:
0000000000000000 l    df *ABS*	0000000000000000 crtstuff.c
0000000000000000 l     F .text	0000000000000000 deregister_tm_clones
0000000000401130 g     F .text	0000000000000001 _start
`
	cases := []struct {
		name string
		in   string
		want []objSymbol
	}{
		{"mach-o", macho, []objSymbol{
			// 地址列之后紧跟的 d 是标志、*UND* 是节、.hidden 是可见性，名字永远在最后。
			{Address: "0000000005614542", Kind: "d .hidden", Section: "*UND*", Name: "radr://5614542"},
			{Address: "0000000100000000", Kind: "g F", Section: "__TEXT,__text", Name: "__mh_execute_header"},
			{Address: "0000000000000000", Kind: "", Section: "*UND*", Name: "_ElectronInitializeICUandStartNode"},
			{Address: "0000000100e9d7a0", Kind: "l O", Section: "__TEXT,__rodata", Name: "_$f32.358637bd"},
		}},
		{"elf", elf, []objSymbol{
			// ELF 的 size 列（纯十六进制）不能混进 Kind，否则表格里全是噪声。
			{Address: "0000000000000000", Kind: "l df", Section: "*ABS*", Name: "crtstuff.c"},
			{Address: "0000000000000000", Kind: "l F", Section: ".text", Name: "deregister_tm_clones"},
			{Address: "0000000000401130", Kind: "g F", Section: ".text", Name: "_start"},
		}},
		{"空输入", "", nil},
		{"只有表头", "x:	file format mach-o arm64\n\nSYMBOL TABLE:\n", nil},
	}
	for _, c := range cases {
		got := parseObjdumpSymbols(c.in)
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

func TestParseObjdumpListing(t *testing.T) {
	macho := `/tmp/x:
(__TEXT,__text) section
1000005a8:	f4 4f be a9	stp	x20, x19, [sp, #-0x20]!
1000005c0:	5a 00 00 94	bl	0x100000728 ; symbol stub for: __ZN8electron5fuses18IsRunAsNodeEnabledEv
`
	elf := `a.out:     file format elf64-x86-64

Disassembly of section .text:

0000000000401130 <_start>:
  401130:	f3 0f 1e fa          	endbr64
  401134:	31 ed                	xor    %ebp,%ebp
`
	cases := []struct {
		name string
		in   string
		want []asmRow
	}{
		{"mach-o", macho, []asmRow{
			{Line: 0, Kind: "note", Text: "/tmp/x:"},
			{Line: 1, Kind: "section", Text: "__TEXT,__text"},
			// 制表符分隔助记符与操作数；操作数里的空格和分号注释原样保留。
			{Line: 2, Kind: "insn", Address: "1000005a8", Bytes: "f4 4f be a9",
				Mnemonic: "stp", Operands: "x20, x19, [sp, #-0x20]!"},
			{Line: 3, Kind: "insn", Address: "1000005c0", Bytes: "5a 00 00 94",
				Mnemonic: "bl", Operands: "0x100000728 ; symbol stub for: __ZN8electron5fuses18IsRunAsNodeEnabledEv"},
		}},
		{"elf", elf, []asmRow{
			{Line: 0, Kind: "note", Text: "a.out:     file format elf64-x86-64"},
			{Line: 2, Kind: "section", Text: ".text"},
			{Line: 4, Kind: "func", Address: "0000000000401130", Text: "_start"},
			// ELF 用空格而不是制表符分隔助记符与操作数。
			{Line: 5, Kind: "insn", Address: "401130", Bytes: "f3 0f 1e fa",
				Mnemonic: "endbr64", Operands: ""},
			{Line: 6, Kind: "insn", Address: "401134", Bytes: "31 ed",
				Mnemonic: "xor", Operands: "%ebp,%ebp"},
		}},
	}
	for _, c := range cases {
		got := parseObjdumpListing(c.in)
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

// 视图名和探测标签是两套字符串，错开时接口会安静地返回「这次登记没有采集到该项」
// 而不是报错——写这段代码时就真踩过（视图叫 sections，objdump 的操作叫
// section_headers）。这里把两张表钉在一起：凡是登记时会采集的视图，其标签必须
// 真的由 probePlan 产出，且标签的后缀必须等于传给 REA 的操作名。
func TestObjdumpViewsMatchProbePlan(t *testing.T) {
	produced := map[string]string{} // label -> CLI 操作名
	for _, format := range []string{"mach-o", "mach-o-universal", "pe", "elf", ""} {
		for _, p := range probePlan(format) {
			if len(p.extra) == 1 {
				produced[p.label] = p.extra[0]
			}
		}
	}
	for view := range objdumpViews {
		if view == "disassemble" {
			continue // 按需采集，刻意不进 probePlan
		}
		label := objdumpLabel(view)
		op, ok := produced[label]
		if !ok {
			t.Errorf("视图 %q 的标签 %q 不在 probePlan 的产出里，接口会永远返回「没采集到」", view, label)
			continue
		}
		if want := "inspect-with-objdump " + op; want != label {
			t.Errorf("视图 %q：标签 %q 与操作名 %q 不一致（应为 %q）", view, label, op, want)
		}
	}
}

// 过滤后仍要能看出命中项属于哪个节/函数，否则搜索结果的上下文就没了；
// 而按函数名搜时，函数本身就该是命中项，而不是被当成横幅吞掉。
func TestFilterInstructionsKeepsBanner(t *testing.T) {
	rows := []asmRow{
		{Kind: "section", Text: ".text"},
		{Kind: "insn", Address: "1", Mnemonic: "mov", Operands: "x0, x1"},
		{Kind: "func", Address: "2", Text: "target"},
		{Kind: "insn", Address: "3", Mnemonic: "bl", Operands: "target"},
	}
	got := filterInstructions(rows, "target")
	want := []asmRow{
		{Kind: "func", Address: "2", Text: "target"},
		{Kind: "insn", Address: "3", Mnemonic: "bl", Operands: "target"},
	}
	if len(got) != len(want) {
		t.Fatalf("期望 %d 行，得到 %d 行：%+v", len(want), len(got), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("[%d] = %+v，期望 %+v", i, got[i], want[i])
		}
	}

	// 只命中指令时，要把它所在的函数名一起带出来。
	got = filterInstructions(rows, "mov")
	if len(got) != 2 || got[0].Kind != "section" || got[1].Mnemonic != "mov" {
		t.Errorf("命中指令时应带出所在横幅，得到 %+v", got)
	}
}
