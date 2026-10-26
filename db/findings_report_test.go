package db

import (
	"strings"
	"testing"
	"time"
)

func TestGenerateStandaloneFindingReport(t *testing.T) {
	f := &DBFinding{
		ID: 7, Name: "demo 栈溢出", VulnClass: "栈溢出", Severity: "high",
		Status: FindingPending, Summary: "argv 拷贝未限长", Evidence: "pc=0x41414141",
		CreatedAt: time.Date(2026, 10, 26, 12, 0, 0, 0, time.UTC),
	}
	arts := []*Artifact{{
		ID: 3, Name: "demo.bin", Format: "mach-o", Architecture: "arm64",
		SHA256: "abc123", Path: "/tmp/demo.bin",
	}}
	report := GenerateStandaloneFindingReport(f, arts, time.Date(2026, 10, 26, 13, 0, 0, 0, time.UTC))
	for _, want := range []string{
		"# demo 栈溢出", "high（高危）", "## 涉及产物", "demo.bin", "abc123",
		"## 问题描述", "argv 拷贝未限长", "## 证据与复现", "pc=0x41414141",
		"## 修复建议", "有界接口", "自动整理时间",
	} {
		if !strings.Contains(report, want) {
			t.Fatalf("报告缺少 %q：\n%s", want, report)
		}
	}
	if strings.Contains(report, "虚构的") {
		t.Fatal("不该出现占位垃圾")
	}
}

// 自动报告写入后，非覆盖调用不得重写 agent 已写好的正文；覆盖调用才重新整理。
func TestGenerateFindingReportRespectsExisting(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	tk, err := d.CreateTask("自动报告测试", "目标", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)
	nodeID, err := d.Exploration(tk.ExplorationID).AddNode(KindFinding,
		map[string]any{"summary": "s", "severity": "high"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	fid, err := d.AddFinding(tk.ID, nodeID, "栈溢出", "auto-report", "high", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteFinding(fid)

	report, changed, err := d.GenerateFindingReport(fid, false)
	if err != nil || !changed || !strings.Contains(report, "summary") {
		t.Fatalf("首次应生成：changed=%v err=%v report=%q", changed, err, report)
	}
	report2, changed, err := d.GenerateFindingReport(fid, false)
	if err != nil || changed || report2 != report {
		t.Fatalf("已有报告不该重写：changed=%v err=%v", changed, err)
	}
	report3, changed, err := d.GenerateFindingReport(fid, true)
	if err != nil || !changed || !strings.Contains(report3, "自动整理时间") {
		t.Fatalf("覆盖调用应重新生成：changed=%v err=%v", changed, err)
	}
}
