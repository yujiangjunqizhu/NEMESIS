package report

import (
	"strings"
	"testing"
	"time"

	"github.com/yujiangjunqizhu/nemesis/db"
)

func TestRetestsMarkdownRendered(t *testing.T) {
	fin := time.Date(2026, 10, 14, 10, 0, 0, 0, time.UTC)
	f := &db.DBFinding{Severity: "high", VulnClass: "SQL Injection", Summary: "s", CreatedAt: fin}
	f.Retests = []db.FindingRetest{
		{ID: 2, Status: "done", Verdict: "已修复", Summary: "无法再触发", Evidence: "curl ... 500", CreatedAt: fin.Add(2 * time.Hour), FinishedAt: &fin},
		{ID: 1, Status: "done", Verdict: "仍可复现", Notes: "同 payload", CreatedAt: fin.Add(-time.Hour)},
	}
	out := SingleFindingMarkdown(f, fin)
	if !strings.Contains(out, "## 复测历史（2 次）") {
		t.Fatalf("缺少复测节:\n%s", out)
	}
	// 按时间正序：仍可复现(更早) 应排在 已修复 之前
	iOld, iNew := strings.Index(out, "仍可复现"), strings.Index(out, "已修复")
	if iOld < 0 || iNew < 0 || iOld > iNew {
		t.Fatalf("复测未按时间正序（old=%d new=%d）:\n%s", iOld, iNew, out)
	}
	// 没有复测时不出现该节
	plain := SingleFindingMarkdown(&db.DBFinding{Severity: "low", CreatedAt: fin}, fin)
	if strings.Contains(plain, "复测历史") {
		t.Fatalf("无复测却渲染了复测节:\n%s", plain)
	}
}
