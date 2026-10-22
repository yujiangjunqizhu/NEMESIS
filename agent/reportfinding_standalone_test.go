package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// fakeStandalone 记录落到"无探索图"通道的漏洞。
type fakeStandalone struct {
	names     []string
	summaries []string
	reports   map[int64]string
}

func (f *fakeStandalone) AddFinding(_, _ int64, _, name, _, summary, _, _ string, _ []int64) (int64, error) {
	f.names = append(f.names, name)
	f.summaries = append(f.summaries, summary)
	return 42, nil
}

func (f *fakeStandalone) SetFindingReport(id int64, report string) (int64, error) {
	if f.reports == nil {
		f.reports = map[int64]string{}
	}
	f.reports[id] = report
	return 1, nil
}

// 逆向工作台跑在对话里，天生没有探索图。原先 report_finding 遇到这种情况直接拒绝，
// 于是智能体自己报出来的高危结论一条都进不了 findings 表（实测丢过两条，只落到 md），
// 用户还得手工重录。这个测试钉住新的行为：**有落库通道就直接写，不再拒绝**。
func TestReportFindingFallsBackToStandaloneWhenNoExploration(t *testing.T) {
	rec := &fakeStandalone{}
	ts := NewToolSet(nil, "reverse") // nil ExplorationStore = 对话路径的构造方式
	ts.SetStandaloneFindings(rec)

	res, err := ts.addFinding().Call(context.Background(), json.RawMessage(
		`{"vulnclass":"代码注入","name":"签名二进制可注入未签名 dylib","severity":"high",`+
			`"summary":"自带 entitlements 削弱硬化运行时","evidence":"codesign -d --entitlements 实测输出"}`), nil)
	if err != nil {
		t.Fatalf("不该返回传输层错误：%v", err)
	}

	if len(rec.names) != 1 || rec.names[0] != "签名二进制可注入未签名 dylib" {
		t.Fatalf("应写入一条漏洞，实际 %+v", rec.names)
	}
	if len(rec.summaries) != 1 || rec.summaries[0] == "" {
		t.Fatalf("摘要应原样落库，实际 %+v", rec.summaries)
	}

	var b strings.Builder
	for _, c := range res.Content {
		b.WriteString(c.Text)
	}
	out := b.String()
	if strings.Contains(out, "需要任务上下文") {
		t.Fatalf("有落库通道时不该再拒绝：%s", out)
	}
	// finding_id 是上游约定的句柄（后续 bind_finding_traffic 之类要用），必须回带。
	if !strings.Contains(out, "finding_id") || !strings.Contains(out, "42") {
		t.Fatalf("返回值里必须带 finding_id，实际：%s", out)
	}
}

// 逆向工作台的对话路径没有 reporter 触发链；不带 report 的漏洞会永远停在
// 「暂无详细报告」。这条钉住：调用方一并交上来的报告必须落到刚建的那条记录上。
func TestReportFindingStandalonePersistsInlineReport(t *testing.T) {
	rec := &fakeStandalone{}
	ts := NewToolSet(nil, "reverse")
	ts.SetStandaloneFindings(rec)

	_, err := ts.addFinding().Call(context.Background(), json.RawMessage(
		`{"vulnclass":"栈溢出","name":"hello_overflow","severity":"high","summary":"s","evidence":"e",`+
			`"report":"# 报告\n\n正文"}`), nil)
	if err != nil {
		t.Fatalf("不该返回传输层错误：%v", err)
	}
	if got := rec.reports[42]; got != "# 报告\n\n正文" {
		t.Fatalf("报告应写到 finding 42，实际 %+v", rec.reports)
	}
}

// 没有落库通道时仍要**清楚拒绝**而不是 panic——这个 ToolSet 空壳会被装进任意 agent 的
// 工具表，崩在这里是在 harness 自己的 goroutine 上，服务器里所有 recover 都够不着。
func TestReportFindingWithoutAnySinkRefusesCleanly(t *testing.T) {	ts := NewToolSet(nil, "reverse")

	res, err := ts.addFinding().Call(context.Background(), json.RawMessage(
		`{"vulnclass":"x","name":"n","severity":"low","summary":"s","evidence":"e"}`), nil)
	if err != nil {
		t.Fatalf("不该返回传输层错误：%v", err)
	}
	var b strings.Builder
	for _, c := range res.Content {
		b.WriteString(c.Text)
	}
	if !strings.Contains(b.String(), "需要任务上下文") {
		t.Fatalf("没有落库通道时应给出明确拒绝原因，实际：%s", b.String())
	}
}
