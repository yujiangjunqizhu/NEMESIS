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
	artifacts map[int64][]int64
}

func (f *fakeStandalone) AddFinding(_, _ int64, _, name, _, summary, _, _ string, _ []int64) (int64, error) {
	f.names = append(f.names, name)
	f.summaries = append(f.summaries, summary)
	return 42, nil
}

func (f *fakeStandalone) SetFindingArtifacts(id int64, ids []int64) (int64, error) {
	if f.artifacts == nil {
		f.artifacts = map[int64][]int64{}
	}
	f.artifacts[id] = ids
	return 1, nil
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

// 逆向对话绑定了产物时，发现要自动挂到那个产物上（模型不必知道数据库 id）；
// 模型显式传的 artifact_ids 也要保留，两者合并去重。
func TestReportFindingBindsConversationArtifact(t *testing.T) {
	rec := &fakeStandalone{}
	ts := NewToolSet(nil, "reverse")
	ts.SetStandaloneFindings(rec)

	ctx := WithArtifactID(context.Background(), 17)
	_, err := ts.addFinding().Call(ctx, json.RawMessage(
		`{"vulnclass":"栈溢出","name":"hello_overflow","severity":"high","summary":"s","evidence":"e",`+
			`"artifact_ids":[17,23]}`), nil)
	if err != nil {
		t.Fatalf("不该返回传输层错误：%v", err)
	}
	got := rec.artifacts[42]
	if len(got) != 2 || got[0] != 17 || got[1] != 23 {
		t.Fatalf("产物应合并去重为 [17 23]，实际 %v", got)
	}

	// 只靠 ctx 也要能挂上。
	rec2 := &fakeStandalone{}
	ts2 := NewToolSet(nil, "reverse")
	ts2.SetStandaloneFindings(rec2)
	if _, err := ts2.addFinding().Call(WithArtifactID(context.Background(), 5), json.RawMessage(
		`{"vulnclass":"x","name":"y","severity":"low","summary":"s","evidence":"e"}`), nil); err != nil {
		t.Fatal(err)
	}
	if got := rec2.artifacts[42]; len(got) != 1 || got[0] != 5 {
		t.Fatalf("ctx 里的产物应自动挂上，实际 %v", got)
	}
}
