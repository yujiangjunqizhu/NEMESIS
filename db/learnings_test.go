package db

import (
	"strings"
	"testing"
)

func TestLearningDistillSearchFeedback(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	const marker = "__test_learning_stack_overflow__"
	cleanup := func() {
		_, _ = d.Exec(`DELETE FROM task_learnings WHERE title LIKE $1 OR pattern LIKE $1`, "%"+marker+"%")
	}
	cleanup()
	defer cleanup()

	tk, err := d.CreateTask("经验库测试 "+marker, "找到栈溢出", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)

	art, err := d.UpsertArtifact(&Artifact{Name: "learning-fixture", Path: "/tmp/learning-fixture", SHA256: "learning-fixture-sha", Format: "elf"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteArtifact(art.ID)
	if err := d.LinkTaskArtifacts(tk.ID, []int64{art.ID}); err != nil {
		t.Fatal(err)
	}

	fid, err := d.AddFinding(tk.ID, 0, "stack overflow "+marker, "strcpy overflow in parse_header", "high",
		"parse_header copies attacker-controlled argv into a 32-byte stack buffer without a bound", "gdb: #0 strcpy; frame shows 0x41414141", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingArtifacts(fid, []int64{art.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingStatus(fid, FindingConfirmed); err != nil {
		t.Fatal(err)
	}

	created, reinforced, err := d.DistillTaskLearnings(tk.ID)
	if err != nil {
		t.Fatal(err)
	}
	if created+reinforced == 0 {
		t.Fatal("应至少提炼一条经验")
	}
	if distilled, err := d.TaskLearningsDistilled(tk.ID); err != nil || !distilled {
		t.Fatalf("任务应标记已提炼：distilled=%v err=%v", distilled, err)
	}

	got, err := d.SearchLearnings(LearningQuery{TaskID: tk.ID, Text: "stack overflow parse_header", Limit: 5})
	if err != nil {
		t.Fatal(err)
	}
	var target *Learning
	for _, l := range got {
		if strings.Contains(l.Title, "strcpy overflow") {
			target = l
			break
		}
	}
	if target == nil {
		t.Fatalf("没有召回目标经验：%+v", got)
	}
	if !strings.Contains(target.TargetFormat, "elf") {
		t.Fatalf("target_format 应包含 elf：%q", target.TargetFormat)
	}
	if target.Confidence < 0.85 {
		t.Fatalf("confirmed finding 的经验置信度应 >=0.85，实际 %.2f", target.Confidence)
	}

	// 同一 finding 再提炼：不应重复计数 confirmations，但应记录 seen_count。
	created2, reinforced2, err := d.DistillTaskLearnings(tk.ID)
	if err != nil {
		t.Fatal(err)
	}
	if created2 != 0 || reinforced2 == 0 {
		t.Fatalf("重复提炼应 reinforce 而非新建：created=%d reinforced=%d", created2, reinforced2)
	}
	again, _ := d.GetLearning(target.ID)
	if again.Confirmations != target.Confirmations {
		t.Fatalf("同一 finding 不应增加 confirmations：before=%d after=%d", target.Confirmations, again.Confirmations)
	}
	if again.SeenCount <= target.SeenCount {
		t.Fatalf("重复提炼应增加 seen_count：before=%d after=%d", target.SeenCount, again.SeenCount)
	}

	// 人工反馈：误报降置信度，确认升置信度，使用次数递增。
	low, err := d.FeedbackLearning(target.ID, "false_positive")
	if err != nil {
		t.Fatal(err)
	}
	if low.Confidence >= again.Confidence || low.FalsePositives != again.FalsePositives+1 {
		t.Fatalf("误报反馈未生效：%+v", low)
	}
	high, err := d.FeedbackLearning(target.ID, "confirmed")
	if err != nil {
		t.Fatal(err)
	}
	if high.Confidence <= low.Confidence || high.Confirmations != low.Confirmations+1 {
		t.Fatalf("确认反馈未生效：%+v", high)
	}
	used, err := d.FeedbackLearning(target.ID, "used")
	if err != nil {
		t.Fatal(err)
	}
	if used.UsageCount != high.UsageCount+1 || used.LastUsedAt == nil {
		t.Fatalf("使用反馈未生效：%+v", used)
	}
}

func TestLearningSearchFormatFilter(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	const marker = "__test_learning_format__"
	cleanup := func() {
		_, _ = d.Exec(`DELETE FROM task_learnings WHERE title LIKE $1`, "%"+marker+"%")
	}
	cleanup()
	defer cleanup()

	tk, err := d.CreateTask("格式过滤 "+marker, "x", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)
	if _, err := d.AddFinding(tk.ID, 0, "x", marker, "high", "pattern "+marker, "evidence", "worker", nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.DistillTaskLearnings(tk.ID); err != nil {
		t.Fatal(err)
	}

	// 任务没有 artifact → target_format=unknown；按 apk 过滤不应召回它。
	got, err := d.SearchLearnings(LearningQuery{Format: "apk", Text: marker, Limit: 5})
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range got {
		if strings.Contains(l.Title, marker) {
			t.Fatalf("unknown 格式不应被 apk 过滤召回：%+v", l)
		}
	}
}
