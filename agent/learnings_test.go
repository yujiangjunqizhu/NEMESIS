package agent

import (
	"strings"
	"testing"

	"github.com/yujiangjunqizhu/nemesis/db"
)

func TestRenderLearningsBlock(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()

	const marker = "__test_agent_learning__"
	cleanup := func() {
		_, _ = d.Exec(`DELETE FROM task_learnings WHERE title LIKE $1`, "%"+marker+"%")
	}
	cleanup()
	defer cleanup()

	tk, err := d.CreateTask("经验注入 "+marker, "找栈溢出", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)
	fid, err := d.AddFinding(tk.ID, 0, "stack overflow", "parse overflow "+marker, "high",
		"parse copies unbounded input into a fixed stack buffer", "gdb backtrace", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingStatus(fid, db.FindingConfirmed); err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.DistillTaskLearnings(tk.ID); err != nil {
		t.Fatal(err)
	}

	block := renderLearningsBlock(d.Exploration(tk.ExplorationID), tk.ID, "栈溢出 parse")
	if block == "" {
		t.Fatal("应召回刚提炼的经验")
	}
	for _, want := range []string{"历史经验", "必须用当前证据复验", "parse overflow"} {
		if !strings.Contains(block, want) {
			t.Fatalf("注入块缺少 %q：\n%s", want, block)
		}
	}
	// 不能把经验说成本任务的 finding。
	if strings.Contains(block, "已确认漏洞") && !strings.Contains(block, "假设") {
		t.Fatalf("经验块的措辞不应让人误以为是当前证据：\n%s", block)
	}
}

func TestRenderLearningsBlockEmpty(t *testing.T) {
	// nil store / 空库都必须安静跳过，不能影响规划 prompt。
	if got := renderLearningsBlock(nil, 1, "x"); got != "" {
		t.Fatalf("nil store 应返回空，得到 %q", got)
	}
}

func TestRenderEvolutionBlock(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()

	const marker = "__test_agent_overlay__"
	cleanup := func() { _, _ = d.Exec(`DELETE FROM prompt_overlays WHERE content LIKE $1`, "%"+marker+"%") }
	cleanup()
	defer cleanup()
	if _, err := d.Exec(`INSERT INTO prompt_overlays(scope, content, active) VALUES ('all', $1, true)`,
		"遇到栈溢出线索时先检查无界 strcpy "+marker); err != nil {
		t.Fatal(err)
	}
	block := renderEvolutionBlock(d.Exploration(1), "planner")
	if block == "" {
		t.Fatal("应注入活跃的自我进化提示")
	}
	for _, want := range []string{"自我进化提示", marker, "以证据为准"} {
		if !strings.Contains(block, want) {
			t.Fatalf("注入块缺少 %q：\n%s", want, block)
		}
	}
	if got := renderEvolutionBlock(nil, "planner"); got != "" {
		t.Fatalf("nil store 应返回空，得到 %q", got)
	}
}
