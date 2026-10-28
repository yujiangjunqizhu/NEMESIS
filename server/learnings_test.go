package server

import (
	"fmt"
	"testing"
	"time"

	"github.com/yujiangjunqizhu/nemesis/db"
)

// 任务进入终态时应自动提炼经验，不需要人工点按钮。这里直接调 Manager 的
// 状态写入，轮询数据库确认异步提炼完成。
func TestTaskTerminalTriggersLearningDistill(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()

	const marker = "__test_auto_distill__"
	cleanup := func() {
		_, _ = d.Exec(`DELETE FROM task_learnings WHERE title LIKE $1`, "%"+marker+"%")
	}
	cleanup()
	defer cleanup()

	tk, err := d.CreateTask("自动提炼 "+marker, "找栈溢出", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)
	if _, err := d.AddFinding(tk.ID, 0, "stack overflow", "auto distill "+marker, "high",
		"unbounded copy into stack buffer", "gdb: pc controlled", "worker", nil); err != nil {
		t.Fatal(err)
	}
	// AddFinding defaults to pending; distillation only takes confirmed/fixed/resolved.
	fs, _, err := d.ListFindingsPage(db.FindingFilter{TaskID: fmt.Sprint(tk.ID)}, 1, 10)
	if err != nil || len(fs) == 0 {
		t.Fatalf("findings: %v %+v", err, fs)
	}
	if _, err := d.SetFindingStatus(fs[0].ID, db.FindingConfirmed); err != nil {
		t.Fatal(err)
	}

	m := &Manager{pg: d}
	if err := m.SetTaskStatus(fmt.Sprint(tk.ID), "done"); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if ok, err := d.TaskLearningsDistilled(tk.ID); err == nil && ok {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("任务 done 后 5 秒内没有自动提炼经验")
}
