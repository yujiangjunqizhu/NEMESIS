package db

import "testing"

// CountByState 替代了 /api/stats 里「把意图整批读进内存再数状态」的写法——那个端点
// 被 dashboard 和任务详情页每 5 秒各轮询一次。这个测试盯的是两者等价：按状态建节点，
// 分组计数必须和逐行统计的结果一致，包括 goals_total（原来取的是列表长度）。
func TestCountByStateMatchesRowTally(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("count by state", "按状态计数")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	addWithState := func(add func() (int64, error), state string) {
		t.Helper()
		id, err := add()
		if err != nil {
			t.Fatal(err)
		}
		if err := es.SetNodeState(id, state); err != nil {
			t.Fatal(err)
		}
	}
	for range 3 {
		addWithState(func() (int64, error) { return es.AddIntent(map[string]any{"summary": "运行中"}, 1, nil, "planner") }, "running")
	}
	for range 2 {
		addWithState(func() (int64, error) { return es.AddIntent(map[string]any{"summary": "待办"}, 1, nil, "planner") }, "open")
	}
	addWithState(func() (int64, error) { return es.AddIntent(map[string]any{"summary": "已完成"}, 1, nil, "planner") }, "done")
	for range 2 {
		addWithState(func() (int64, error) { return es.AddGoal(map[string]any{"summary": "达成"}, "planner") }, "met")
	}
	addWithState(func() (int64, error) { return es.AddGoal(map[string]any{"summary": "未达成"}, "planner") }, "open")

	// 参照实现：就是被替换掉的那段逐行统计。
	rowTally := func(kind string) map[string]int {
		t.Helper()
		nodes, err := es.ListByKind(kind, 100000)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]int{}
		for _, n := range nodes {
			out[n.State]++
		}
		return out
	}

	for _, kind := range []string{KindIntent, KindGoal} {
		want := rowTally(kind)
		got, err := es.CountByState(kind)
		if err != nil {
			t.Fatalf("CountByState(%s): %v", kind, err)
		}
		if len(got) != len(want) {
			t.Fatalf("%s 状态数 = %d，逐行统计 = %d（%v vs %v）", kind, len(got), len(want), got, want)
		}
		for state, wantN := range want {
			if got[state] != wantN {
				t.Errorf("%s 状态 %q = %d，逐行统计 = %d", kind, state, got[state], wantN)
			}
		}
	}

	intents, err := es.CountByState(KindIntent)
	if err != nil {
		t.Fatal(err)
	}
	if intents["running"] != 3 {
		t.Errorf("running 意图 = %d，期望 3", intents["running"])
	}
	goals, err := es.CountByState(KindGoal)
	if err != nil {
		t.Fatal(err)
	}
	if goals["met"] != 2 {
		t.Errorf("met 目标 = %d，期望 2", goals["met"])
	}
	// goals_total 原来是 len(ListByKind(KindGoal))，即所有状态之和。
	total := 0
	for _, n := range goals {
		total += n
	}
	if total != 3 {
		t.Errorf("目标总数 = %d，期望 3", total)
	}
}
