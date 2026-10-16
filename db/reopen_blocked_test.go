package db

import "testing"

// 批量重跑 blocked 意图时，调用方需要一份「到底重开了哪些」的撤销日志，用来在后续
// 步骤（admitTask）失败时把意图放回原样。这份日志以前是「把本任务全部意图读回来
// （上限一百万）再筛 state='blocked'」得到的；现在由 UPDATE ... RETURNING 直接给出。
//
// 这个测试盯住两件事：返回的集合正好是被改动的那些（且带上了各自的 blocked_reason），
// 以及非 blocked 的意图一条都不能被碰。
func TestReopenBlockedIntentsReturnsExactUndoLog(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("reopen blocked", "批量重开撤销日志")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	add := func(state, reason string) int64 {
		t.Helper()
		id, err := es.AddIntent(map[string]any{"summary": state}, 1, nil, "planner")
		if err != nil {
			t.Fatal(err)
		}
		if reason != "" {
			if err := es.SetIntentBlockedReason(id, reason); err != nil {
				t.Fatal(err)
			}
			return id
		}
		if err := es.SetNodeState(id, state); err != nil {
			t.Fatal(err)
		}
		return id
	}

	blockedWithReason := add("blocked", "上游 502")
	blockedNoReason := add("blocked", "")
	openID := add("open", "")
	runningID := add("running", "")
	doneID := add("done", "")

	reopened, err := es.ReopenBlockedIntents()
	if err != nil {
		t.Fatal(err)
	}

	if len(reopened) != 2 {
		t.Fatalf("重开了 %d 条，期望 2 条（blockedWithReason=%d blockedNoReason=%d）：%+v",
			len(reopened), blockedWithReason, blockedNoReason, reopened)
	}
	got := map[int64]string{}
	for _, it := range reopened {
		got[it.ID] = it.BlockedReason
	}
	if reason, ok := got[blockedWithReason]; !ok || reason != "上游 502" {
		t.Errorf("意图 %d 的 blocked_reason = %q（存在=%v），期望「上游 502」——撤销日志必须带上原由",
			blockedWithReason, reason, ok)
	}
	if reason, ok := got[blockedNoReason]; !ok || reason != "" {
		t.Errorf("无原由的 blocked 意图 %d 未按空串记入撤销日志：%q（存在=%v）", blockedNoReason, reason, ok)
	}

	// 被重开的两条现在是 open 且 blocked_reason 已清；其余三条一个字段都不该动。
	states, err := es.CountByState(KindIntent)
	if err != nil {
		t.Fatal(err)
	}
	if states["blocked"] != 0 {
		t.Errorf("重开后仍有 %d 条 blocked，期望 0", states["blocked"])
	}
	if states["open"] != 3 { // 原 open + 被重开的两条
		t.Errorf("open = %d，期望 3", states["open"])
	}
	if states["running"] != 1 || states["done"] != 1 {
		t.Errorf("running/done = %d/%d，期望 1/1——非 blocked 意图不该被重开碰到", states["running"], states["done"])
	}

	for _, id := range []int64{blockedWithReason, blockedNoReason} {
		var reason string
		if err := d.QueryRow(`SELECT COALESCE(blocked_reason,'') FROM exploration_nodes WHERE id=$1`, id).Scan(&reason); err != nil {
			t.Fatal(err)
		}
		if reason != "" {
			t.Errorf("意图 %d 重开后 blocked_reason = %q，期望已清空", id, reason)
		}
	}
	for id, want := range map[int64]string{openID: "open", runningID: "running", doneID: "done"} {
		var state string
		if err := d.QueryRow(`SELECT state FROM exploration_nodes WHERE id=$1`, id).Scan(&state); err != nil {
			t.Fatal(err)
		}
		if state != want {
			t.Errorf("非 blocked 意图 %d 的状态 = %q，期望 %q——重开不该碰到它", id, state, want)
		}
	}

	// 幂等：没有 blocked 了，再调一次应返回空日志。
	again, err := es.ReopenBlockedIntents()
	if err != nil {
		t.Fatal(err)
	}
	if len(again) != 0 {
		t.Errorf("再次调用返回 %d 条，期望 0（已无 blocked 意图）", len(again))
	}
}
