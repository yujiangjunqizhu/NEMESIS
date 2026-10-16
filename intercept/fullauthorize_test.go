package intercept

import (
	"context"
	"testing"

	"github.com/yujiangjunqizhu/nemesis/db"
)

// 「完全授权」是全放行开关，最危险的不是它放行了，而是它放行了却没留下痕迹——
// 那等于把审批体系整个静默关掉。这个测试盯的正是那一点：开关打开后 ask 不再
// 阻塞、返回放行，**并且**在 intercept_pending 里留下一条理由是「完全授权：自动
// 放行」的已决记录。
func TestFullAuthorizeAutoApprovesAndRecords(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	i := New(d)

	before := i.FullAuthorize()
	t.Cleanup(func() {
		_ = i.SetFullAuthorize(before)
	})
	if err := i.SetFullAuthorize(false); err != nil {
		t.Fatalf("关掉完全授权失败：%v", err)
	}
	if i.FullAuthorize() {
		t.Fatal("关掉之后 FullAuthorize 仍报 true")
	}
	if err := i.SetFullAuthorize(true); err != nil {
		t.Fatalf("打开完全授权失败：%v", err)
	}
	if !i.FullAuthorize() {
		t.Fatal("打开之后 FullAuthorize 仍报 false")
	}

	// convID=0 且 ctx 里没有 taskEmit：自动放行不该要求一个会话存在，
	// 后台渗透任务（没有对话）同样要能走这条路。
	dec := Decision{Action: "ask", Message: "测试用", RuleID: 0}
	const tool = "mcp__rea__extract_archive_test_full_authorize"
	allowed := i.HandleAsk(context.Background(), 0, dec, tool, []byte(`{"archive":"x"}`))
	if !allowed {
		t.Fatal("完全授权开启后 HandleAsk 仍返回拒绝")
	}

	var status, reason string
	err = d.QueryRow(`SELECT status, COALESCE(audit->>'decision_reason','')
		FROM intercept_pending WHERE tool_name=$1 ORDER BY id DESC LIMIT 1`, tool).Scan(&status, &reason)
	if err != nil {
		t.Fatalf("没有查到自动放行的记录（等于放行没留痕）：%v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE tool_name=$1`, tool) })

	if status != "allowed" {
		t.Errorf("记录状态 = %q，期望 allowed", status)
	}
	if reason != "完全授权：自动放行" {
		t.Errorf("记录理由 = %q，期望「完全授权：自动放行」——理由必须写明是自动过的，否则事后分不清人工与全放行", reason)
	}

	// 关掉之后必须立刻回到"要问人"：此时 HandleAsk 会阻塞等待决定，
	// 所以这里只断言开关状态，不真的调用（否则测试会挂住）。
	if err := i.SetFullAuthorize(false); err != nil {
		t.Fatalf("再次关掉失败：%v", err)
	}
	if i.FullAuthorize() {
		t.Fatal("关掉后 FullAuthorize 仍报 true——安全开关必须即时生效，不能等缓存失效")
	}
}
