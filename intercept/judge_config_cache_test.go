package intercept

import (
	"testing"

	"github.com/yujiangjunqizhu/nemesis/db"
)

// Judge 会被每一次「没命中任何规则」的工具调用调到——也就是绝大多数工具调用。默认
// 配置下审查是关的（llm_judge_enabled=false），此时它读完配置就直接返回，后面没有
// LLM 调用去摊薄这几次 settings 点查，所以配置必须读一次就缓存住。
//
// 这个测试盯的是缓存与失效这对语义：缓存住（否则每次工具调用都回库），以及
// SetJudgeConfig / Invalidate 真的能让它失效（否则用户在界面上打开审查不会生效）。
func TestJudgeConfigCachedUntilInvalidated(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	i := New(d)

	// 这个键只有 judgeConfig 读，且本包/其它包没有测试依赖它；改完必须还原。
	orig, hadOrig, err := d.GetSetting(settingJudgeTimeoutSecs)
	if err != nil {
		t.Fatalf("读取原始 %s 失败：%v", settingJudgeTimeoutSecs, err)
	}
	t.Cleanup(func() {
		if hadOrig {
			_ = d.SetSetting(settingJudgeTimeoutSecs, orig)
		} else {
			_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, settingJudgeTimeoutSecs)
		}
		i.Invalidate()
	})

	if err := d.SetSetting(settingJudgeTimeoutSecs, "111"); err != nil {
		t.Fatalf("写入测试值失败：%v", err)
	}
	if got := i.judgeConfig().TimeoutSeconds; got != 111 {
		t.Fatalf("首次读取超时 = %d，期望 111", got)
	}

	// 绕过 SetJudgeConfig 直接改库：这正是"没有缓存"时会露出来的地方。
	if err := d.SetSetting(settingJudgeTimeoutSecs, "222"); err != nil {
		t.Fatalf("改库失败：%v", err)
	}
	if got := i.judgeConfig().TimeoutSeconds; got != 111 {
		t.Errorf("配置没有被缓存：读回 %d，期望仍是 111——说明每次工具调用都在回库读配置", got)
	}

	// 界面改配置走 SetJudgeConfig，必须让缓存失效，否则改了不生效。
	cfg := i.judgeConfig()
	cfg.TimeoutSeconds = 444
	if err := i.SetJudgeConfig(cfg); err != nil {
		t.Fatalf("SetJudgeConfig 失败：%v", err)
	}
	if got := i.judgeConfig().TimeoutSeconds; got != 444 {
		t.Errorf("SetJudgeConfig 之后读回 %d，期望 444——界面改了配置必须立刻生效", got)
	}

	// 规则 CRUD 走的是 Invalidate，它同样要清掉这份缓存。
	if err := d.SetSetting(settingJudgeTimeoutSecs, "333"); err != nil {
		t.Fatalf("改库失败：%v", err)
	}
	i.Invalidate()
	if got := i.judgeConfig().TimeoutSeconds; got != 333 {
		t.Errorf("Invalidate 之后读回 %d，期望 333", got)
	}
}
