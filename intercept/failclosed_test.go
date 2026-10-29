package intercept

import (
	"errors"
	"testing"

	"github.com/yujiangjunqizhu/nemesis/db"
)

// failingSource simulates a database that cannot be read.
type failingSource struct{ err error }

func (f failingSource) ListInterceptRules() ([]db.InterceptRule, error) { return nil, f.err }

func (f failingSource) GetSetting(string) (string, bool, error) { return "", false, f.err }

// stubSource returns fixed data; used to check the corrupt-setting path.
type stubSource struct {
	rules   []db.InterceptRule
	setting string
	ok      bool
	err     error
}

func (s stubSource) ListInterceptRules() ([]db.InterceptRule, error) { return s.rules, s.err }

func (s stubSource) GetSetting(string) (string, bool, error) {
	return s.setting, s.ok, s.err
}

// 规则库读不到时，IsToolEnabled/Match 必须把错误交给调用方。曾经这里返回
// (false, nil)，guard 便按“该工具不进闸门”直接放行——数据库抖动等于安全门全开。
func TestRuleStoreFailureIsReported(t *testing.T) {
	boom := errors.New("db down")
	i := &Interceptor{src: failingSource{err: boom}, pending: newPendingManager()}

	if _, err := i.IsToolEnabled("Bash"); !errors.Is(err, boom) {
		t.Fatalf("IsToolEnabled 应返回读取错误，得到 %v", err)
	}
	if _, _, err := i.Match("Bash", []byte(`{"command":"id"}`)); !errors.Is(err, boom) {
		t.Fatalf("Match 应返回读取错误，得到 %v", err)
	}
}

// 设置值损坏（合法 JSON 之外的垃圾）时数据库本身是健康的：退回到默认名单，
// 而不是空集合——空集合会让所有工具都绕过规则。
func TestCorruptEnabledToolsFallsBackToDefaults(t *testing.T) {
	i := &Interceptor{
		src:     stubSource{rules: nil, setting: "{not json", ok: true},
		pending: newPendingManager(),
	}
	enabled, err := i.IsToolEnabled("Bash")
	if err != nil {
		t.Fatalf("设置损坏不该被当成读失败：%v", err)
	}
	if !enabled {
		t.Fatal("设置损坏时应回退到默认名单，Bash 必须在闸门内")
	}
}

// 正常读取时行为不变：规则命中返回 Decision，未命中返回 (false, nil)。
func TestMatchUnaffectedWhenStoreIsHealthy(t *testing.T) {
	i := &Interceptor{
		src: stubSource{
			rules: []db.InterceptRule{{
				ID: 1, Name: "block-bash", Enabled: true, Action: "deny",
				MatchTarget: "tool_name", MatchType: "regex", Pattern: "^Bash$",
			}},
			setting: `["Bash"]`, ok: true,
		},
		pending: newPendingManager(),
	}
	enabled, err := i.IsToolEnabled("Bash")
	if err != nil || !enabled {
		t.Fatalf("Bash 应启用：enabled=%v err=%v", enabled, err)
	}
	dec, matched, err := i.Match("Bash", nil)
	if err != nil || !matched || dec.Action != "deny" {
		t.Fatalf("应命中 deny 规则：dec=%+v matched=%v err=%v", dec, matched, err)
	}
	if _, matched, err := i.Match("Read", nil); err != nil || matched {
		t.Fatalf("Read 不应命中：matched=%v err=%v", matched, err)
	}
}
