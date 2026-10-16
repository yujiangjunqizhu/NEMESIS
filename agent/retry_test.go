package agent

import (
	"context"
	"errors"
	"iter"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

// fakeProvider 按脚本回放若干次流：第 n 次调用用 script[n]。
// 每次都把 calls 自增，好断言"到底重试了几次"。
type fakeProvider struct {
	script [][]llm.StreamEvent
	errs   []error // 与 script 等长；非 nil 表示这次流以该错误结束
	calls  int
}

func (f *fakeProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, errors.New("unused")
}

func (f *fakeProvider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	i := f.calls
	f.calls++
	return func(yield func(llm.StreamEvent, error) bool) {
		if i >= len(f.script) {
			return
		}
		for _, e := range f.script[i] {
			if !yield(e, nil) {
				return
			}
		}
		if f.errs != nil && i < len(f.errs) && f.errs[i] != nil {
			yield(llm.StreamEvent{}, f.errs[i])
		}
	}
}

func collect(t *testing.T, p llm.Provider) ([]llm.StreamEvent, error) {
	t.Helper()
	var got []llm.StreamEvent
	var lastErr error
	for e, err := range p.Stream(context.Background(), llm.CompletionRequest{}) {
		if err != nil {
			lastErr = err
			continue
		}
		got = append(got, e)
	}
	return got, lastErr
}

func noSleep() *RetryingProvider {
	return &RetryingProvider{
		Retries: DefaultStreamRetries,
		Backoff: func(int) time.Duration { return 0 },
		Label:   "test",
	}
}

var errEOF = errors.New("anthropic: Messages stream ended before message_stop: unexpected EOF")

// 这条是本次修复的正题：对话路径原先完全没有提交前重试，一次断流就把整轮对话打死。
// 提交前失败必须重放，并且**成功那次的内容要原样交出来**。
func TestRetryReplaysStreamWhenNothingCommitted(t *testing.T) {
	inner := &fakeProvider{
		script: [][]llm.StreamEvent{
			{{Type: llm.SEMessageStart}},                                  // 第一次：还没交付任何输出就断
			{{Type: llm.SETextDelta, Text: "hi"}, {Type: llm.SEMessageStop}}, // 第二次：成功
		},
		errs: []error{errEOF, nil},
	}
	p := noSleep()
	p.Inner = inner

	got, err := collect(t, p)
	if err != nil {
		t.Fatalf("重试后不该还报错：%v", err)
	}
	if inner.calls != 2 {
		t.Fatalf("应该重试一次（共 2 次调用），实际 %d 次", inner.calls)
	}
	if len(got) != 2 || got[0].Text != "hi" {
		t.Fatalf("内容应来自成功那次：%+v", got)
	}
}

// 一旦有内容交付出去，重放就会**重复模型输出**——所以必须停止重试、把错误如实冒泡。
func TestRetryStopsAfterOutputCommitted(t *testing.T) {
	inner := &fakeProvider{
		script: [][]llm.StreamEvent{
			{{Type: llm.SETextDelta, Text: "partial"}}, // 已交付一半才断
		},
		errs: []error{errEOF},
	}
	p := noSleep()
	p.Inner = inner

	got, err := collect(t, p)
	if err == nil {
		t.Fatal("已交付输出后不该重试成功，必须冒泡错误")
	}
	if inner.calls != 1 {
		t.Fatalf("不该重试，实际调用 %d 次", inner.calls)
	}
	if len(got) != 1 || got[0].Text != "partial" {
		t.Fatalf("已交付的内容必须原样交出去，不能吞掉：%+v", got)
	}
}

// 上下文过长 / 4xx 这类确定性失败，重放没有意义，只会白等。
func TestRetrySkipsNonRetryableErrors(t *testing.T) {
	for _, msg := range []string{
		"anthropic: prompt is too long",
		"openai: status 400 invalid request",
	} {
		inner := &fakeProvider{
			script: [][]llm.StreamEvent{{{Type: llm.SEMessageStart}}},
			errs:   []error{errors.New(msg)},
		}
		p := noSleep()
		p.Inner = inner
		if _, err := collect(t, p); err == nil {
			t.Errorf("%q 应冒泡错误", msg)
		}
		if inner.calls != 1 {
			t.Errorf("%q 不该重试，实际 %d 次", msg, inner.calls)
		}
	}
}

// 重试次数用尽后必须把错误交出去——吞掉它会变成"看似正常结束"的假成功。
func TestRetryGivesUpAndReportsError(t *testing.T) {
	inner := &fakeProvider{
		script: [][]llm.StreamEvent{
			{{Type: llm.SEMessageStart}},
			{{Type: llm.SEMessageStart}},
			{{Type: llm.SEMessageStart}},
		},
		errs: []error{errEOF, errEOF, errEOF},
	}
	p := noSleep()
	p.Inner = inner

	if _, err := collect(t, p); err == nil {
		t.Fatal("重试用尽后必须报错")
	}
	if inner.calls != DefaultStreamRetries+1 {
		t.Fatalf("应为 默认次数+1 = %d 次，实际 %d", DefaultStreamRetries+1, inner.calls)
	}
}

// 配置里把次数设成负数 = 明确关掉这层，构造时就不该包。
func TestForRetryConfigRespectsDisable(t *testing.T) {
	inner := &fakeProvider{}
	if got := ForRetryConfig(inner, RetryConfig{StreamAttempts: -1}, "t"); got != llm.Provider(inner) {
		t.Fatal("StreamAttempts<0 时应原样返回 inner")
	}
	if _, ok := ForRetryConfig(inner, RetryConfig{}, "t").(*RetryingProvider); !ok {
		t.Fatal("零值应包一层默认重试")
	}
}

// 固定间隔：配置给了 StreamInterval 就用它，不再走指数退避。
func TestStreamRetryPolicyFixedInterval(t *testing.T) {
	retries, backoff := StreamRetryPolicy(RetryConfig{StreamAttempts: 5, StreamInterval: 3 * time.Second})
	if retries != 5 {
		t.Fatalf("次数应为 5，实际 %d", retries)
	}
	if backoff(0) != 3*time.Second || backoff(9) != 3*time.Second {
		t.Fatal("固定间隔应每次都是 3s")
	}
}