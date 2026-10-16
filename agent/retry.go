package agent

import (
	"context"
	"iter"
	"log"
	"strings"
	"time"

	"github.com/Autumn-27/norma/llm"
)

// =====================================================================
// 同 provider 的「提交前安全窗口」重试
// =====================================================================
//
// SDK 的 doStream 只重试**建连阶段**（拿到 200 之前）。流一旦开始，中途断流、
// overloaded、流内 429 这类瞬时故障会直接冒泡成 model_error，零重试。
//
// 只要一个 token 都还没交给调用方（!committed），重放完全相同的请求就不会重复模型
// 输出、也不会重复工具副作用——这段时间窗内补一层退避重试，能把这类抖动挡在
// 「整轮工作重跑」之前。
//
// 这套判定原先只写在 server/task_llm.go 里，于是**只有任务路径**享受到了重试；
// 对话路径完全没有（实测：一次 `anthropic: Messages stream ended before message_stop:
// unexpected EOF` 直接打死了一轮跑了 82 步的对话，产出全丢）。所以把它提到这里，
// 由 RetryingProvider 统一给两条路径用。

// StreamEventCommitsOutput 判断一个流事件是否已经把输出交付给了调用方。
//
// 这是「能否安全重放」的分界线：一旦有内容交出去，重放就会重复模型输出甚至重复
// 触发工具副作用；在那之前重放是安全的。
func StreamEventCommitsOutput(event llm.StreamEvent) bool {
	switch event.Type {
	case llm.SETextDelta, llm.SEThinkingDelta, llm.SEToolInputJSON:
		return event.Text != ""
	case llm.SEToolUseStart, llm.SEMessageDelta, llm.SEMessageStop:
		return true
	default:
		return false
	}
}

// IsRetryableStreamError 判断「提交前的流失败」是否值得在同一 provider 上重放。
// 瞬时的传输中断 / 供应商过载 / 限流会自行恢复，可安全重试；三类不重试：
//   - 额度耗尽：交给 profile 故障转移处理，别在这里白烧重试
//   - 上下文过长：相同请求重放也没用，交给 harness 的 reactive 压缩兜底
//   - 4xx 确定性拒绝（400/401/403/404/422）：到哪个 provider 都一样会失败
func IsRetryableStreamError(err error) bool {
	if err == nil {
		return false
	}
	if IsQuotaExhaustedMessage(err.Error()) {
		return false
	}
	s := strings.ToLower(err.Error())
	if strings.Contains(s, "too long") || strings.Contains(s, "context length") ||
		strings.Contains(s, "context_length") || strings.Contains(s, "maximum context") ||
		strings.Contains(s, "status 413") {
		return false
	}
	for _, code := range []string{"status 400", "status 401", "status 403", "status 404", "status 422"} {
		if strings.Contains(s, code) {
			return false
		}
	}
	// 其余（传输 reset/EOF/timeout、408/429/5xx、流内 error 事件如 anthropic
	// overloaded_error 等）一律视为瞬时，允许重试。
	return true
}

// DefaultStreamRetries 是提交前安全窗口内对同一 provider 的默认重试次数。
const DefaultStreamRetries = 2

// DefaultStreamBackoff 是第 attempt 次重试前的默认退避（0.5s、1s…，上限 4s），
// 与 SDK 的指数梯度同风格但封顶更小，避免拖住收尾/取消响应。
func DefaultStreamBackoff(attempt int) time.Duration {
	return min(500*time.Millisecond*(1<<attempt), 4*time.Second)
}

// StreamRetryPolicy 解析一次调用用哪套重试参数：设了次数就用配置的（负数 = 关掉这层），
// 设了间隔就把指数退避换成固定间隔，两者都没设时用内置默认。
func StreamRetryPolicy(r RetryConfig) (retries int, backoff func(int) time.Duration) {
	retries, backoff = DefaultStreamRetries, DefaultStreamBackoff
	if r.StreamAttempts != 0 {
		retries = max(r.StreamAttempts, 0)
	}
	if r.StreamInterval > 0 {
		d := r.StreamInterval
		backoff = func(int) time.Duration { return d }
	}
	return retries, backoff
}

// Setting 关掉这层重试的用法：RetryConfig.StreamAttempts 传负数。这里把语义写清楚，
// 免得调用方以为 0 也是关闭（0 是"用默认次数"）。
func streamRetryDisabled(r RetryConfig) bool { return r.StreamAttempts < 0 }

// RetryingProvider 在 inner 之上补一层提交前重试。它实现的 llm.Provider 可以直接替换
// 原来的 provider，调用方（SDK 的会话循环）不需要知道这层存在。
type RetryingProvider struct {
	Inner   llm.Provider
	Retries int
	Backoff func(attempt int) time.Duration
	// Label 只用于日志，标明是谁在重试（如 "chat conv-3" / "task 17"）。
	Label string
}

// ForRetryConfig 是构造入口：按配置解析出次数与退避，并在配置明确关闭时原样返回 inner。
func ForRetryConfig(inner llm.Provider, r RetryConfig, label string) llm.Provider {
	if inner == nil || streamRetryDisabled(r) {
		return inner
	}
	retries, backoff := StreamRetryPolicy(r)
	if retries <= 0 {
		return inner
	}
	return &RetryingProvider{Inner: inner, Retries: retries, Backoff: backoff, Label: label}
}

// Complete 的重试是**无条件安全**的：非流式调用要么整体成功、要么整体失败，不存在
// "中途已交付输出"的问题，所以任何瞬时失败都可原样重放。
func (p *RetryingProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	for attempt := 0; ; attempt++ {
		msg, sr, usage, err := p.Inner.Complete(ctx, req)
		if err == nil || ctx.Err() != nil || attempt >= p.Retries || !IsRetryableStreamError(err) {
			return msg, sr, usage, err
		}
		delay := p.backoffOf(attempt)
		log.Printf("[llm-retry]%s 非流式调用失败，%v 后重试 (%d/%d): %v", p.label(), delay, attempt+1, p.Retries, err)
		if ctxDone(ctx, delay) {
			return msg, sr, usage, err
		}
	}
}

// Stream 包装 inner 的流：先把事件缓冲起来，直到确认「这次已经交出内容」为止。
// 在交出内容之前失败 → 退避后重放整条流；已交出内容后再失败 → 原样冒泡（重放会导致
// 重复输出）。
func (p *RetryingProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		for attempt := 0; ; attempt++ {
			committed := false
			var pending []llm.StreamEvent
			var streamErr error

			for event, err := range p.Inner.Stream(ctx, req) {
				if err != nil {
					streamErr = err
					break
				}
				if !committed && !StreamEventCommitsOutput(event) {
					pending = append(pending, event)
					continue
				}
				if !committed {
					for _, buffered := range pending {
						if !yield(buffered, nil) {
							return
						}
					}
					pending = nil
					committed = true
				}
				if !yield(event, nil) {
					return
				}
			}

			if streamErr != nil && !committed && ctx.Err() == nil &&
				attempt < p.Retries && IsRetryableStreamError(streamErr) {
				delay := p.backoffOf(attempt)
				log.Printf("[llm-retry]%s 提交前流失败，%v 后重试 (%d/%d): %v", p.label(), delay, attempt+1, p.Retries, streamErr)
				if ctxDone(ctx, delay) {
					// 退避期间被取消：把已缓冲的内容与错误原样交出去，由调用方收尾。
					for _, buffered := range pending {
						if !yield(buffered, nil) {
							return
						}
					}
					yield(llm.StreamEvent{}, streamErr)
					return
				}
				continue
			}

			// 不重试的情形（已提交、不可重试、次数用尽、ctx 取消）：缓冲内容先交付，
			// 再把错误如实冒泡——吞掉它会变成一个"看似正常结束"的假成功。
			for _, buffered := range pending {
				if !yield(buffered, nil) {
					return
				}
			}
			if streamErr != nil {
				yield(llm.StreamEvent{}, streamErr)
			}
			return
		}
	}
}

func (p *RetryingProvider) backoffOf(attempt int) time.Duration {
	if p.Backoff != nil {
		return p.Backoff(attempt)
	}
	return DefaultStreamBackoff(attempt)
}

func (p *RetryingProvider) label() string {
	if p.Label == "" {
		return ""
	}
	return " " + p.Label
}

// ctxDone 睡 d 后返回 false；中途被取消返回 true。
func ctxDone(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return true
	case <-time.After(d):
		return false
	}
}