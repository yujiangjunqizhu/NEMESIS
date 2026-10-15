package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/yujiangjunqizhu/nemesis/db"
)

// =====================================================================
// 逆向工作台：运行观察（LLDB）与符号还原
// =====================================================================
//
// observe-native-calls 是 REA 在 macOS 上唯一可用的动态能力：它把样本作为**子进程
// 启动**在 LLDB 下，在指定函数/方法入口下断点，记录每次命中时的参数寄存器与调用栈
// 回溯。它不提供自由的寄存器读写或单步——那是调试器会话，REA 明确要求 Linux /proc
// （见 rizin/RizinDebugSessionManager.ts 的 provider 说明）。
//
// 这条路径会真的执行样本，所以它不在登记时的探测计划里，只能由人显式发起。

const (
	observeDefaultDurationMS = 10_000
	observeMaxDurationMS     = 600_000
	observeDefaultMaxEvents  = 1_000
	observeMaxEventsLimit    = 100_000
	observeDefaultArgRegs    = 4
	observeMaxArgRegs        = 8
	observeMaxBacktrace      = 64
	demangleMaxSymbols       = 200
)

// observeBreakpoint mirrors REA's discriminated union. Only the fields belonging to
// the chosen kind are emitted: REA validates with strictObject, so sending `name`
// on an Objective-C breakpoint is a hard rejection.
type observeBreakpoint struct {
	Kind       string `json:"kind"`
	Name       string `json:"name,omitempty"`
	Module     string `json:"module,omitempty"`
	Selector   string `json:"selector,omitempty"`
	ClassName  string `json:"class_name,omitempty"`
	MethodType string `json:"method_type,omitempty"`
}

// observeRequest is the platform-side request. The bounded numbers are pointers so
// "absent" (take REA's default) is distinguishable from an explicit 0 — REA reads
// argument_registers=0 as "record none", which is a different request.
type observeRequest struct {
	Breakpoints []observeBreakpoint `json:"breakpoints"`
	Arguments   []string            `json:"arguments"`
	Environment map[string]string   `json:"environment"`
	// omitempty matters: REA validates this as a path, and an empty string is not
	// one — sending `"working_directory":""` is a hard invalid_request.
	WorkingDirectory  string `json:"working_directory,omitempty"`
	DurationMS        *int   `json:"duration_ms"`
	MaxEvents         *int   `json:"max_events"`
	ArgumentRegisters *int   `json:"argument_registers"`
	BacktraceFrames   *int   `json:"backtrace_frames"`
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func bounded(p *int, def, lo, hi int) int {
	if p == nil {
		return def
	}
	return clampInt(*p, lo, hi)
}

// observeCLIInput turns the request into exactly the object REA's schema accepts,
// with the bounded fields normalised into range.
func observeCLIInput(req *observeRequest) ([]byte, error) {
	in := observeRequest{
		Breakpoints:       req.Breakpoints,
		Arguments:         req.Arguments,
		Environment:       req.Environment,
		WorkingDirectory:  strings.TrimSpace(req.WorkingDirectory),
		DurationMS:        intp(bounded(req.DurationMS, observeDefaultDurationMS, 100, observeMaxDurationMS)),
		MaxEvents:         intp(bounded(req.MaxEvents, observeDefaultMaxEvents, 1, observeMaxEventsLimit)),
		ArgumentRegisters: intp(bounded(req.ArgumentRegisters, observeDefaultArgRegs, 0, observeMaxArgRegs)),
		BacktraceFrames:   intp(bounded(req.BacktraceFrames, 0, 0, observeMaxBacktrace)),
	}
	if in.Arguments == nil {
		in.Arguments = []string{}
	}
	if in.Environment == nil {
		in.Environment = map[string]string{}
	}
	return json.Marshal(in)
}

func intp(v int) *int { return &v }

// reverseObserveArtifact runs one bounded LLDB observation of the artifact.
//
// Deliberately not persisted as a probe: the run is parameterised (which functions
// to watch), so the newest-row-per-operation collapse would overwrite unrelated
// observations.
func (s *Server) reverseObserveArtifact(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, _ := pathInt(r, "id")
	a, err := pg.GetArtifact(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if a == nil {
		writeErr(w, 404, "产物不存在")
		return
	}
	if _, err := resolveArtifactPath(s.reverseRoot(), a.Path); err != nil {
		writeErr(w, 400, "产物路径已不在允许分析的目录内")
		return
	}

	var req observeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "无效的请求体")
		return
	}

	bps := make([]observeBreakpoint, 0, len(req.Breakpoints))
	for _, b := range req.Breakpoints {
		switch b.Kind {
		case "function":
			if strings.TrimSpace(b.Name) == "" {
				continue
			}
			bps = append(bps, observeBreakpoint{
				Kind: "function", Name: strings.TrimSpace(b.Name), Module: strings.TrimSpace(b.Module),
			})
		case "objc-method":
			if strings.TrimSpace(b.Selector) == "" {
				continue
			}
			mt := b.MethodType
			if mt != "instance" && mt != "class" {
				mt = "any"
			}
			bps = append(bps, observeBreakpoint{
				Kind: "objc-method", Selector: strings.TrimSpace(b.Selector),
				ClassName: strings.TrimSpace(b.ClassName), MethodType: mt,
			})
		}
	}
	if len(bps) == 0 {
		writeErr(w, 400, "至少需要一个断点（函数名或 Objective-C 选择器）")
		return
	}
	req.Breakpoints = bps

	input, err := observeCLIInput(&req)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	// 观察会把样本真的跑起来，所以给它比普通探测更宽的时限。
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()

	got, _ := s.runREAOp(ctx, a.ID, "observe-native-calls", "observe-native-calls", a.Path, string(input))
	writeJSON(w, 200, probeReply(got))
}

// reverseDemangleArtifact resolves Swift-mangled symbol names to readable ones.
// The caller supplies the names: demangling is a per-symbol follow-up on what the
// symbols view already shows, not a bulk probe.
func (s *Server) reverseDemangleArtifact(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, _ := pathInt(r, "id")
	a, err := pg.GetArtifact(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if a == nil {
		writeErr(w, 404, "产物不存在")
		return
	}
	var req struct {
		Symbols []string `json:"symbols"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "无效的请求体")
		return
	}
	syms := make([]string, 0, len(req.Symbols))
	for _, sym := range req.Symbols {
		if v := strings.TrimSpace(sym); v != "" {
			syms = append(syms, v)
		}
		if len(syms) >= demangleMaxSymbols {
			break // 别让命令行无限长
		}
	}
	if len(syms) == 0 {
		writeErr(w, 400, "缺少 symbols")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	got, _ := s.runREAOp(ctx, a.ID, "demangle-swift", "demangle-swift", a.Path, syms...)
	writeJSON(w, 200, probeReply(got))
}

// probeReply is the shape the interactive endpoints return: the same three-state
// status the probe rows use, plus the raw payload for the UI to render.
func probeReply(p *db.ArtifactProbe) map[string]any {
	return map[string]any{
		"status":      p.Status,
		"message":     p.Message,
		"code":        p.Code,
		"remediation": p.Remediation,
		"provider":    p.Provider,
		"payload":     json.RawMessage(p.Payload),
	}
}
