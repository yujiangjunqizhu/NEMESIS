package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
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
	// ConversationID 只用于把这次观察记回会话，好让它出现在面板的「运行」页签里。
	// 它不是 REA 的参数：observeCLIInput 会另建一个结构体逐字段挑给 CLI，这个字段到不了 REA。
	ConversationID int64 `json:"conversation_id,omitempty"`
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
// normalizeMachOFunctionName 去掉 Mach-O C 符号的前导下划线。
//
// LLDB 用不带下划线的名字解析本程序的符号（实测 `b main` 命中 `_main`，`b _main`
// 得到 pending），而符号表、nm、objdump 显示的都带下划线。用户从「结构」页签复制
// `_main` 过来必然解析失败，面板只会显示"断点未解析"——这个坑不该让每个用户踩一次。
// 双下划线（__stack_chk_fail）与 Itanium C++ 修饰名（_Z...）保持原样。
func normalizeMachOFunctionName(name string) string {
	if strings.HasPrefix(name, "__") || strings.HasPrefix(name, "_Z") {
		return name
	}
	if len(name) > 1 && strings.HasPrefix(name, "_") {
		return name[1:]
	}
	return name
}

// Sandbox policies for 受控运行. The sample is executed for real, so the default is
// the tightest policy that still lets a normal CLI program run: network denied,
// writes confined to the system temp directory (including the per-run working
// directory and the target's captured stdout/stderr).
const (
	observeSandboxOff        = "off"
	observeSandboxNetworkOff = "network-off"
	observeSandboxReadOnly   = "read-only"
)

// observeSandboxProfile resolves a policy to a macOS sandbox-exec profile. An
// empty policy means read-only; "off" is explicit and returns an empty profile.
func observeSandboxProfile(policy string) (string, string, error) {
	policy = strings.ToLower(strings.TrimSpace(policy))
	if policy == "" {
		policy = observeSandboxReadOnly
	}
	switch policy {
	case observeSandboxOff, observeSandboxNetworkOff, observeSandboxReadOnly:
	default:
		return "", "", fmt.Errorf("未知的沙箱策略 %q（可选 off / network-off / read-only）", policy)
	}
	if policy == observeSandboxOff {
		return policy, "", nil
	}
	if runtime.GOOS != "darwin" {
		return "", "", fmt.Errorf("沙箱策略依赖 macOS sandbox-exec，当前平台不可用")
	}
	if _, err := exec.LookPath("sandbox-exec"); err != nil {
		return "", "", fmt.Errorf("系统缺少 sandbox-exec，无法启用沙箱；如确需关闭请显式选择 off")
	}
	profile, err := darwinSandboxProfile(policy)
	if err != nil {
		return "", "", err
	}
	return policy, profile, nil
}

// darwinSandboxProfile builds the SBPL text for a valid non-off policy. It is
// pure so tests (and the Linux host) can verify the generated profile without
// running on macOS.
func darwinSandboxProfile(policy string) (string, error) {
	if policy == observeSandboxNetworkOff {
		return `(version 1)(allow default)(deny network*)`, nil
	}
	// 只读：写操作只放行临时目录与标准设备。REA 的 LLDB 运行根目录在 TMPDIR 下，
	// 样本的 stdout/stderr 也是重定向到那里的文件，所以这两类必须可写。
	tmp := os.TempDir()
	paths := []string{tmp}
	if resolved, err := filepath.EvalSymlinks(tmp); err == nil && resolved != tmp {
		paths = append(paths, resolved)
	}
	var allow []string
	for _, dir := range paths {
		allow = append(allow, "(subpath "+strconv.Quote(dir)+")")
	}
	for _, dev := range []string{"/dev/null", "/dev/zero", "/dev/stdout", "/dev/stderr", "/dev/tty"} {
		allow = append(allow, "(literal "+strconv.Quote(dev)+")")
	}
	return `(version 1)(allow default)(deny network*)(deny file-write*)(allow file-write* ` +
		strings.Join(allow, " ") + `)`, nil
}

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
			name := strings.TrimSpace(b.Name)
			// 去掉前导下划线是 Mach-O 的约定；ELF 的 _start 等符号必须原样保留。
			if !strings.HasPrefix(strings.ToLower(a.Format), "elf") {
				name = normalizeMachOFunctionName(name)
			}
			bps = append(bps, observeBreakpoint{
				Kind: "function", Name: name, Module: strings.TrimSpace(b.Module),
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

	// 观察会把样本真的跑起来，时限必须盖得住请求的 duration_ms（上限 10 分钟）：
	// 固定 5 分钟会让所有超过 ~4.5 分钟的观察在 GDB 还没写出结果时就被取消。
	obsBudget := time.Duration(bounded(req.DurationMS, gdbObserveDefaultDurationMS, 100, observeMaxDurationMS))*time.Millisecond + 2*time.Minute
	ctx, cancel := context.WithTimeout(r.Context(), obsBudget)
	defer cancel()

	var got *db.ArtifactProbe
	// ELF 走 GDB：Linux 本机直接跑，macOS 由 runGDBObservation 路由进执行器。
	// PE 走外部 CDB wrapper；没有 wrapper 时明确报未配置。Mach-O 才交给 REA 的
	// LLDB，否则在 macOS 上会把非 Mach-O 误送进 LLDB 得到 capability_unavailable。
	switch {
	case runtime.GOOS == "linux" || strings.HasPrefix(strings.ToLower(a.Format), "elf"):
		got = s.runGDBObservation(ctx, a, &req, req.Breakpoints)
	case strings.HasPrefix(strings.ToLower(a.Format), "pe"):
		got = s.runWindowsObservation(ctx, a, &req, req.Breakpoints)
	default:
		got, _ = s.runREAOp(ctx, a.ID, "observe-native-calls", "observe-native-calls", a.Path, string(input))
	}
	// 结构化落库：静态/运行时地址、寄存器、调用栈都存下来，刷新后可查、可按函数聚合。
	// 失败也记一行的价值不大（没有事件），所以只存成功的载荷。
	if got != nil && got.Status == "ok" && len(got.Payload) > 0 {
		s.persistObservePayload(a.ID, got.Payload, got.EvidenceID)
	}
	// 手动观察记回会话：否则面板「运行」页签只列得出智能体自己发起的那几次，用户手动
	// 跑出来的寄存器一刷新就没了——看着就像"没东西"。
	if req.ConversationID > 0 {
		s.recordObserveRun(pg, req.ConversationID, a.ID, string(input), got)
	}
	writeJSON(w, 200, probeReply(got))
}

// recordObserveRun appends one manual observation to the conversation as a
// tool_use/tool_result pair, which is exactly what pgConversationREA pairs up to
// build the panel's 运行 list. Written as the REA tool name it really is, so the
// timeline shows it as a REA call rather than a mystery entry.
//
// 失败也要记：面板对失败记录会渲染出原因（断点解析不到 / 样本没跑到 / 引擎不可用），
// 那是有用的结论；丢掉它等于让用户以为这次观察根本没发生。
func (s *Server) recordObserveRun(pg *db.DB, convID, artifactID int64, args string, got *db.ArtifactProbe) {
	c, err := pg.GetConversation(convID)
	if err != nil || c == nil {
		return
	}
	// 只在会话确实绑着这个产物时记，避免把观察挂到无关的对话上。
	if c.ArtifactID == nil || *c.ArtifactID != artifactID {
		return
	}

	useID := fmt.Sprintf("manual-observe-%d-%d", artifactID, time.Now().UnixNano())
	summary := "手动运行观察"
	if got != nil && got.Status != "ok" {
		summary += "（失败：" + firstNonEmpty(got.Message, got.Code, "未知原因") + "）"
	}
	if _, err := pg.AppendConvActivity(convID, db.Activity{
		Kind: "tool_use", Tool: "mcp__rea__observe_native_calls", ToolUseID: useID,
		Summary: summary, Detail: args,
	}); err != nil {
		return
	}

	// tool_result 的 Detail 要是 reaToolResult 认得的信封：成功给 normalized_result，
	// 失败给 code/message。自造别的形状会让面板解析不出东西、退回一片空白。
	detail := ""
	isError := true
	switch {
	case got == nil:
		detail = `{"code":"error","message":"观察没有返回结果"}`
	case got.Status == "ok" && len(got.Payload) > 0:
		detail = `{"normalized_result":` + string(got.Payload) + `}`
		isError = false
	default:
		b, _ := json.Marshal(map[string]string{
			"code":    firstNonEmpty(got.Code, got.Status),
			"message": firstNonEmpty(got.Message, "观察未取得结果"),
		})
		detail = string(b)
	}
	_, _ = pg.AppendConvActivity(convID, db.Activity{
		Kind: "tool_result", ToolUseID: useID, IsError: isError, Detail: detail,
	})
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
