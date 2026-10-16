package server

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/yujiangjunqizhu/nemesis/config"
	"github.com/yujiangjunqizhu/nemesis/db"
)

// =====================================================================
// 函数级批量审计：危险调用点索引
// =====================================================================
//
// 「漏洞挖掘」的静态一半是系统性的，不是直觉性的：先按导入表把敏感 API 的全部
// 调用点列出来，智能体再对这些地址批量反编译、按清单过函数——而不是凭感觉挑
// 两个函数看一眼。这个端点做前一半（索引）；后一半交给已有的 REA 工具
// （batch_decompile，智能体经 MCP 会话发起）。
//
// 数据全部来自 REA，平台只聚合排序。实测打通的调用链：
//   search_procedures / search_strings（外部符号 "KERNEL32.DLL::CreateProcessW"）
//   → xrefs --address <那个名字> → 调用点地址列表
//
// 性能：必须走 MCP 会话。CLI 一次一进程、每次都让 Ghidra 重新导入分析（实测
// 30 秒/次），九组查询必超时；会话里 Ghidra 只导入一次，九组 1.2 秒跑完。

// dangerPattern 按后果分组描述敏感 API，组名直接给智能体当审计方向。
var dangerPatterns = []struct {
	Group string
	Re    *regexp.Regexp
}{
	{"进程注入/代码执行", regexp.MustCompile(`CreateRemoteThread|WriteProcessMemory|NtWriteVirtualMemory|SetThreadContext|NtCreateThreadEx|QueueUserAPC`)},
	{"进程创建", regexp.MustCompile(`CreateProcess|WinExec|ShellExecute|posix_spawn|popen`)},
	{"动态库加载", regexp.MustCompile(`LoadLibrary|GetProcAddress|dlopen|dlsym`)},
	{"内存属性修改", regexp.MustCompile(`VirtualAlloc|VirtualProtect|mprotect`)},
	{"注册表持久化", regexp.MustCompile(`RegSetValue|RegCreateKey|RegDeleteValue`)},
	{"网络外联", regexp.MustCompile(`WSAStartup|InternetOpen|URLDownload|WinHttpOpen`)},
	{"凭据/加密", regexp.MustCompile(`CryptProtectData|CryptUnprotectData|BCryptEncrypt|CryptEncrypt|CredWrite`)},
	{"反调试/反分析", regexp.MustCompile(`IsDebuggerPresent|CheckRemoteDebuggerPresent|NtQueryInformationProcess`)},
	{"提权", regexp.MustCompile(`AdjustTokenPrivileges|LookupPrivilegeValue|OpenProcessToken|Impersonate`)},
}

// auditHit 是一个敏感 API 及其全部调用点。
type auditHit struct {
	API      string   `json:"api"`
	Group    string   `json:"group"`
	External string   `json:"external"` // REA 的外部符号名（"KERNEL32.DLL::Xxx"）
	Callers  []string `json:"callers"`  // 调用点地址，升序
}

type auditIndex struct {
	ArtifactID int64      `json:"artifact_id"`
	Groups     []string   `json:"groups"`
	Hits       []auditHit `json:"hits"`
	Errors     []string   `json:"errors,omitempty"`
}

// reaUnavailableError carries REA's structured refusal text to the audit loop.
type reaUnavailableError struct{ Msg string }

func (e *reaUnavailableError) Error() string { return e.Msg }

// reaSessionCall invokes one REA tool over the platform's persistent MCP session,
// making sure the session has `path` bound first（后端重启后 REA 会报 "No app is
// open"；open_binary 对已绑目标幂等）。
//
// tool 是裸名（如 "xrefs"）；args 原样透传。信封里的 error 对象与裸错误都转成
// error 让上层记录后继续；裸 {"result": …}（open_binary）不算失败。
func (s *Server) reaSessionCall(ctx context.Context, path, tool string, args map[string]any) (json.RawMessage, error) {
	pg := s.m.pg
	var target *db.MCPServer
	servers, err := pg.ListMCP()
	if err != nil {
		return nil, err
	}
	for _, m := range servers {
		if m.Name == "rea" && m.Enabled {
			target = m
			break
		}
	}
	if target == nil {
		return nil, &reaUnavailableError{Msg: "rea MCP 服务器未启用"}
	}

	sess, err := s.consoleSession(target)
	if err != nil {
		return nil, &reaUnavailableError{Msg: "连接 rea MCP 失败：" + err.Error()}
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()

	callCtx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()

	ts, err := sess.cl.Tools(callCtx)
	if err != nil {
		s.dropConsoleSession(target.ID, sess)
		return nil, &reaUnavailableError{Msg: "枚举 REA 工具失败：" + err.Error()}
	}
	ensure := func(name string) (actool.CoreTool, bool) {
		for _, t := range ts {
			if t.Name() == "mcp__rea__"+name {
				return t, true
			}
		}
		return nil, false
	}
	call := func(t actool.CoreTool, a map[string]any) (string, error) {
		raw, _ := json.Marshal(a)
		res, err := t.Call(callCtx, raw, &actool.ToolContext{
			WorkingDir: config.BaseDir(), AgentID: "re-audit", MaxOutputChars: 400_000,
		})
		if err != nil {
			return "", err
		}
		var b strings.Builder
		for _, c := range res.Content {
			b.WriteString(c.Text)
		}
		return b.String(), nil
	}

	// 绑定目标（幂等）。
	if ob, ok := ensure("open_binary"); ok {
		if _, err := call(ob, map[string]any{"path": filepath.ToSlash(path)}); err != nil {
			return nil, &reaUnavailableError{Msg: "open_binary 失败：" + err.Error()}
		}
	}

	found, ok := ensure(tool)
	if !ok {
		return nil, &reaUnavailableError{Msg: "REA 没有 " + tool + " 工具"}
	}
	out, err := call(found, args)
	if err != nil {
		return nil, &reaUnavailableError{Msg: tool + " 调用失败：" + err.Error()}
	}

	var env struct {
		Error *struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
		Result *struct{} `json:"result"`
		Code   string    `json:"code"`
		// Normalized 只在此工具返回证据信封时存在；裸 {"result": …} 工具没有它。
		Normalized json.RawMessage `json:"normalized_result"`
		Message    string          `json:"message"`
	}
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		// 非 JSON：REA 偶尔直接吐说明文本。这不是证据，当失败处理。
		return nil, &reaUnavailableError{Msg: tool + " 返回无法解析：" + firstLine(out, 120)}
	}
	switch {
	case env.Error != nil:
		return nil, &reaUnavailableError{Msg: tool + "：" + firstNonEmpty(env.Error.Message, env.Error.Code)}
	case env.Result == nil && env.Code != "":
		return nil, &reaUnavailableError{Msg: tool + "：" + firstNonEmpty(env.Message, env.Code)}
	}
	if len(env.Normalized) > 0 {
		// 证据信封：调用方要的是 normalized_result 本身。
		return env.Normalized, nil
	}
	return json.RawMessage(out), nil
}

// WarmREASession 让 rea MCP 会话提前把 target 导入并分析完。
//
// Ghidra 冷启动约 30 秒（headless 导入 + auto-analysis）。审计/面板这类请求如果
// 撞上冷启动，会被 Next 开发代理的 30 秒 header 超时掐断——所以预热不能在请求里
// 做：登记/重探测成功后在后台调一次，等审计请求到达时会话已是热的。
// 失败只记日志：预热是优化，不该让登记失败。
func (s *Server) WarmREASession(artifactPath string) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	go func() {
		// 大产物（132MB 的 Framework、213MB 的 asar）Ghidra 首次分析要几分钟，
		// 所以给足预算：外层 20 分钟、内层 deadline 15 分钟。
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
		defer cancel()
		deadline := time.Now().Add(15 * time.Minute)
		for {
			_, err := s.reaSessionCall(ctx, artifactPath, "search_procedures", map[string]any{
				"pattern": ".", "mode": "regex",
			})
			if err == nil {
				log.Printf("[audit] REA 会话已预热：%s", artifactPath)
				return
			}
			if time.Now().After(deadline) || ctx.Err() != nil {
				log.Printf("[audit] REA 会话预热未完成（不影响功能，首次审计会变慢）：%v", err)
				return
			}
			select {
			case <-ctx.Done():
			case <-time.After(10 * time.Second):
			}
		}
	}()
}

// reverseAuditIndex builds the dangerous-call-site index for one artifact.
//
// 每组失败不拖垮整份索引：原因记进 Errors，其余照常出。
// 前提：会话已热（见 WarmREASession）。若仍冷，预热探测会等最多 2 分钟——
// 经 Next 代理的请求会被代理的 30 秒超时掐断，直连后端则能等到。
func (s *Server) reverseAuditIndex(w http.ResponseWriter, r *http.Request) {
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

	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Minute)
	defer cancel()

	// 预热探测：正常情况下登记/重探测时的后台预热（WarmREASession）已把会话备好，
	// 这里是毫秒级。若会话是冷的（后端刚重启且没重新登记），等最多 2 分钟——
	// 但经 Next 开发代理的请求会在 30 秒处被掐断，直连后端可以等到。
	deadline := time.Now().Add(2 * time.Minute)
	var probeReady bool
	for {
		probe, err := s.reaSessionCall(ctx, a.Path, "search_procedures", map[string]any{
			"pattern": ".", "mode": "regex",
		})
		if err == nil && len(probe) > 2 {
			probeReady = true
			break
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
		}
	}
	if !probeReady {
		writeJSON(w, 200, auditIndex{
			ArtifactID: id, Hits: []auditHit{},
			Errors: []string{"Ghidra 符号表未就绪（会话冷启动约 30 秒，或引擎不可用）。重新登记/重探测该产物可预热会话；直连后端 :8787 可等到预热完成。"},
		})
		return
	}

	idx := auditIndex{ArtifactID: id, Hits: []auditHit{}}
	seen := map[string]*auditHit{} // 外部符号 → 命中（一个 API 可能属多组）

	for _, dp := range dangerPatterns {
		idx.Groups = append(idx.Groups, dp.Group)

		// 1) 该组匹配到的外部符号（Ghidra 的过程符号，含导入的外部引用）。
		nr, err := s.reaSessionCall(ctx, a.Path, "search_procedures", map[string]any{
			"pattern": dp.Re.String(), "mode": "regex",
		})
		if err != nil {
			idx.Errors = append(idx.Errors, dp.Group+"："+err.Error())
			continue
		}
		log.Printf("[audit] 组 %q：原始返回 %d 字节（前 160：%s）", dp.Group, len(nr), firstLine(string(nr), 160))
		type found struct {
			Address string `json:"address"`
			Value   string `json:"value"`
		}
		var syms []found
		if err := json.Unmarshal(nr, &syms); err != nil {
			idx.Errors = append(idx.Errors, dp.Group+"：结果无法解析（"+err.Error()+"）")
			continue
		}

		// 2) 逐个外部符号：先解析成 REA 的编码地址（EXTERNAL:0x…），再查调用点。
		//    xrefs 的 address 只收十六进制/编码地址，不收符号名——MCP 的 schema 比
		//    CLI 严格（实测：同名 CLI 接受、MCP 报 invalid_format）。
		for _, sym := range syms {
			name := sym.Value
			if name == "" {
				continue
			}
			hit, ok := seen[name]
			if !ok {
				anr, err := s.reaSessionCall(ctx, a.Path, "procedure_address", map[string]any{
					"procedure": name,
				})
				if err != nil {
					continue
				}
				var encoded string
				if json.Unmarshal(anr, &encoded) != nil || encoded == "" {
					continue
				}
				nr, err := s.reaSessionCall(ctx, a.Path, "xrefs", map[string]any{"address": encoded})
				if err != nil {
					log.Printf("[audit] %s（%s）xrefs 失败：%v", name, encoded, err)
					continue // 单个符号失败不影响其它
				}
				var addrs []string
				if json.Unmarshal(nr, &addrs) != nil || len(addrs) == 0 {
					continue // 无调用点（如只被动态解析）
				}
				log.Printf("[audit] %s → %d 个调用点", name, len(addrs))
				sort.Strings(addrs)
				hit = &auditHit{API: apiName(name), External: name, Callers: addrs}
				seen[name] = hit
			}
			// 同一 API 落多组：组名并进去，命中只存一份。
			if !strings.Contains(hit.Group, dp.Group) {
				if hit.Group == "" {
					hit.Group = dp.Group
				} else {
					hit.Group += "、" + dp.Group
				}
			}
		}
	}

	for _, h := range seen {
		idx.Hits = append(idx.Hits, *h)
	}
	// 按调用点数降序：调用最多的排前面，审计从最值得看的地方开始。
	sort.Slice(idx.Hits, func(i, j int) bool { return len(idx.Hits[i].Callers) > len(idx.Hits[j].Callers) })
	if idx.Hits == nil {
		idx.Hits = []auditHit{}
	}
	writeJSON(w, 200, idx)
}

// apiName 从 "KERNEL32.DLL::CreateProcessW" 取出 "CreateProcessW"。
func apiName(external string) string {
	if i := strings.Index(external, "::"); i >= 0 {
		return external[i+2:]
	}
	return external
}
