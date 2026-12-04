package server

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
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
//   search_procedures（正则匹配过程/导入名，结果里带可用的 address）
//   → xrefs --address <该 address> → 调用点地址列表
//
// 性能：必须走 MCP 会话。CLI 一次一进程、每次都让 Ghidra 重新导入分析（实测
// 30 秒/次），九组查询必超时；会话里 Ghidra 只导入一次，九组 1.2 秒跑完。

// dangerPattern 按后果分组描述敏感 API，组名直接给智能体当审计方向。
var dangerPatterns = []struct {
	Group string
	Re    *regexp.Regexp
}{
	{"进程注入/代码执行", regexp.MustCompile(`CreateRemoteThread|WriteProcessMemory|NtWriteVirtualMemory|SetThreadContext|NtCreateThreadEx|QueueUserAPC`)},
	{"进程创建", regexp.MustCompile(`CreateProcess|WinExec|ShellExecute|posix_spawn|(^|[^A-Za-z0-9])popen([^A-Za-z0-9]|$)`)},
	{"动态库加载", regexp.MustCompile(`LoadLibrary|GetProcAddress|dlopen|dlsym`)},
	{"内存属性修改", regexp.MustCompile(`VirtualAlloc|VirtualProtect|mprotect`)},
	{"注册表持久化", regexp.MustCompile(`RegSetValue|RegCreateKey|RegDeleteValue`)},
	{"网络外联", regexp.MustCompile(`WSAStartup|InternetOpen|URLDownload|WinHttpOpen`)},
	{"凭据/加密", regexp.MustCompile(`CryptProtectData|CryptUnprotectData|BCryptEncrypt|CryptEncrypt|CredWrite`)},
	{"反调试/反分析", regexp.MustCompile(`IsDebuggerPresent|CheckRemoteDebuggerPresent|NtQueryInformationProcess`)},
	{"提权", regexp.MustCompile(`AdjustTokenPrivileges|LookupPrivilegeValue|OpenProcessToken|Impersonate`)},
	// Unix/macOS 目标走不到上面那批 Win32 API，但这几类才是它们真正的危险面：
	// 安装器/代理常用 AuthorizationExecuteWithPrivileges 或 NSTask 以管理员身份起子进程。
	{"提权（Unix）", regexp.MustCompile(`AuthorizationExecuteWithPrivileges|AuthorizationCreate|(^|[^A-Za-z0-9])(setuid|seteuid|setgid|setgroups)([^A-Za-z0-9]|$)`)},
	{"命令执行（Unix）", regexp.MustCompile(`(^|[^A-Za-z0-9])(system|execl|execlp|execle|execv|execvp|execve|posix_spawn|fork)([^A-Za-z0-9]|$)|NSTask::launch`)},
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

// reaEnvelopeError returns the failure text carried by a REA reply, or "" when
// the reply is not a failure. REA reports a failed tool as an ordinary reply
// holding an error object, so a caller that only checks the transport error
// will read a failure as success.
func reaEnvelopeError(out string) string {
	var env struct {
		Error *struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
		Result  *struct{} `json:"result"`
		Code    string    `json:"code"`
		Message string    `json:"message"`
	}
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		return ""
	}
	switch {
	case env.Error != nil:
		return firstNonEmpty(env.Error.Message, env.Error.Code)
	case env.Result == nil && env.Code != "":
		return firstNonEmpty(env.Message, env.Code)
	}
	return ""
}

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

	// 上限必须盖得住 REA 那边的分析超时（reaGhidraStartupTimeoutMS，平台注入默认 20 分钟）：
	// 比它短就等于永远切在 REA 还正常分析的中间。原来这里是 10 分钟，对上百 MB 的二进制
	// 不够——实测 132MB 的 Electron Framework：每次调用都在 10 分钟处被切断、会话被丢弃、
	// 下一次从头导入，预热跑满 25 分钟也收敛不了。
	//
	// 保留这层上限（而不是直接用 ctx）是为了兜住"调用方忘了设期限"的情形：持有会话期间
	// 挂着一个无期限的调用会把整条 REA 通道堵死。
	callCtx, cancel := context.WithTimeout(ctx, reaMaxCallBudget)
	defer cancel()
	if err := sess.acquire(callCtx); err != nil {
		return nil, &reaUnavailableError{Msg: "等待 rea 会话空闲超时：" + err.Error()}
	}
	defer sess.release()

	if _, err := sess.toolList(callCtx); err != nil {
		s.dropConsoleSession(target.ID, sess)
		return nil, &reaUnavailableError{Msg: "枚举 REA 工具失败：" + err.Error()}
	}
	ensure := func(name string) (actool.CoreTool, bool) {
		t, ok, err := sess.findTool(callCtx, "mcp__rea__"+name)
		if err != nil {
			s.dropConsoleSession(target.ID, sess)
			return nil, false
		}
		return t, ok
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

	// 绑定目标（幂等）。它的返回必须看：REA 在目标打不开时并不抛错，而是正常返回一个
	// 带 error 的信封（实测样本文件已被移走：target_unavailable … ENOENT）。以前这里把返回值
	// 丢掉，于是继续调后续工具，用户看到的是第二手的「No app is open」，而真正的原因
	// （文件不存在）被吞掉了。
	if ob, ok := ensure("open_binary"); ok {
		obOut, err := call(ob, map[string]any{"path": filepath.ToSlash(reaAnalyzablePath(s.dataDir, path))})
		if err != nil {
			return nil, &reaUnavailableError{Msg: "open_binary 失败：" + err.Error()}
		}
		if msg := reaEnvelopeError(obOut); msg != "" {
			return nil, &reaUnavailableError{Msg: "open_binary：" + msg}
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
		// REA 自己也会截断超大结果（实测 200k 字符处插入 "[N characters truncated]"），
		// 截断后的文本不是 JSON。把它和"真返回了说明文本"分开报，否则日志会误导。
		if strings.Contains(out, "characters truncated") {
			return nil, &reaUnavailableError{Msg: tool + " 返回被截断（结果过大，>200k 字符）"}
		}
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

// reaAnalyzablePath 把 REA 不能直接导入的目标换成可分析的等价路径。
//
// Ghidra v1 对 universal Mach-O 直接拒绝："cannot enforce the selected
// architecture when importing a universal Mach-O; analyze a thinned Mach-O
// slice instead." 平台的产物登记保留原始 fat 文件是对的（签名、分发身份都在
// 里面），但审计/对话走 REA 前必须先抽薄。切片按 源路径+大小+mtime+架构 缓存到
// data/rea-thin，同一产物只执行一次 lipo。
func reaAnalyzablePath(dataDir, path string) string {
	f, err := os.Open(path)
	if err != nil {
		return path
	}
	var magic [4]byte
	_, err = io.ReadFull(f, magic[:])
	f.Close()
	if err != nil {
		return path
	}
	be := binary.BigEndian.Uint32(magic[:])
	le := binary.LittleEndian.Uint32(magic[:])
	// FAT_MAGIC / FAT_CIGAM / FAT_MAGIC_64 / FAT_CIGAM_64，两种字节序都认。
	isFat := be == 0xcafebabe || be == 0xbebafeca || be == 0xcafebabf || be == 0xbfbafeca ||
		le == 0xcafebabe || le == 0xbebafeca || le == 0xcafebabf || le == 0xbfbafeca
	if !isFat {
		return path
	}

	arch := "arm64"
	if runtime.GOARCH == "amd64" {
		arch = "x86_64"
	}
	if out, err := exec.Command("lipo", "-archs", path).Output(); err == nil {
		archs := strings.Fields(string(out))
		if len(archs) > 0 && !slices.Contains(archs, arch) {
			arch = archs[0]
		}
	}

	st, err := os.Stat(path)
	if err != nil {
		return path
	}
	h := sha256.New()
	fmt.Fprintf(h, "%s|%d|%d|%s", path, st.Size(), st.ModTime().UnixNano(), arch)
	key := hex.EncodeToString(h.Sum(nil))[:16]
	dir := filepath.Join(dataDir, "rea-thin")
	cached := filepath.Join(dir, key+"-"+arch)
	if cs, err := os.Stat(cached); err == nil && cs.Size() > 0 {
		return cached
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return path
	}
	tmp := fmt.Sprintf("%s.tmp-%d", cached, os.Getpid())
	if err := exec.Command("lipo", "-thin", arch, "-output", tmp, path).Run(); err != nil {
		os.Remove(tmp)
		log.Printf("[rea] 抽取 %s 切片失败，回退原路径：%v", arch, err)
		return path
	}
	if err := os.Rename(tmp, cached); err != nil {
		os.Remove(tmp)
		return path
	}
	log.Printf("[rea] universal Mach-O 已抽薄为 %s 切片：%s", arch, cached)
	return cached
}

// WarmREASession 让 rea MCP 会话提前把 target 导入并分析完。
//
// Ghidra 冷启动约 30 秒（headless 导入 + auto-analysis）。审计/面板这类请求如果
// 撞上冷启动，会被 Next 开发代理的 30 秒 header 超时掐断——所以预热不能在请求里
// 做：登记/重探测成功后在后台调一次，等审计请求到达时会话已是热的。
// 失败只记日志：预热是优化，不该让登记失败。
// reaCallTimedOut 判断一次 REA 会话调用的失败是否属于"超时"。
//
// 两边的超时都要认：平台这边是 context.DeadlineExceeded，REA 那边是
// provider_timeout（它自己的引擎分析超时）。这两种都意味着"这次分析已经白跑了"，
// 与"会话没建起来"这类廉价失败要区别对待——前者重试是纯浪费，后者才值得。
func reaCallTimedOut(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return true
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "deadline exceeded") ||
		strings.Contains(s, "provider_timeout") ||
		strings.Contains(s, "took too long")
}

func (s *Server) WarmREASession(artifactPath string) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	go func() {
		// 预算必须盖得住 REA 那边的分析超时（reaGhidraStartupTimeoutMS，默认注入 20 分钟）：
		// 内层期限比它短，就会在 REA 还正常工作时先放弃，预热永远完不成。
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
		defer cancel()
		deadline := time.Now().Add(22 * time.Minute)
		for {
			_, err := s.reaSessionCall(ctx, artifactPath, "binary_session", map[string]any{})
			if err == nil {
				log.Printf("[audit] REA 会话已预热：%s", artifactPath)
				return
			}
			if time.Now().After(deadline) || ctx.Err() != nil {
				log.Printf("[audit] REA 会话预热未完成（不影响功能，首次审计会变慢）：%v", err)
				return
			}
			// **超时不要重试**。一次调用里包含"导入 + 分析"，超时意味着这次分析已经白跑了；
			// 立刻重试只会丢弃已有进度、从头再来一遍（实测：132MB 的样本就是这样跑满 25 分钟
			// 也没收敛）。真正值得重试的是"会话还没建起来"这类廉价失败。
			if reaCallTimedOut(err) {
				log.Printf("[audit] REA 会话预热超时，不再重试（该样本的分析超出当前预算）：%v", err)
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
		// 每次探测单独给一个**短**预算：热会话是毫秒级返回的，探测存在只是为了确认
		// "会话在不在"。用整个请求预算（4 分钟）会让冷的大产物把用户按在这里干等——
		// 实测 132MB 的框架要等满 4 分钟才拿到一句"引擎还没就绪"，而这句话 45 秒就能给。
		// 探测用 binary_session 而不是 search_procedures(".")：后者会把上万条过程名
		// 一次吐出来，超过 REA 的 200k 截断阈值，正文被切成非法 JSON——于是引擎明明
		// 已经热了，审计却永远判定"还没就绪"（实测踩到）。binary_session 只回绑定目标
		// 与能力摘要，输出恒定很小。
		pctx, pcancel := context.WithTimeout(ctx, 45*time.Second)
		probe, err := s.reaSessionCall(pctx, a.Path, "binary_session", map[string]any{})
		pcancel()
		if err == nil && len(probe) > 2 {
			probeReady = true
			break
		}
		// 探测失败以前完全不可见：审计只会等满 2 分钟然后说"引擎还没就绪"，日志里
		// 一个字都没有，没法判断是冷启动、会话被别的调用占着、还是 REA 报错。
		if err != nil {
			log.Printf("[audit] 预热探测失败：%v", err)
		} else {
			log.Printf("[audit] 预热探测返回过短（%d 字节）", len(probe))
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
		// 这条提示原先写"会话冷启动约 30 秒"，对上百 MB 的产物是误导：那种体积的产物
		// 光 Ghidra 自动分析就要几十分钟（实测 132MB 的 Electron Framework 跑过 34 分钟
		// 仍未结束），等 30 秒当然什么都没有。所以这里按体积把话说明白，并指出哪些功能
		// 不受影响——「结构」页签走的是 objdump，不需要引擎。
		size := float64(a.SizeBytes) / (1024 * 1024)
		writeJSON(w, 200, auditIndex{
			ArtifactID: id, Hits: []auditHit{},
			Errors: []string{fmt.Sprintf(
				"分析引擎还没就绪（该产物 %.1f MB）。这条路径要先把产物导入 Ghidra 并跑完自动分析，"+
					"耗时随体积增长——中小样本通常数秒到几分钟，但上百 MB 的二进制可能几十分钟或更久。"+
					"不受影响的是「结构」页签：段表/节表/符号走 objdump，不需要引擎，可以先看那些。"+
					"重新登记或重探测该产物会在后台预热会话，预热完成后这里的审计就是秒级。", size)},
		})
		return
	}

	idx := auditIndex{ArtifactID: id, Hits: []auditHit{}}
	seen := map[string]*auditHit{} // 外部符号 → 命中（一个 API 可能属多组）

	for _, dp := range dangerPatterns {
		idx.Groups = append(idx.Groups, dp.Group)

		// 1) 该组匹配到的外部符号（Ghidra 的过程符号，含导入的外部引用）。
		nr, err := s.reaSessionCall(ctx, a.Path, "search_procedures", map[string]any{
			"pattern": dp.Re.String(), "mode": "regex", "case_sensitive": true,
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

		// 2) 逐个符号查调用点。搜索结果的 address 就是 xrefs 能吃的编码地址（内部过
		//    程 0x…，导入 EXTERNAL:0x…），不需要再走 procedure_address——那条路对
		//    Mach-O 的导入名会报 invalid_request（实测），于是 macOS/Security 这类
		//    目标永远查不到调用点。同一个导入会有两条记录（带库前缀的 EXTERNAL 与
		//    裸名代码地址），按 API 短名合并调用点：通常只有裸名那条有 xref。
		var groupKeys []string
		for _, sym := range syms {
			name := sym.Value
			if name == "" {
				continue
			}
			addr := sym.Address
			if addr == "" {
				continue
			}
			nr, err := s.reaSessionCall(ctx, a.Path, "xrefs", map[string]any{"address": addr})
			if err != nil {
				log.Printf("[audit] %s（%s）xrefs 失败：%v", name, addr, err)
				continue // 单个符号失败不影响其它
			}
			var addrs []string
			if json.Unmarshal(nr, &addrs) != nil || len(addrs) == 0 {
				continue // 无调用点（如只被动态解析）
			}
			key := apiName(name)
			hit, ok := seen[key]
			if !ok {
				hit = &auditHit{API: key, External: name, Callers: []string{}}
				seen[key] = hit
				groupKeys = append(groupKeys, key)
			}
			log.Printf("[audit] %s（%s）→ %d 个调用点", name, addr, len(addrs))
			hit.Callers = mergeAddrs(hit.Callers, addrs)
		}
		// 同一 API 落多组：组名并进去，命中只存一份。
		for _, key := range groupKeys {
			h := seen[key]
			if h == nil {
				continue
			}
			if !strings.Contains(h.Group, dp.Group) {
				if h.Group == "" {
					h.Group = dp.Group
				} else {
					h.Group += "、" + dp.Group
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
// 只有库/DLL 前缀（含 "/" 或 "."）才剥掉；"NSTask::launch" 这类 Objective-C
// 选择器保留类名，否则结果里只剩一个 "launch"，看不出是谁在起进程。
func apiName(external string) string {
	i := strings.Index(external, "::")
	if i < 0 {
		return external
	}
	if !strings.ContainsAny(external[:i], "/.") {
		return external
	}
	return external[i+2:]
}

// mergeAddrs 合并调用点、去重并排序。一个导入会同时以
// "libX.dylib::_foo"（EXTERNAL）与 "_foo"（裸名代码地址）两条过程名出现，
// 两条 xref 结果可能重叠。
func mergeAddrs(dst, addrs []string) []string {
	set := make(map[string]struct{}, len(dst)+len(addrs))
	for _, a := range dst {
		set[a] = struct{}{}
	}
	for _, a := range addrs {
		set[a] = struct{}{}
	}
	out := make([]string, 0, len(set))
	for a := range set {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}
