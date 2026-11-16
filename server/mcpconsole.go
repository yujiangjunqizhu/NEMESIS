package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/yujiangjunqizhu/nemesis/config"
	"github.com/yujiangjunqizhu/nemesis/db"
)

// =====================================================================
// MCP 工具控制台：人直接调一个 MCP 工具
// =====================================================================
//
// 这跟"技能"不是一回事，两者面向不同的使用者：
//   - 技能是给 LLM 的说明书：agent 干活时调到它，才解锁那批工具，避免把 ~255 个
//     工具的说明一次性塞进每个 prompt。
//   - 这里是给人的：想单跑一个工具看它到底返回什么（排查、复核 agent 的结论、
//     或压根不想为此跑一整个 agent 回合烧 token）。
//
// 技能门控的动机对人不成立——人可以自己从列表里挑，不需要谁替他克制。

// mcpCallRequest is one manual invocation from the console.
type mcpCallRequest struct {
	Tool      string          `json:"tool"`
	Arguments json.RawMessage `json:"arguments"`
}

// mcpConsoleSession 是控制台为某个 MCP server 保活的一条连接。REA 这类服务器是**会话式**
// 的（先 open_binary 绑定目标，之后的分析工具作用于它），所以控制台的多次调用必须落在同一
// 个进程里；连接挂在服务端长生命周期 ctx 上，请求结束不会杀掉它。
type mcpConsoleSession struct {
	// sem (capacity 1) serializes calls: MCP connections are not concurrency-safe
	// and session state evolves in order. Unlike sync.Mutex, acquire honors ctx,
	// so a caller can give up instead of blocking forever behind a 25-minute
	// warm-up.
	sem         chan struct{}
	cl          mcpClient
	fingerprint string // 命令/参数/环境/传输变了就重建，避免拿着旧配置的连接

	// tools caches tools/list for this session. It is static for the life of the
	// connection; without it the audit loop re-enumerates on every symbol. byName
	// makes each tool lookup O(1) instead of scanning ~200 entries per call.
	toolsMu sync.Mutex
	tools   []actool.CoreTool
	byName  map[string]actool.CoreTool
}

func (s *mcpConsoleSession) acquire(ctx context.Context) error {
	select {
	case s.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *mcpConsoleSession) release() { <-s.sem }

func (s *mcpConsoleSession) toolList(ctx context.Context) ([]actool.CoreTool, error) {
	s.toolsMu.Lock()
	defer s.toolsMu.Unlock()
	if s.tools != nil {
		return s.tools, nil
	}
	ts, err := s.cl.Tools(ctx)
	if err != nil {
		return nil, err
	}
	s.tools = ts
	s.byName = make(map[string]actool.CoreTool, len(ts))
	for _, t := range ts {
		s.byName[t.Name()] = t
	}
	return ts, nil
}

// findTool returns the tool by its full MCP name (mcp__server__tool), caching the
// list on first use.
func (s *mcpConsoleSession) findTool(ctx context.Context, name string) (actool.CoreTool, bool, error) {
	if _, err := s.toolList(ctx); err != nil {
		return nil, false, err
	}
	s.toolsMu.Lock()
	defer s.toolsMu.Unlock()
	t, ok := s.byName[name]
	return t, ok, nil
}

// consoleFingerprint 覆盖所有会影响子进程的字段。
func consoleFingerprint(m *db.MCPServer) string {
	return strings.Join([]string{m.Transport, m.Command, string(m.Args), string(m.Env), m.URL},
		"\x00")
}

// mcpConnectTimeout bounds the initialize handshake. Aligned with the startup
// discovery budget; long enough for a cold `npx`/node start, short enough that a
// hung server can't block every other MCP session behind the global lock.
const mcpConnectTimeout = 90 * time.Second

// consoleSession 取（或建）某 server 的控制台会话。配置变了先关旧的；连接坏了由调用方
// 通过 dropConsoleSession 丢弃，下次自动重连。
func (s *Server) consoleSession(m *db.MCPServer) (*mcpConsoleSession, error) {
	fp := consoleFingerprint(m)
	// Fast path: reuse a live session with the same config.
	s.mcpSessionMu.Lock()
	if cur := s.mcpSessions[m.ID]; cur != nil && cur.fingerprint == fp {
		s.mcpSessionMu.Unlock()
		return cur, nil
	}
	lock := s.connectLockLocked(m.ID)
	s.mcpSessionMu.Unlock()

	// Serialize connects per server, not globally: a 90s handshake for one MCP must
	// not stall sessions for unrelated servers.
	lock.Lock()
	defer lock.Unlock()

	s.mcpSessionMu.Lock()
	if cur := s.mcpSessions[m.ID]; cur != nil {
		if cur.fingerprint == fp {
			s.mcpSessionMu.Unlock()
			return cur, nil
		}
		_ = cur.cl.Close()
		delete(s.mcpSessions, m.ID)
	}
	s.mcpSessionMu.Unlock()

	// 用服务端 ctx 建连接：exec.CommandContext 会在 ctx 结束时杀掉子进程，若挂在请求 ctx 上，
	// 一次调用返回就把会话状态一起带走了（这正是第一版的问题）。
	//
	// 但握手必须有上限：stdio 服务器可能卡在 initialize（ssh 少 BatchMode、npx 冷安装、
	// 远端不回包），而 s.ctx 没有 deadline。norma 的 stdio 客户端用 exec.Command（不受 ctx
	// 约束），所以握手超时只终止这次建连，不会影响已经起来的进程。
	base := s.ctx
	if base == nil {
		base = context.Background()
	}
	cctx, cancel := context.WithTimeout(base, mcpConnectTimeout)
	defer cancel()
	cl, err := connectMCP(cctx, m)
	if err != nil {
		return nil, err
	}
	sess := &mcpConsoleSession{cl: cl, fingerprint: fp, sem: make(chan struct{}, 1)}
	s.mcpSessionMu.Lock()
	if s.mcpSessions == nil {
		s.mcpSessions = map[int64]*mcpConsoleSession{}
	}
	s.mcpSessions[m.ID] = sess
	s.mcpSessionMu.Unlock()
	return sess, nil
}

// connectLockLocked returns the per-server connect mutex. Caller holds mcpSessionMu.
func (s *Server) connectLockLocked(id int64) *sync.Mutex {
	if s.mcpConns == nil {
		s.mcpConns = map[int64]*sync.Mutex{}
	}
	l := s.mcpConns[id]
	if l == nil {
		l = &sync.Mutex{}
		s.mcpConns[id] = l
	}
	return l
}

// Close closes every cached MCP connection. Called on backend shutdown: the norma
// stdio client uses exec.Command (not CommandContext), so cancelling s.ctx does
// not kill the child — without this, `node rea.mjs mcp` survives the backend.
func (s *Server) Close() {
	s.mcpSessionMu.Lock()
	sessions := make([]*mcpConsoleSession, 0, len(s.mcpSessions))
	locks := make([]*sync.Mutex, 0, len(s.mcpSessions))
	for id, sess := range s.mcpSessions {
		sessions = append(sessions, sess)
		locks = append(locks, s.connectLockLocked(id))
	}
	s.mcpSessions = nil
	s.mcpSessionMu.Unlock()
	for i, sess := range sessions {
		locks[i].Lock()
		if sess != nil && sess.cl != nil {
			_ = sess.cl.Close()
		}
		locks[i].Unlock()
	}
}

func (s *Server) dropConsoleSession(id int64, sess *mcpConsoleSession) {
	s.mcpSessionMu.Lock()
	lock := s.connectLockLocked(id)
	s.mcpSessionMu.Unlock()
	// Serialize with a concurrent connect so we never close a client mid-handshake.
	lock.Lock()
	s.mcpSessionMu.Lock()
	if s.mcpSessions[id] == sess {
		delete(s.mcpSessions, id)
	}
	s.mcpSessionMu.Unlock()
	_ = sess.cl.Close()
	lock.Unlock()
	// 关会话只杀得掉 node 本身；它拉起的 Ghidra 会变成孤儿继续占资源（见 reaper 注释）。
	// 放在这里而不是只放启动时：正常退出会话是最常见的产生路径。
	reapOrphanedAnalysisEngines()
}

// pgMCPCallTool connects to one MCP server, calls exactly one of its tools, and
// returns the flattened text result. Note this path does not pass through the
// agent-side intercept rules: the person clicking 运行 *is* the approval, and an
// authenticated operator can already reach the same tools through an agent.
func (s *Server) pgMCPCallTool(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, _ := pathInt(r, "id")
	all, err := pg.ListMCP()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var target *db.MCPServer
	for _, m := range all {
		if m.ID == id {
			target = m
			break
		}
	}
	if target == nil {
		writeErr(w, 404, "MCP 不存在")
		return
	}
	var req mcpCallRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "无效的请求体")
		return
	}
	req.Tool = strings.TrimSpace(req.Tool)
	if req.Tool == "" {
		writeErr(w, 400, "缺少 tool")
		return
	}
	if len(req.Arguments) == 0 {
		req.Arguments = json.RawMessage(`{}`)
	}
	if !json.Valid(req.Arguments) {
		writeErr(w, 400, "arguments 不是合法 JSON")
		return
	}

	// 复用该 server 的会话连接（挂在 s.ctx 上，跨调用保活），这样 open_binary 之类
	// "先绑定目标再分析"的会话式工具在控制台里才chain得起来。
	sess, err := s.consoleSession(target)
	if err != nil {
		writeErr(w, 502, "连接失败："+err.Error())
		return
	}
	// 工具调用可能是长活（真去分析一个二进制），给足时间但仍封顶。
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	if err := sess.acquire(ctx); err != nil {
		writeErr(w, 504, "等待该 MCP 会话空闲超时："+err.Error())
		return
	}
	defer sess.release()
	found, ok, err := sess.findTool(ctx, req.Tool)
	if err != nil {
		s.dropConsoleSession(target.ID, sess) // 连接可能已坏，下次重连
		writeErr(w, 502, "读取工具列表失败："+err.Error())
		return
	}
	if !ok {
		writeErr(w, 404, "该服务器没有这个工具："+req.Tool)
		return
	}

	started := time.Now()
	res, err := found.Call(ctx, req.Arguments, &actool.ToolContext{
		WorkingDir: config.BaseDir(),
		AgentID:    "mcp-console",
		// 控制台是人肉看结果，别让中间层按 agent 的预算截断。
		MaxOutputChars: 400_000,
	})
	if err != nil {
		s.dropConsoleSession(target.ID, sess) // 连接可能已坏，下次重连
		writeErr(w, 502, "调用失败："+err.Error())
		return
	}
	var b strings.Builder
	for _, blk := range res.Content {
		if blk.Text != "" {
			b.WriteString(blk.Text)
		}
	}
	writeJSON(w, 200, map[string]any{
		"output":     b.String(),
		"is_error":   res.IsError,
		"elapsed_ms": time.Since(started).Milliseconds(),
	})
}
