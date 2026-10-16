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
//   - 技能是给 LLM 的说明书：agent 干活时调到它，才解锁那批工具，避免把 ~191 个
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
	mu          sync.Mutex // 同一 server 的调用串行（MCP 连接非并发安全，会话状态本就按序演进）
	cl          mcpClient
	fingerprint string // 命令/参数/环境/传输变了就重建，避免拿着旧配置的连接
}

// consoleFingerprint 覆盖所有会影响子进程的字段。
func consoleFingerprint(m *db.MCPServer) string {
	return strings.Join([]string{m.Transport, m.Command, string(m.Args), string(m.Env), m.URL},
		"\x00")
}

// consoleSession 取（或建）某 server 的控制台会话。配置变了先关旧的；连接坏了由调用方
// 通过 dropConsoleSession 丢弃，下次自动重连。
func (s *Server) consoleSession(m *db.MCPServer) (*mcpConsoleSession, error) {
	fp := consoleFingerprint(m)
	s.mcpSessionMu.Lock()
	defer s.mcpSessionMu.Unlock()
	if s.mcpSessions == nil {
		s.mcpSessions = map[int64]*mcpConsoleSession{}
	}
	if cur := s.mcpSessions[m.ID]; cur != nil {
		if cur.fingerprint == fp {
			return cur, nil
		}
		_ = cur.cl.Close()
		delete(s.mcpSessions, m.ID)
	}
	// 用服务端 ctx 建连接：exec.CommandContext 会在 ctx 结束时杀掉子进程，若挂在请求 ctx 上，
	// 一次调用返回就把会话状态一起带走了（这正是第一版的问题）。
	cl, err := connectMCP(s.ctx, m)
	if err != nil {
		return nil, err
	}
	sess := &mcpConsoleSession{cl: cl, fingerprint: fp}
	s.mcpSessions[m.ID] = sess
	return sess, nil
}

func (s *Server) dropConsoleSession(id int64, sess *mcpConsoleSession) {
	s.mcpSessionMu.Lock()
	if s.mcpSessions[id] == sess {
		delete(s.mcpSessions, id)
	}
	s.mcpSessionMu.Unlock()
	_ = sess.cl.Close()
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
	sess.mu.Lock()
	defer sess.mu.Unlock()

	// 工具调用可能是长活（真去分析一个二进制），给足时间但仍封顶。
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	ts, err := sess.cl.Tools(ctx)
	if err != nil {
		s.dropConsoleSession(target.ID, sess) // 连接可能已坏，下次重连
		writeErr(w, 502, "读取工具列表失败："+err.Error())
		return
	}
	var found actool.CoreTool
	for _, t := range ts {
		if t.Name() == req.Tool {
			found = t
			break
		}
	}
	if found == nil {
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
