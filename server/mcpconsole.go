package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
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

	// 工具调用可能是长活（真去分析一个二进制），给足时间但仍封顶。
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	cl, err := connectMCP(ctx, target)
	if err != nil {
		writeErr(w, 502, "连接失败："+err.Error())
		return
	}
	defer cl.Close()
	ts, err := cl.Tools(ctx)
	if err != nil {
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
