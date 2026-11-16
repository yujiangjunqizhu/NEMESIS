package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/Autumn-27/norma/mcp"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/yujiangjunqizhu/nemesis/db"
	"github.com/yujiangjunqizhu/nemesis/mcphttp"
)

// mcpClient is the shared surface of a connected MCP server (stdio, Streamable HTTP,
// or legacy SSE),
// so tools/list and cleanup are handled uniformly regardless of transport.
type mcpClient interface {
	Tools(context.Context) ([]actool.CoreTool, error)
	Close() error
}

// connectMCP dials one MCP server per its transport. Callers must Close the client.
func connectMCP(ctx context.Context, m *db.MCPServer) (mcpClient, error) {
	switch m.Transport {
	case "stdio":
		if m.Command == "" {
			return nil, fmt.Errorf("stdio 传输缺少命令")
		}
		return mcp.NewStdioClient(ctx, m.Name, m.Command, mcpProcessEnv(m), jsonStrSlice(m.Args)...)
	case "http":
		if m.URL == "" {
			return nil, fmt.Errorf("http 传输缺少 URL")
		}
		// env map doubles as HTTP headers (e.g. Authorization).
		return mcphttp.New(ctx, m.Name, m.URL, jsonStrMap(m.Env), m.Insecure)
	case "sse":
		if m.URL == "" {
			return nil, fmt.Errorf("sse 传输缺少 URL")
		}
		return mcphttp.NewSSE(ctx, m.Name, m.URL, jsonStrMap(m.Env), m.Insecure)
	default:
		return nil, fmt.Errorf("未知传输方式 %q", m.Transport)
	}
}

// mcpProcessEnv is the environment for a stdio MCP child. The built-in REA row
// only carries user settings, so the platform's Ghidra startup budget must be
// merged here too: without it the agent/console path uses REA's own 330s default
// while the CLI path (reaProcessEnv) and the audit/warm budgets assume 20 min.
func mcpProcessEnv(m *db.MCPServer) map[string]string {
	env := jsonStrMap(m.Env)
	if isLocalREA(m) {
		if _, ok := env["REA_GHIDRA_STARTUP_TIMEOUT_MS"]; !ok {
			env["REA_GHIDRA_STARTUP_TIMEOUT_MS"] = reaGhidraStartupTimeoutMS
		}
	}
	return env
}

// isLocalREA reports whether this row launches the vendored REA on this host.
// ssh rows run REA elsewhere; env set on the local ssh process is not forwarded,
// and the remote host owns its own budget.
func isLocalREA(m *db.MCPServer) bool {
	if m == nil || m.Transport != "stdio" {
		return false
	}
	if !strings.Contains(string(m.Args), "rea.mjs") {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(m.Command)) {
	case "ssh", "scp":
		return false
	}
	return true
}

// discoverAndCacheMCP connects to one MCP, lists its tools, and persists the tool
// names to mcp_tools_cache so the UI shows them without a live connection.
func (s *Server) discoverAndCacheMCP(ctx context.Context, m *db.MCPServer) error {
	cl, err := connectMCP(ctx, m)
	if err != nil {
		return err
	}
	defer cl.Close()
	ts, err := cl.Tools(ctx)
	if err != nil {
		return err
	}
	tools := make([]db.MCPTool, 0, len(ts))
	for _, t := range ts {
		// Cache the input schema too: the MCP console shows a human what a tool
		// actually takes, and with ~255 tools on one server that is the difference
		// between usable and guessing.
		var schema json.RawMessage
		if s := t.InputSchema(); len(s) > 0 {
			if b, err := json.Marshal(s); err == nil {
				schema = b
			}
		}
		tools = append(tools, db.MCPTool{Name: t.Name(), Description: t.Description(), Schema: schema})
	}
	if err := s.m.pg.SaveMCPTools(m.ID, tools); err != nil {
		return err
	}
	log.Printf("[mcp] %s 发现 %d 个工具并已缓存", m.Name, len(tools))
	return nil
}

// discoverEmptyMCPsOnStartup fills the tool cache for any enabled MCP that has none
// yet (notably the seeded browser MCP on first run). Runs sequentially in one
// goroutine so we never spawn many stdio servers (npx) at once, and never blocks
// startup. Best-effort: a failure leaves the cache empty to retry next start.
func (s *Server) discoverEmptyMCPsOnStartup() {
	servers, err := s.m.pg.ListMCP()
	if err != nil {
		log.Printf("[mcp] 启动自动发现: 读取列表失败: %v", err)
		return
	}
	for _, m := range servers {
		if !m.Enabled || len(m.Tools) > 0 {
			continue
		}
		ctx, cancel := context.WithTimeout(s.ctx, 90*time.Second)
		if err := s.discoverAndCacheMCP(ctx, m); err != nil {
			log.Printf("[mcp] 启动自动发现 %s 失败: %v", m.Name, err)
		}
		cancel()
	}
}
