package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/yujiangjunqizhu/nemesis/db"
)

// doctor 的入参推导只认 REA：把启动器的传输子命令 `mcp` 换成 `doctor --json`。
// 对别的 MCP server 必须拒绝——它们没有 doctor 契约，硬跑只会多起一个野进程。
func TestREADoctorArgs(t *testing.T) {
	mk := func(transport string, args string) *db.MCPServer {
		return &db.MCPServer{Transport: transport, Command: "node", Args: json.RawMessage(args)}
	}

	got, ok := reaDoctorArgs(mk("stdio", `["/opt/rea/scripts/rea.mjs","mcp"]`))
	if !ok {
		t.Fatal("REA 的 stdio 行应当支持 doctor")
	}
	want := []string{"/opt/rea/scripts/rea.mjs", "doctor", "--json"}
	if len(got) != len(want) {
		t.Fatalf("doctor args = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("doctor args = %v, want %v", got, want)
		}
	}

	for _, c := range []struct {
		name string
		m    *db.MCPServer
	}{
		{"非 REA 的 stdio server", mk("stdio", `["@playwright/mcp","--headless"]`)},
		{"REA 但是 http 传输", mk("http", `["/opt/rea/scripts/rea.mjs","mcp"]`)},
		{"args 不是 JSON 数组", mk("stdio", `{"not":"an array"}`)},
	} {
		if _, ok := reaDoctorArgs(c.m); ok {
			t.Errorf("%s：不该支持 doctor", c.name)
		}
	}
}

// 内嵌使用下，REA 的"注册到 Claude Desktop / Copilot / VS Code"与"自己的 skill 副本"
// 这些检查永远为缺失（平台从不跑 rea setup）。它们必须被过滤掉，否则真正的"缺引擎"
// 会被五条无关告警淹没。
func TestREADoctorCheckRelevant(t *testing.T) {
	keep := []string{"node", "host", "hopper", "ghidra", "ida-registration", "frida"}
	for _, n := range keep {
		if !reaDoctorCheckRelevant(n) {
			t.Errorf("%s 应当保留", n)
		}
	}
	drop := []string{
		"registration:claude_code", "registration:claude_desktop",
		"registration:copilot_cli", "registration:vscode", "skill:identity",
	}
	for _, n := range drop {
		if reaDoctorCheckRelevant(n) {
			t.Errorf("%s 应当过滤掉（内嵌使用下恒为缺失）", n)
		}
	}
}

// 端到端：建一个指向本仓库 rea 启动器的 MCP 行，POST /api/mcp/{id}/doctor，
// 断言拿到结构化检查项、且无关的 registration:* 已被过滤。
// 需要 PostgreSQL（无则跳过）以及已编译的 rea/（无则跳过）。
func TestMCPDoctorEndpoint(t *testing.T) {
	launcher, err := filepath.Abs(filepath.Join("..", "rea", "scripts", "rea.mjs"))
	if err != nil {
		t.Skipf("无法解析 rea 启动器路径: %v", err)
	}
	if _, err := os.Stat(filepath.Join("..", "rea", "dist", "mcp", "main.js")); err != nil {
		t.Skip("rea/dist 未编译（先跑 npm ci && npm run compile），跳过 doctor 端到端测试")
	}
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("PATH 上没有 node，跳过 doctor 端到端测试")
	}

	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) — skipping doctor endpoint test", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable — skipping doctor endpoint test")
	}
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	h := s.Handler()
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	do := func(method, path string, body any) (int, map[string]any) {
		var r *http.Request
		if body != nil {
			b, _ := json.Marshal(body)
			r = httptest.NewRequest(method, path, bytes.NewReader(b))
		} else {
			r = httptest.NewRequest(method, path, nil)
		}
		r.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	code, out := do("POST", "/api/mcp", map[string]any{
		"name":      "rea_doctor_test",
		"transport": "stdio",
		"command":   "node",
		"args":      []string{launcher, "mcp"},
		"enabled":   true,
	})
	if code != 200 {
		t.Fatalf("创建 MCP 行失败: %d (%v)", code, out)
	}
	id, _ := out["id"].(float64)
	if id == 0 {
		t.Fatalf("返回里没有 id: %v", out)
	}
	sid := strconv.FormatInt(int64(id), 10)
	t.Cleanup(func() { do("DELETE", "/api/mcp/"+sid, nil) })

	code, out = do("POST", "/api/mcp/"+sid+"/doctor", nil)
	if code != 200 {
		t.Fatalf("doctor 应当返回 200，得到 %d (%v)", code, out)
	}
	checks, _ := out["checks"].([]any)
	if len(checks) == 0 {
		t.Fatalf("checks 为空: %v", out)
	}
	sawNode := false
	for _, c := range checks {
		cm, _ := c.(map[string]any)
		name, _ := cm["name"].(string)
		if name == "node" {
			sawNode = true
			if ok, _ := cm["ok"].(bool); !ok {
				t.Errorf("node 检查应当为 ok: %v", cm)
			}
		}
		if len(name) > len("registration:") && name[:len("registration:")] == "registration:" {
			t.Errorf("registration:* 应当被过滤，却出现在返回里: %s", name)
		}
	}
	if !sawNode {
		t.Errorf("应当包含 node 检查项: %v", out)
	}
}
