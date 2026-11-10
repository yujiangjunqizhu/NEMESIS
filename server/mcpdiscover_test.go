package server

import (
	"encoding/json"
	"testing"

	"github.com/yujiangjunqizhu/nemesis/db"
)

func reaMCPServer(command string, args string, env string) *db.MCPServer {
	return &db.MCPServer{
		Name:      "rea",
		Transport: "stdio",
		Command:   command,
		Args:      json.RawMessage(args),
		Env:       json.RawMessage(env),
	}
}

func TestMCPProcessEnvInjectsREADefaults(t *testing.T) {
	cases := []struct {
		name string
		m    *db.MCPServer
		want bool
	}{
		{"local rea", reaMCPServer("node", `["/base/rea/scripts/rea.mjs","mcp"]`, `{}`), true},
		{"ssh rea", reaMCPServer("ssh", `["root@host","/opt/rea/scripts/rea.mjs","mcp"]`, `{}`), false},
		{"not rea", reaMCPServer("npx", `["@playwright/mcp"]`, `{}`), false},
		{"non-stdio", &db.MCPServer{Name: "rea", Transport: "http", URL: "http://x", Env: json.RawMessage(`{}`)}, false},
	}
	for _, c := range cases {
		_, got := mcpProcessEnv(c.m)["REA_GHIDRA_STARTUP_TIMEOUT_MS"]
		if got != c.want {
			t.Errorf("%s: injected=%v want %v", c.name, got, c.want)
		}
	}
}

func TestMCPProcessEnvPreservesUserValue(t *testing.T) {
	m := reaMCPServer("node", `["/base/rea/scripts/rea.mjs","mcp"]`,
		`{"REA_GHIDRA_STARTUP_TIMEOUT_MS":"600000"}`)
	if got := mcpProcessEnv(m)["REA_GHIDRA_STARTUP_TIMEOUT_MS"]; got != "600000" {
		t.Errorf("user value overwritten: %q", got)
	}
}
