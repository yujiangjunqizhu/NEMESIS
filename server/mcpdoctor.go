package server

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/yujiangjunqizhu/nemesis/db"
)

// reaDoctorCheck mirrors one entry of REA's `doctor --json` scope_checks. The
// classification/remediation pair is what makes the report actionable: it says
// which analysis engine is missing and what to do about it, instead of leaving
// the user to guess why a tool answers "unavailable".
type reaDoctorCheck struct {
	Name           string `json:"name"`
	OK             bool   `json:"ok"`
	Classification string `json:"classification"`
	Detail         string `json:"detail"`
	Remediation    string `json:"remediation"`
}

type reaDoctorReport struct {
	Healthy            bool `json:"healthy"`
	EnvironmentHealthy bool `json:"environment_healthy"`
	// REA 7 renamed scope_checks to checks; the per-check shape is unchanged.
	ScopeChecks []reaDoctorCheck `json:"scope_checks"`
	Checks      []reaDoctorCheck `json:"checks"`
}

// scopeChecks returns the per-item checks. REA 7 reports them under `checks`;
// older releases under `scope_checks`. Reading only the old name yields an empty
// report, which would show a healthy-looking panel with nothing in it.
func (r reaDoctorReport) scopeChecks() []reaDoctorCheck {
	if len(r.Checks) > 0 {
		return r.Checks
	}
	return r.ScopeChecks
}

// reaDoctorCheckRelevant drops the checks that describe REA's own installation
// into unrelated agent clients (Claude Desktop, Copilot, VS Code …) and its own
// installed skill copy. NEMESIS embeds REA as an MCP server and deliberately never
// runs `rea setup`, so those checks are always "missing" here and would read as
// five spurious failures next to the ones that actually matter.
func reaDoctorCheckRelevant(name string) bool {
	return !strings.HasPrefix(name, "registration:") && name != "skill:identity"
}

// reaDoctorArgs derives the doctor invocation from an MCP row: the row launches
// `node <…>/rea.mjs mcp`, so the doctor is the same command with the transport
// subcommand swapped for `doctor --json`. Only REA rows qualify — the platform has
// no doctor contract for arbitrary MCP servers, and running one on a server that
// does not implement it would just spawn a stray process.
func reaDoctorArgs(m *db.MCPServer) ([]string, bool) {
	if m.Transport != "stdio" || !strings.Contains(string(m.Args), "rea.mjs") {
		return nil, false
	}
	var args []string
	if err := json.Unmarshal(m.Args, &args); err != nil {
		return nil, false
	}
	out := make([]string, 0, len(args)+2)
	for _, a := range args {
		if a == "mcp" { // the transport subcommand, replaced by the doctor subcommand
			continue
		}
		out = append(out, a)
	}
	return append(out, "doctor", "--json"), true
}

// pgMCPDoctor runs an executor's readiness check on demand and returns the
// relevant checks. On demand (rather than cached at startup) because the answer
// is about the live host — installing Ghidra or plugging in a device changes it,
// and a stale "missing engine" from boot would be worse than no answer.
func (s *Server) pgMCPDoctor(w http.ResponseWriter, r *http.Request) {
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
	args, ok := reaDoctorArgs(target)
	if !ok {
		writeErr(w, 400, "该服务器没有环境自检（目前仅内置的 REA 执行器支持）")
		return
	}
	// doctor 会去探测本机的引擎，比列工具慢，给足时间但仍要封顶。
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, target.Command, args...)
	isolateProcessGroup(cmd)
	if env := jsonStrMap(target.Env); len(env) > 0 {
		cmd.Env = os.Environ()
		for k, v := range env {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
	}
	out, err := cmd.Output()
	if err != nil && len(out) == 0 {
		// doctor 把结论写在 stdout 上，进程非零退出通常只代表"环境不健康"；
		// 只有连输出都拿不到时才算执行失败。
		writeErr(w, 502, "执行 doctor 失败："+err.Error())
		return
	}
	var rep reaDoctorReport
	if err := json.Unmarshal(out, &rep); err != nil {
		writeErr(w, 502, "doctor 输出无法解析："+err.Error())
		return
	}
	checks := make([]reaDoctorCheck, 0, len(rep.ScopeChecks))
	for _, c := range rep.scopeChecks() {
		if reaDoctorCheckRelevant(c.Name) {
			checks = append(checks, c)
		}
	}
	writeJSON(w, 200, map[string]any{
		"healthy": rep.Healthy,
		"checks":  checks,
	})
}
