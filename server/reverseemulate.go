package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/yujiangjunqizhu/nemesis/config"
	"github.com/yujiangjunqizhu/nemesis/db"
)

// =====================================================================
// 逆向工作台：PE 函数模拟执行（Unicorn）
// =====================================================================
//
// LLDB 观察只覆盖 macOS/Mach-O，Windows PE 因此一直没有动态答案。这里用 Unicorn
// 在用户态把镜像映射起来、按微软调用约定跑一个函数——不是真机执行，但足以回答
// "这个校验函数返回什么 / 这段解析代码对输入怎么处理"，而且天然断网。
//
// 脚本缺失或 Python 依赖没装时返回 unavailable + remediation，而不是 500：
// 这是"能力未安装"，与"分析失败"是两回事。

const (
	emulateDefaultInstructions = 1_000_000
	emulateMaxInstructions     = 50_000_000
	emulateDefaultTimeoutMS    = 5_000
	emulateMaxTimeoutMS        = 60_000
	emulateOperation           = "emulate-function"
)

type emulateRequest struct {
	Function        string   `json:"function"`
	Args            []string `json:"args"`
	MaxInstructions int      `json:"max_instructions"`
	TimeoutMS       int      `json:"timeout_ms"`
}

func emulateScriptPath() string {
	return filepath.Join(config.BaseDir(), "scripts", "pe_emu.py")
}

// pythonForEmulation finds an interpreter that can import the emulator's
// dependencies. `-E` is used at run time: it ignores PYTHON* environment
// variables, so a hostile environment variable cannot redirect imports.
func pythonForEmulation() (string, error) {
	for _, name := range []string{"python3", "python"} {
		if path, err := exec.LookPath(name); err == nil {
			return path, nil
		}
	}
	return "", fmt.Errorf("找不到 python3；PE 模拟需要 Python 3 + unicorn + pefile")
}

func (s *Server) reverseEmulateArtifact(w http.ResponseWriter, r *http.Request) {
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
	if a.Format != "" && a.Format != "pe" {
		writeErr(w, 400, "模拟执行只支持 Windows PE，当前格式："+a.Format)
		return
	}

	var req emulateRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, 400, "无效的请求体")
		return
	}
	req.Function = strings.TrimSpace(req.Function)
	if req.Function == "" {
		writeErr(w, 400, "需要指定函数名或地址（例如 0x401000）")
		return
	}
	if req.MaxInstructions <= 0 {
		req.MaxInstructions = emulateDefaultInstructions
	}
	req.MaxInstructions = clampInt(req.MaxInstructions, 1, emulateMaxInstructions)
	if req.TimeoutMS <= 0 {
		req.TimeoutMS = emulateDefaultTimeoutMS
	}
	req.TimeoutMS = clampInt(req.TimeoutMS, 100, emulateMaxTimeoutMS)

	if _, statErr := os.Stat(emulateScriptPath()); statErr != nil {
		writeJSON(w, 200, map[string]any{
			"status":      "unavailable",
			"code":        "emulator_missing",
			"message":     "模拟脚本不在安装目录里：" + emulateScriptPath(),
			"remediation": "确认部署包含 scripts/pe_emu.py",
		})
		return
	}
	python, err := pythonForEmulation()
	if err != nil {
		writeJSON(w, 200, map[string]any{
			"status":      "unavailable",
			"code":        "python_missing",
			"message":     err.Error(),
			"remediation": "安装 Python 3 后执行 pip install --user unicorn pefile capstone",
		})
		return
	}
	if req.Args == nil {
		req.Args = []string{}
	}
	argsJSON, _ := json.Marshal(req.Args)

	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(req.TimeoutMS)*time.Millisecond+10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, python, "-E", emulateScriptPath(),
		"--path", a.Path,
		"--function", req.Function,
		"--args", string(argsJSON),
		"--max-instructions", strconv.Itoa(req.MaxInstructions),
		"--timeout-ms", strconv.Itoa(req.TimeoutMS))
	isolateProcessGroup(cmd)
	cmd.Env = os.Environ()
	stdout, runErr := cmd.Output()
	if len(stdout) == 0 {
		msg := "模拟引擎没有返回结果"
		if runErr != nil {
			msg += "：" + runErr.Error()
		}
		writeErr(w, 500, msg)
		return
	}

	var result map[string]any
	if err := json.Unmarshal(stdout, &result); err != nil {
		writeErr(w, 500, "模拟输出无法解析："+err.Error())
		return
	}
	// 结构化结果落一条探测，刷新后还能看到最近一次模拟（同一 operation 只留最新）。
	status, _ := result["status"].(string)
	probeStatus := "ok"
	if status == "unavailable" || status == "error" {
		probeStatus = status
	}
	msg, _ := result["message"].(string)
	payload, _ := json.Marshal(result)
	_ = pg.SaveArtifactProbe(&db.ArtifactProbe{
		ArtifactID: a.ID, Operation: emulateOperation, Status: probeStatus,
		Message: msg, Provider: "unicorn", Payload: payload,
	})
	writeJSON(w, 200, result)
}
