package server

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

// =====================================================================
// 逆向工作台 → 发现：人工录入
// =====================================================================
//
// 为什么需要这条：agent 的 report_finding 是**任务内**工具，它往探索图写，而发现挂在
// 探索图上。逆向工作在对话里，没有探索图——实测 agent 报了两条高危发现，全被这个前置
// 条件挡下，一条都没进 findings 表，只落到了 findings/*.md。
//
// 这里给一个人工入口，把结论直接写成 findings 行（task_id/node_id 均为 NULL，表结构本来
// 就允许）。谁算"发现"由人判断，不依赖探索图。
//
// 产物的关联写在 evidence 的开头（来源行），不是外键：findings 表没有指向产物的列，
// 加列要动列表查询与扫描，收益不抵风险。代价是它不可按产物筛选——需要时再说。

var findingSeverities = map[string]bool{"critical": true, "high": true, "medium": true, "low": true}

type artifactFindingRequest struct {
	Name      string `json:"name"`
	VulnClass string `json:"vulnclass"`
	Severity  string `json:"severity"`
	Summary   string `json:"summary"`
	Evidence  string `json:"evidence"`
	Status    string `json:"status"`
}

// reverseReportFinding records a human-asserted finding against one artifact.
func (s *Server) reverseReportFinding(w http.ResponseWriter, r *http.Request) {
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

	var req artifactFindingRequest
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "无效的请求体")
		return
	}
	name := strings.TrimSpace(req.Name)
	summary := strings.TrimSpace(req.Summary)
	if name == "" {
		writeErr(w, 400, "缺少漏洞名称")
		return
	}
	if summary == "" {
		writeErr(w, 400, "缺少一句话结论")
		return
	}
	sev := strings.ToLower(strings.TrimSpace(req.Severity))
	if !findingSeverities[sev] {
		writeErr(w, 400, "严重度必须是 critical / high / medium / low")
		return
	}
	vulnclass := strings.TrimSpace(req.VulnClass)
	if vulnclass == "" {
		vulnclass = name // 列表在 name 为空时才回退到 vulnclass，这里反过来兜一下
	}
	status := strings.TrimSpace(req.Status)
	switch status {
	case "confirmed", "pending":
	default:
		status = "pending"
	}

	// 来源行写进 evidence：这是"这条发现出自哪个文件"的唯一凭据，哈希写全，
	// 否则以后样本更新了就分不清当时审的是哪一份。
	evidence := fmt.Sprintf("【来源】逆向工作台 · 产物「%s」(id=%d)\n【SHA-256】%s\n【录入】%s\n———\n%s",
		a.Name, a.ID, a.SHA256, time.Now().Format("2006-01-02 15:04"), strings.TrimSpace(req.Evidence))

	fid, err := pg.AddFinding(0, 0, vulnclass, name, sev, summary, evidence, "manual", nil)
	if err != nil {
		writeErr(w, 500, "写入发现失败："+err.Error())
		return
	}
	if status != "pending" {
		if _, err := pg.SetFindingStatus(fid, status); err != nil {
			// 状态没设上也别把整条操作判成失败：发现已经入库，状态可以再改。
			fmt.Printf("[finding] 设置状态失败 id=%d: %v\n", fid, err)
		}
	}
	writeJSON(w, 200, map[string]any{"ok": true, "id": fid})
}
