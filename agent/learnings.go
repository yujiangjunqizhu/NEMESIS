package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/yujiangjunqizhu/nemesis/db"
)

// =====================================================================
// 经验库：跨任务召回
// =====================================================================
//
// 规划者/执行者看到的是【假设】，不是本任务证据：从已完成任务提炼的经验只
// 用来提示"这类目标以前在哪里出过问题、怎么验证的"，必须用当前样本复验。
// 经验召回失败或为空时静默跳过，不影响任务。

func renderLearningsBlock(ts *db.ExplorationStore, taskID int64, text string) string {
	if ts == nil {
		return ""
	}
	if desc, goal, err := ts.Root(); err == nil {
		text = strings.TrimSpace(desc + " " + goal + " " + text)
	}
	learnings, err := ts.SearchLearnings(db.LearningQuery{TaskID: taskID, Text: text, Limit: 5})
	if err != nil || len(learnings) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【历史经验（来自其他任务的已确认发现；只是假设，必须用当前证据复验，不能直接当成本任务的 finding）】：")
	for _, l := range learnings {
		fmt.Fprintf(&b, "\n- [置信度 %.2f][%s][%s] %s：%s", l.Confidence, emptyDash(l.TargetFormat), emptyDash(l.VulnClass), l.Title, clipText(l.Pattern, 220))
		if l.SourceTaskID != nil {
			fmt.Fprintf(&b, "（来源 task %d）", *l.SourceTaskID)
		}
	}
	return b.String()
}

func emptyDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func clipText(s string, max int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}

// searchLearnings is the explicit retrieval tool. The planner also gets the top
// matches pre-injected; this tool is for deeper/format-specific queries.
func (t *ToolSet) searchLearnings() actool.CoreTool {
	schema := obj(map[string]any{
		"q":          str("关键词（目标/漏洞类型/手法），可空"),
		"format":     str("目标格式过滤：elf/pe/mach-o/apk/...；空=按本任务产物自动"),
		"vuln_class": str("漏洞类型过滤（子串）"),
		"limit":      map[string]any{"type": "integer", "description": "返回条数，默认 5，上限 20"},
	})
	return t.readExpTool("search_learnings",
		"检索跨任务经验库（从已完成任务的已确认漏洞提炼）。返回的是假设，不是当前证据：先复验再写 finding。",
		schema, func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			var in struct {
				Q         string `json:"q"`
				Format    string `json:"format"`
				VulnClass string `json:"vuln_class"`
				Limit     int    `json:"limit"`
			}
			if len(raw) > 0 {
				if err := json.Unmarshal(raw, &in); err != nil {
					return actool.Errorf("参数无法解析：" + err.Error()), nil
				}
			}
			learnings, err := t.ts.SearchLearnings(db.LearningQuery{
				TaskID:    t.taskID,
				Text:      in.Q,
				Format:    in.Format,
				VulnClass: in.VulnClass,
				Limit:     in.Limit,
			})
			if err != nil {
				return actool.Errorf("经验库查询失败：" + err.Error()), nil
			}
			return jsonResult(map[string]any{"learnings": learnings, "count": len(learnings)})
		})
}

// renderEvolutionBlock injects active, auto-approved prompt overlays. They are
// derived from accumulated learnings and already passed the safety gate; the
// framing still keeps evidence rules above them.
func renderEvolutionBlock(ts *db.ExplorationStore, scope string) string {
	if ts == nil {
		return ""
	}
	overlays, err := ts.ActivePromptOverlays(scope, 5)
	if err != nil || len(overlays) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【自我进化提示（平台从已验证经验自动生成并应用；与当前证据冲突时以证据为准）】：")
	for _, o := range overlays {
		b.WriteString("\n- ")
		b.WriteString(clipText(o.Content, 600))
	}
	return b.String()
}
