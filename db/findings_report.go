package db

import (
	"fmt"
	"strings"
	"time"
)

// =====================================================================
// 独立漏洞的自动报告
// =====================================================================
//
// 任务里的漏洞由 reporter 智能体读节点证据后撰写；逆向工作台对话里登记的漏洞
// 没有探索节点，原先只能靠 agent 在 report_finding 里自带正文，漏填就永远空着。
// 这里用已落库的事实整理一份可读报告：不臆造请求/响应，只把摘要、证据、产物身份
// 和通用修复方向组织起来，并明确标注是自动整理。

// GenerateStandaloneFindingReport composes Markdown from what is actually stored.
func GenerateStandaloneFindingReport(f *DBFinding, artifacts []*Artifact, now time.Time) string {
	if f == nil {
		return ""
	}
	title := strings.TrimSpace(f.Name)
	if title == "" {
		title = strings.TrimSpace(f.VulnClass)
	}
	if title == "" {
		title = "漏洞 #" + fmt.Sprint(f.ID)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", title)
	b.WriteString("> 本报告由平台根据漏洞登记时的摘要、证据与产物信息自动整理。" +
		"逆向工作台的对话路径没有 reporter 智能体；补充复现步骤或修复细节后，可在原会话继续分析并重新生成。\n\n")

	b.WriteString("## 概览\n\n")
	fmt.Fprintf(&b, "- 严重度：%s\n", severityLabel(f.Severity))
	if f.VulnClass != "" {
		fmt.Fprintf(&b, "- 漏洞类型：%s\n", f.VulnClass)
	}
	if f.Status != "" {
		fmt.Fprintf(&b, "- 处置状态：%s\n", f.Status)
	}
	if !f.CreatedAt.IsZero() {
		fmt.Fprintf(&b, "- 发现时间：%s\n", f.CreatedAt.Format("2006-01-02 15:04:05"))
	}
	if f.TaskDescription != "" {
		fmt.Fprintf(&b, "- 所属任务：%s\n", f.TaskDescription)
	}
	b.WriteString("\n")

	if len(artifacts) > 0 {
		b.WriteString("## 涉及产物\n\n")
		for _, a := range artifacts {
			format := a.Format
			if a.Architecture != "" {
				format += "/" + a.Architecture
			}
			fmt.Fprintf(&b, "- **%s**", a.Name)
			if format != "" {
				fmt.Fprintf(&b, "（%s）", format)
			}
			b.WriteString("\n")
			if a.SHA256 != "" {
				fmt.Fprintf(&b, "  - SHA-256：`%s`\n", a.SHA256)
			}
			if a.Path != "" {
				fmt.Fprintf(&b, "  - 路径：`%s`\n", a.Path)
			}
		}
		b.WriteString("\n")
	}

	b.WriteString("## 问题描述\n\n")
	if strings.TrimSpace(f.Summary) != "" {
		b.WriteString(strings.TrimSpace(f.Summary))
	} else {
		b.WriteString("（登记时未提供摘要，请结合下方证据判断。）")
	}
	b.WriteString("\n\n")

	b.WriteString("## 证据与复现\n\n")
	if strings.TrimSpace(f.Evidence) != "" {
		b.WriteString(strings.TrimSpace(f.Evidence))
	} else {
		b.WriteString("（登记时未提供证据。该结论尚不可复现，建议回到原会话补充工具输出、地址或失败样本。）")
	}
	b.WriteString("\n\n")

	if f.TrafficCount > 0 {
		fmt.Fprintf(&b, "## 流量证据\n\n已绑定 %d 条 HTTP 流量；请求/响应原文在漏洞详情页的「流量证据」中按复现顺序查看。\n\n", f.TrafficCount)
	}

	b.WriteString("## 影响\n\n")
	b.WriteString(impactForSeverity(f.Severity))
	b.WriteString("\n\n")

	b.WriteString("## 修复建议\n\n")
	b.WriteString(suggestionFor(f.VulnClass + " " + f.Name))
	b.WriteString("\n\n")

	b.WriteString("## 说明\n\n")
	fmt.Fprintf(&b, "- 自动整理时间：%s\n", now.Format("2006-01-02 15:04:05"))
	b.WriteString("- 内容来自登记时的摘要与证据；未由 reporter 重新核验，修复前请用原始 PoC 复测。\n")
	b.WriteString("- 证据不足或结论待确认时，不应据此直接对外披露。\n")
	return b.String()
}

func severityLabel(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return "critical（严重）"
	case "high":
		return "high（高危）"
	case "medium":
		return "medium（中危）"
	case "low":
		return "low（低危）"
	case "":
		return "未标注"
	default:
		return s
	}
}

func impactForSeverity(severity string) string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical", "high":
		return "高严重度结论：在受影响的产物与部署条件下，可能被用来破坏机密性、完整性或可用性。" +
			"实际影响取决于可达性与运行环境，需结合证据确认；修复前建议限制暴露面。"
	case "medium":
		return "中危结论：通常需要特定输入、权限或配置条件才能触发；影响范围有限，但不应长期遗留。"
	case "low":
		return "低危结论：影响有限或需要较强前置条件，建议按正常迭代修复。"
	default:
		return "严重度未标注；请先根据证据确认可达性与影响范围。"
	}
}

func suggestionFor(subject string) string {
	s := strings.ToLower(subject)
	switch {
	case strings.Contains(s, "栈") || strings.Contains(s, "溢出") || strings.Contains(s, "overflow"):
		return "对拷贝/解析路径设置显式长度上限，改用有界接口（如带 size 参数的 strlcpy/strncpy_s 或语言级安全 API），" +
			"开启栈保护 / FORTIFY，并针对临界长度补回归测试；若返回地址或函数指针可被覆盖，按高危缺陷处理。"
	case strings.Contains(s, "sql") || strings.Contains(s, "注入"):
		return "改用参数化查询/预编译语句，避免把外部输入拼接进 SQL；对数据库账号做最小权限收敛，并用原始 PoC 复测。"
	case strings.Contains(s, "xss") || strings.Contains(s, "跨站"):
		return "按输出上下文做编码（HTML/属性/JS/URL），配合 CSP；对富文本使用白名单清洗，并用原始载荷复测。"
	case strings.Contains(s, "路径") || strings.Contains(s, "穿越") || strings.Contains(s, "文件读取"):
		return "对路径做规范化后与允许根目录比较（拒绝 ..、绝对路径与符号链接逃逸），使用白名单映射，并用原始请求复测。"
	case strings.Contains(s, "凭据") || strings.Contains(s, "口令") || strings.Contains(s, "密码") || strings.Contains(s, "密钥"):
		return "移除硬编码凭据并立即轮换，改用密钥管理/环境注入；限制相关端点与备份文件的访问，并审计历史日志。"
	case strings.Contains(s, "越权") || strings.Contains(s, "认证") || strings.Contains(s, "授权"):
		return "在服务端对每个对象做归属/权限校验，不要依赖客户端参数；补充负向用例与审计日志。"
	default:
		return "沿证据中的输入到危险操作路径增加边界与权限校验，修复后用同一 PoC 复测；" +
			"若证据尚不足以定位根因，先回到原会话补充复现信息。"
	}
}

// GenerateFindingReport composes and stores a report for a finding that has no
// task-side reporter. overwrite=false keeps an existing agent-written report.
func (d *DB) GenerateFindingReport(id int64, overwrite bool) (string, bool, error) {
	f, err := d.GetFinding(id)
	if err != nil {
		return "", false, err
	}
	if f == nil {
		return "", false, fmt.Errorf("finding %d not found", id)
	}
	if !overwrite && strings.TrimSpace(f.Report) != "" {
		return f.Report, false, nil
	}
	artifacts, err := d.GetArtifactsByIDs(f.ArtifactIDs)
	if err != nil {
		// 报告缺产物章节不该阻断生成；证据与摘要仍是主体。
		artifacts = nil
	}
	report := GenerateStandaloneFindingReport(f, artifacts, time.Now())
	if strings.TrimSpace(report) == "" {
		return "", false, fmt.Errorf("compose: empty report")
	}
	if _, err := d.SetFindingReport(id, report); err != nil {
		return "", false, err
	}
	return report, true, nil
}