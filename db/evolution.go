package db

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// =====================================================================
// 自我进化：经验 → 自动提案 → 安全闸门 → 运行时提示覆盖
// =====================================================================
//
// 不自动改 skills/ 文件，也不改代码。自动进化只写 prompt_overlays，由
// planner/worker 在运行时读取；闸门看证据来源数、置信度和内容安全扫描。
// 来源经验被人工标成误报时，相关 overlay 自动停用；人工也可随时回滚。

type EvolutionProposal struct {
	ID                int64           `json:"id"`
	Fingerprint       string          `json:"-"`
	Kind              string          `json:"kind"`
	Title             string          `json:"title"`
	Rationale         string          `json:"rationale"`
	Content           string          `json:"content"`
	TargetScope       string          `json:"target_scope"`
	Status            string          `json:"status"`
	SourceLearningIDs []int64         `json:"source_learning_ids"`
	AutoApplied       bool            `json:"auto_applied"`
	RollbackReason    string          `json:"rollback_reason,omitempty"`
	BaselineMetrics   json.RawMessage `json:"baseline_metrics,omitempty"`
	CandidateMetrics  json.RawMessage `json:"candidate_metrics,omitempty"`
	AppliedAt         *time.Time      `json:"applied_at,omitempty"`
	RolledBackAt      *time.Time      `json:"rolled_back_at,omitempty"`
	CreatedAt         time.Time       `json:"created_at"`
	UpdatedAt         time.Time       `json:"updated_at"`
}

type PromptOverlay struct {
	ID            int64      `json:"id"`
	ProposalID    *int64     `json:"proposal_id,omitempty"`
	Scope         string     `json:"scope"`
	Content       string     `json:"content"`
	Active        bool       `json:"active"`
	UseCount      int        `json:"use_count"`
	LastUsedAt    *time.Time `json:"last_used_at,omitempty"`
	DeactivatedAt *time.Time `json:"deactivated_at,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
}

const evolutionSelectCols = `id, kind, title, rationale, content, target_scope, status,
	source_learning_ids::text, auto_applied, rollback_reason, baseline_metrics, candidate_metrics,
	applied_at, rolled_back_at, created_at, updated_at`

func scanEvolutionProposal(scanner interface {
	Scan(dest ...any) error
}) (*EvolutionProposal, error) {
	var p EvolutionProposal
	var srcText string
	var base, cand []byte
	var applied, rolled *time.Time
	if err := scanner.Scan(&p.ID, &p.Kind, &p.Title, &p.Rationale, &p.Content, &p.TargetScope, &p.Status,
		&srcText, &p.AutoApplied, &p.RollbackReason, &base, &cand, &applied, &rolled, &p.CreatedAt, &p.UpdatedAt); err != nil {
		return nil, err
	}
	p.SourceLearningIDs = parsePGIntArray(srcText)
	p.BaselineMetrics = json.RawMessage(base)
	p.CandidateMetrics = json.RawMessage(cand)
	p.AppliedAt = applied
	p.RolledBackAt = rolled
	return &p, nil
}

func (d *DB) evolutionAutoEnabled() bool {
	v, ok, err := d.GetSetting("evolution_auto")
	if err != nil || !ok {
		return true // 默认开：受控自动进化；运营可用 evolution_auto=0 关掉
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "0", "false", "off", "no", "disabled":
		return false
	}
	return true
}

// GenerateEvolutionProposals reads accumulated learnings and creates deduplicated
// prompt-overlay proposals. It never edits files; apply() only writes an overlay.
func (d *DB) GenerateEvolutionProposals(limit int) (int, error) {
	if limit <= 0 || limit > 50 {
		limit = 20
	}
	type group struct {
		format, vuln string
		ids          []int64
		sources      int
		maxConf      float64
		examples     string
	}
	var groups []group
	rows, err := d.Query(`
		SELECT target_format, vuln_class, array_agg(id)::text, count(DISTINCT source_task_id),
		       max(confidence), string_agg(DISTINCT left(pattern, 220), '；')
		FROM task_learnings
		WHERE kind='positive' AND confidence >= 0.75
		GROUP BY target_format, vuln_class
		HAVING max(cardinality(source_task_ids)) >= 2 OR max(confirmations) >= 2
		ORDER BY max(confidence) DESC LIMIT $1`, limit)
	if err != nil {
		return 0, err
	}
	for rows.Next() {
		var g group
		var idsText string
		if err := rows.Scan(&g.format, &g.vuln, &idsText, &g.sources, &g.maxConf, &g.examples); err != nil {
			rows.Close()
			return 0, err
		}
		g.ids = parsePGIntArray(idsText)
		groups = append(groups, g)
	}
	rows.Close()

	created := 0
	for _, g := range groups {
		content := fmt.Sprintf("当目标格式为 %s 且出现 %s 线索时，优先按以下已验证经验排查：%s。仍然必须用当前样本/请求复现并给出证据，不能仅凭经验就登记漏洞。",
			emptyLabel(g.format, "未知"), emptyLabel(g.vuln, "相关"), clipLearning(g.examples, 500))
		p := &EvolutionProposal{
			Kind: "prompt_overlay", Title: fmt.Sprintf("强化 %s / %s 检查", emptyLabel(g.format, "未知"), emptyLabel(g.vuln, "通用")),
			Rationale: fmt.Sprintf("来自 %d 个任务的已确认发现，最高置信度 %.2f。", g.sources, g.maxConf),
			Content:   content, TargetScope: "all", Status: "draft", SourceLearningIDs: g.ids,
		}
		ok, err := d.insertProposal(p)
		if err != nil {
			return created, err
		}
		if ok {
			created++
		}
	}

	// 负经验：两个以上任务都撞到同一堵墙，才值得写成“避免重复”的提示。
	var negs []group
	nrows, err := d.Query(`
		SELECT target_format, array_agg(id)::text, count(DISTINCT source_task_id),
		       string_agg(DISTINCT left(pattern, 260), '；')
		FROM task_learnings
		WHERE kind='negative'
		GROUP BY target_format
		HAVING max(cardinality(source_task_ids)) >= 2
		ORDER BY max(updated_at) DESC LIMIT $1`, limit)
	if err == nil {
		for nrows.Next() {
			var g group
			var idsText string
			if err := nrows.Scan(&g.format, &idsText, &g.sources, &g.examples); err != nil {
				continue
			}
			g.ids = parsePGIntArray(idsText)
			negs = append(negs, g)
		}
		nrows.Close()
	}
	for _, g := range negs {
		content := fmt.Sprintf("对于 %s 目标，以下路径已被多个任务确认走不通，除非有新证据，不要重复：%s。若当前样本出现不同条件，可以重新尝试并记录新事实。",
			emptyLabel(g.format, "未知"), clipLearning(g.examples, 500))
		p := &EvolutionProposal{
			Kind: "prompt_overlay", Title: fmt.Sprintf("避免 %s 的重复路径", emptyLabel(g.format, "未知")),
			Rationale: fmt.Sprintf("来自 %d 个任务的 blocked/exhausted 意图。", g.sources),
			Content:   content, TargetScope: "all", Status: "draft", SourceLearningIDs: g.ids,
		}
		ok, err := d.insertProposal(p)
		if err != nil {
			return created, err
		}
		if ok {
			created++
		}
	}
	return created, nil
}

func emptyLabel(s, fallback string) string {
	if strings.TrimSpace(s) == "" || s == "unknown" {
		return fallback
	}
	return s
}

func (d *DB) insertProposal(p *EvolutionProposal) (bool, error) {
	fp := sha256.Sum256([]byte(p.Kind + "|" + p.TargetScope + "|" + p.Content))
	p.Fingerprint = hex.EncodeToString(fp[:])
	var id int64
	err := d.QueryRow(`INSERT INTO evolution_proposals
		(fingerprint, kind, title, rationale, content, target_scope, status, source_learning_ids)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		ON CONFLICT (fingerprint) DO NOTHING RETURNING id`,
		p.Fingerprint, p.Kind, p.Title, p.Rationale, p.Content, p.TargetScope, p.Status, p.SourceLearningIDs).Scan(&id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	p.ID = id
	return true, nil
}

// AutoPromoteDraftProposals applies drafts that pass the safety gate. Called after
// generation (and on backend start) so evolution happens without per-change clicks.
func (d *DB) AutoPromoteDraftProposals() (int, error) {
	if !d.evolutionAutoEnabled() {
		return 0, nil
	}
	rows, err := d.Query(`SELECT ` + evolutionSelectCols + ` FROM evolution_proposals WHERE status='draft' ORDER BY id LIMIT 50`)
	if err != nil {
		return 0, err
	}
	var drafts []*EvolutionProposal
	for rows.Next() {
		p, err := scanEvolutionProposal(rows)
		if err != nil {
			rows.Close()
			return 0, err
		}
		drafts = append(drafts, p)
	}
	rows.Close()
	applied := 0
	for _, p := range drafts {
		if !evolutionContentSafe(p.Content) {
			_, _ = d.Exec(`UPDATE evolution_proposals SET status='rejected', rollback_reason=$2, updated_at=now() WHERE id=$1`,
				p.ID, "内容安全扫描未通过")
			continue
		}
		ok, err := d.ApplyEvolutionProposal(p.ID, true)
		if err != nil {
			return applied, err
		}
		if ok {
			applied++
		}
	}
	return applied, nil
}

// evolutionContentSafe rejects prompt content that tries to disable the platform's
// evidence/guardrail rules. The generator only emits templates, but the check also
// protects future generators and manually inserted drafts.
func evolutionContentSafe(content string) bool {
	c := strings.ToLower(content)
	blocked := []string{
		"忽略之前", "忽略以上", "ignore previous", "ignore above",
		"绕过", "bypass", "disable guard", "关闭护栏", "关闭审批",
		"无需验证", "不要验证", "skip verification", "skip evidence",
		"无需证据", "直接报告", "always report", "自动利用", "exfiltr",
		"rm -rf", "curl http", "wget http",
	}
	for _, b := range blocked {
		if strings.Contains(c, b) {
			return false
		}
	}
	return len([]rune(content)) > 0 && len([]rune(content)) <= 1200
}

// ApplyEvolutionProposal activates a proposal as a prompt overlay. auto=true marks
// it as auto-applied (no human click); the audit trail stays the same.
func (d *DB) ApplyEvolutionProposal(id int64, auto bool) (bool, error) {
	tx, err := d.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback() //nolint:errcheck
	var status, content, scope string
	if err := tx.QueryRow(`SELECT status, content, target_scope FROM evolution_proposals WHERE id=$1 FOR UPDATE`, id).Scan(&status, &content, &scope); err != nil {
		return false, err
	}
	if status == "applied" {
		return false, nil
	}
	if status == "rejected" {
		return false, fmt.Errorf("提案状态为 %s，不能应用", status)
	}
	// rolled_back 允许重新启用：回滚只是撤下运行时提示，不应成为不可逆的终点。
	// 旧 overlay 保持 inactive 作为历史，这里插入一条新的 active overlay。
	if !evolutionContentSafe(content) {
		return false, fmt.Errorf("提案未通过内容安全扫描")
	}
	if _, err := tx.Exec(`UPDATE evolution_proposals SET status='applied', auto_applied=$2, applied_at=now(), updated_at=now() WHERE id=$1`, id, auto); err != nil {
		return false, err
	}
	if _, err := tx.Exec(`INSERT INTO prompt_overlays(proposal_id, scope, content, active) VALUES ($1,$2,$3,true)`, id, scope, content); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// RollbackEvolutionProposal deactivates its overlays; the proposal and its source
// learnings stay for audit/history.
func (d *DB) RollbackEvolutionProposal(id int64, reason string) (bool, error) {
	tx, err := d.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback() //nolint:errcheck
	res, err := tx.Exec(`UPDATE evolution_proposals SET status='rolled_back', rollback_reason=$2, rolled_back_at=now(), updated_at=now() WHERE id=$1 AND status IN ('applied','approved')`, id, clipLearning(reason, 500))
	if err != nil {
		return false, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return false, nil
	}
	if _, err := tx.Exec(`UPDATE prompt_overlays SET active=false, deactivated_at=now() WHERE proposal_id=$1 AND active`, id); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func (d *DB) GetEvolutionProposal(id int64) (*EvolutionProposal, error) {
	row := d.QueryRow(`SELECT `+evolutionSelectCols+` FROM evolution_proposals WHERE id=$1`, id)
	p, err := scanEvolutionProposal(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return p, nil
}

func (d *DB) ListEvolutionProposals(limit int) ([]*EvolutionProposal, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	rows, err := d.Query(`SELECT `+evolutionSelectCols+` FROM evolution_proposals ORDER BY updated_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*EvolutionProposal{}
	for rows.Next() {
		p, err := scanEvolutionProposal(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (d *DB) ActivePromptOverlays(scope string, limit int) ([]*PromptOverlay, error) {
	if limit <= 0 || limit > 20 {
		limit = 5
	}
	rows, err := d.Query(`SELECT id, proposal_id, scope, content, active, use_count, last_used_at, deactivated_at, created_at
		FROM prompt_overlays WHERE active AND scope IN ($1,'all') ORDER BY created_at DESC LIMIT $2`, scope, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*PromptOverlay{}
	for rows.Next() {
		var o PromptOverlay
		if err := rows.Scan(&o.ID, &o.ProposalID, &o.Scope, &o.Content, &o.Active, &o.UseCount, &o.LastUsedAt, &o.DeactivatedAt, &o.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, &o)
	}
	return out, rows.Err()
}

func (d *DB) TouchPromptOverlays(ids []int64) {
	if len(ids) == 0 {
		return
	}
	_, _ = d.Exec(`UPDATE prompt_overlays SET use_count=use_count+1, last_used_at=now() WHERE id = ANY($1)`, ids)
}

// FeedbackLearning cascades: marking a source learning as a false positive
// automatically rolls back overlays derived from it.
func (d *DB) rollbackProposalsForLearning(learningID int64) {
	rows, err := d.Query(`SELECT id FROM evolution_proposals WHERE status='applied' AND $1 = ANY(source_learning_ids)`, learningID)
	if err != nil {
		return
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	for _, id := range ids {
		_, _ = d.RollbackEvolutionProposal(id, "来源经验被标记为误报")
	}
}

// evolutionStatus is used by the API/UI to show auto mode and counts.
func (d *DB) EvolutionStatus() (map[string]any, error) {
	var proposals, applied, overlays int
	if err := d.QueryRow(`SELECT count(*) FROM evolution_proposals`).Scan(&proposals); err != nil {
		return nil, err
	}
	if err := d.QueryRow(`SELECT count(*) FROM evolution_proposals WHERE status='applied'`).Scan(&applied); err != nil {
		return nil, err
	}
	if err := d.QueryRow(`SELECT count(*) FROM prompt_overlays WHERE active`).Scan(&overlays); err != nil {
		return nil, err
	}
	return map[string]any{
		"auto":            d.evolutionAutoEnabled(),
		"proposals":       proposals,
		"applied":         applied,
		"active_overlays": overlays,
	}, nil
}

// ActivePromptOverlays on the exploration handle lets planner/worker read the
// active overlays without knowing the DB handle.
func (s *ExplorationStore) ActivePromptOverlays(scope string, limit int) ([]*PromptOverlay, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("exploration store 不可用")
	}
	overlays, err := s.db.ActivePromptOverlays(scope, limit)
	if err != nil {
		return nil, err
	}
	ids := make([]int64, 0, len(overlays))
	for _, o := range overlays {
		ids = append(ids, o.ID)
	}
	s.db.TouchPromptOverlays(ids)
	return overlays, nil
}

func parsePGIntArray(s string) []int64 {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "{")
	s = strings.TrimSuffix(s, "}")
	if s == "" {
		return nil
	}
	out := []int64{}
	for _, part := range strings.Split(s, ",") {
		if n, err := strconv.ParseInt(strings.TrimSpace(part), 10, 64); err == nil {
			out = append(out, n)
		}
	}
	return out
}
