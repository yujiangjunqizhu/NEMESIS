package db

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// =====================================================================
// 经验库：从已完成任务提炼、跨任务召回
// =====================================================================
//
// 这不是"模型自己变聪明"：它把【已确认漏洞】里的可复用部分（目标形态、
// 漏洞类型、观察/验证手法）固化成结构化经验，下次任务开始时按格式和关键词
// 召回，作为假设注入，并要求用当前证据复验。置信度由人工反馈调整。
//
// 刻意不做的事：
//   - 不把未确认的 fact 写成经验（避免把猜测固化）；
//   - 不自动改 prompt/skill（经验只作为上下文，不修改技能文件）；
//   - 不向经验里写目标机密（evidence 只截取 finding 已有的证据片段）。

type Learning struct {
	ID              int64      `json:"id"`
	SourceTaskID    *int64     `json:"source_task_id,omitempty"`
	SourceFindingID *int64     `json:"source_finding_id,omitempty"`
	Kind            string     `json:"kind"` // positive | negative
	TargetFormat    string     `json:"target_format"`
	VulnClass       string     `json:"vuln_class"`
	Title           string     `json:"title"`
	Pattern         string     `json:"pattern"`
	Approach        string     `json:"approach,omitempty"`
	Evidence        string     `json:"evidence,omitempty"`
	Confidence      float64    `json:"confidence"`
	Confirmations   int        `json:"confirmations"`
	FalsePositives  int        `json:"false_positives"`
	UsageCount      int        `json:"usage_count"`
	SeenCount       int        `json:"seen_count"`
	LastUsedAt      *time.Time `json:"last_used_at,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`

	// confidenceScore is a transient ranking value; never serialized.
	confidenceScore float64
}

type LearningQuery struct {
	TaskID    int64
	Text      string
	Format    string
	VulnClass string
	Limit     int
}

const learningSelectCols = `id, source_task_id, source_finding_id, kind, target_format, vuln_class,
	title, pattern, approach, evidence, confidence, confirmations, false_positives, usage_count, seen_count,
	last_used_at, created_at, updated_at`

func scanLearning(scanner interface {
	Scan(dest ...any) error
}) (*Learning, error) {
	var l Learning
	var srcTask, srcFinding *int64
	var lastUsed *time.Time
	if err := scanner.Scan(&l.ID, &srcTask, &srcFinding, &l.Kind, &l.TargetFormat, &l.VulnClass,
		&l.Title, &l.Pattern, &l.Approach, &l.Evidence, &l.Confidence, &l.Confirmations,
		&l.FalsePositives, &l.UsageCount, &l.SeenCount, &lastUsed, &l.CreatedAt, &l.UpdatedAt); err != nil {
		return nil, err
	}
	l.SourceTaskID = srcTask
	l.SourceFindingID = srcFinding
	l.LastUsedAt = lastUsed
	return &l, nil
}

// DistillTaskLearnings turns a task's confirmed findings into reusable learnings.
// It is idempotent: the same fingerprint reinforces the existing row instead of
// creating duplicates. Returns (created, reinforced).
func (d *DB) DistillTaskLearnings(taskID int64) (int, int, error) {
	if taskID <= 0 {
		return 0, 0, fmt.Errorf("task id 无效")
	}
	findings, _, err := d.ListFindingsPage(FindingFilter{TaskID: strconv.FormatInt(taskID, 10)}, 1, 200)
	if err != nil {
		return 0, 0, fmt.Errorf("list findings: %w", err)
	}
	artifacts, _ := d.ListTaskArtifacts(taskID)
	formats := map[string]bool{}
	for _, a := range artifacts {
		if f := strings.ToLower(strings.TrimSpace(a.Format)); f != "" {
			formats[f] = true
		}
	}

	taskFormat := joinLearningFormats(formats, nil, d)
	created, reinforced := 0, 0
	tx, err := d.Begin()
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback() //nolint:errcheck

	for _, f := range findings {
		if f == nil {
			continue
		}
		switch f.Status {
		case FindingConfirmed:
			// 只有人工/流程确认过的漏洞才固化；pending 的猜测不能进经验库。
		case FindingFixed, FindingResolved:
		default:
			continue
		}
		title := strings.TrimSpace(f.Name)
		if title == "" {
			title = strings.TrimSpace(f.VulnClass)
		}
		pattern := strings.TrimSpace(f.Summary)
		if title == "" && pattern == "" {
			continue
		}
		if title == "" {
			title = firstLearningLine(pattern, 160)
		}
		if pattern == "" {
			pattern = title
		}
		evidence := firstLearningLines(f.Evidence, 1200)
		format := joinLearningFormats(formats, f.ArtifactIDs, d)
		vuln := strings.TrimSpace(f.VulnClass)
		confidence := 0.6
		switch f.Status {
		case FindingConfirmed:
			confidence = 0.9
		case FindingFixed, FindingResolved:
			confidence = 0.85
		}
		fp := learningFingerprint(format, vuln, title, pattern)

		var id int64
		err := tx.QueryRow(`INSERT INTO task_learnings
			(fingerprint, source_task_id, source_finding_id, kind, target_format, vuln_class, title, pattern, approach, evidence, confidence, source_task_ids)
			VALUES ($1,$2,$3,'positive',$4,$5,$6,$7,$8,$9,$10,ARRAY[$2]::bigint[])
			ON CONFLICT (fingerprint) DO NOTHING
			RETURNING id`,
			fp, taskID, f.ID, format, vuln, clipLearning(title, 300), clipLearning(pattern, 4000), clipLearning(f.Worker, 120), clipLearning(evidence, 2000), confidence).Scan(&id)
		if err == nil {
			created++
			continue
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return created, reinforced, fmt.Errorf("insert learning: %w", err)
		}
		// Existing pattern: reinforce it, but do not count the same finding twice.
		if _, err := tx.Exec(`UPDATE task_learnings SET
			confirmations = confirmations + CASE WHEN source_finding_id IS DISTINCT FROM $2 THEN 1 ELSE 0 END,
			seen_count = seen_count + 1,
			confidence = GREATEST(confidence, $3),
			evidence = CASE WHEN $4 <> '' THEN $4 ELSE evidence END,
			source_task_id = COALESCE(source_task_id, $5),
			source_finding_id = COALESCE(source_finding_id, $2),
			source_task_ids = (SELECT array_agg(DISTINCT x) FROM unnest(source_task_ids || ARRAY[$5]::bigint[]) AS x),
			updated_at = now()
			WHERE fingerprint=$1`, fp, f.ID, confidence, clipLearning(evidence, 2000), taskID); err != nil {
			return created, reinforced, fmt.Errorf("reinforce learning: %w", err)
		}
		reinforced++
	}
	// 负经验：blocked/exhausted 的意图是"这条路走不通"的直接证据，规划时
	// 应避免重复。只记录有描述和原因的意图；没有原因时用状态本身。
	var explorationID int64
	if err := tx.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&explorationID); err != nil {
		return created, reinforced, fmt.Errorf("load task exploration: %w", err)
	}
	type blockedIntent struct {
		desc, state, reason string
	}
	var blocked []blockedIntent
	rows, qerr := tx.Query(`SELECT id, payload, state, COALESCE(blocked_reason,'')
		FROM exploration_nodes
		WHERE exploration_id=$1 AND kind='intent' AND state IN ('blocked','exhausted')
		ORDER BY updated_at DESC LIMIT 20`, explorationID)
	if qerr != nil {
		return created, reinforced, fmt.Errorf("query blocked intents: %w", qerr)
	}
	for rows.Next() {
		var nodeID int64
		var payload []byte
		var state, reason string
		if err := rows.Scan(&nodeID, &payload, &state, &reason); err != nil {
			rows.Close()
			return created, reinforced, fmt.Errorf("scan blocked intent: %w", err)
		}
		var obj map[string]any
		_ = json.Unmarshal(payload, &obj)
		if desc := learningPayloadText(obj); desc != "" {
			blocked = append(blocked, blockedIntent{desc: desc, state: state, reason: reason})
		}
	}
	rows.Close()
	// rows 必须先关闭再发 INSERT：同一连接上挂着未读完的游标时再查询会
	// 触发 driver: bad connection。
	for _, b := range blocked {
		title := "避开：" + clipLearning(b.desc, 160)
		reason := b.reason
		if strings.TrimSpace(reason) == "" {
			reason = b.state
		}
		pattern := fmt.Sprintf("尝试「%s」；结果：%s；原因：%s", clipLearning(b.desc, 600), b.state, clipLearning(reason, 400))
		fp := learningFingerprint(taskFormat, "", title, pattern)
		var id int64
		err := tx.QueryRow(`INSERT INTO task_learnings
			(fingerprint, source_task_id, source_finding_id, kind, target_format, vuln_class, title, pattern, approach, evidence, confidence, source_task_ids)
			VALUES ($1,$2,NULL,'negative',$3,'',$4,$5,$6,$7,0.45,ARRAY[$2]::bigint[])
			ON CONFLICT (fingerprint) DO NOTHING
			RETURNING id`,
			fp, taskID, taskFormat, title, pattern, b.state, clipLearning(reason, 1000)).Scan(&id)
		if err == nil {
			created++
			continue
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return created, reinforced, fmt.Errorf("insert negative learning: %w", err)
		}
		if _, err := tx.Exec(`UPDATE task_learnings SET seen_count=seen_count+1,
			source_task_ids=(SELECT array_agg(DISTINCT x) FROM unnest(source_task_ids || ARRAY[$2]::bigint[]) AS x),
			updated_at=now() WHERE fingerprint=$1`, fp, taskID); err == nil {
			reinforced++
		}
	}

	if _, err := tx.Exec(`UPDATE tasks SET learnings_distilled_at=now() WHERE id=$1`, taskID); err != nil {
		return created, reinforced, err
	}
	if err := tx.Commit(); err != nil {
		return created, reinforced, err
	}
	return created, reinforced, nil
}

func joinLearningFormats(taskFormats map[string]bool, artifactIDs []int64, d *DB) string {
	set := map[string]bool{}
	for f := range taskFormats {
		set[f] = true
	}
	if len(set) == 0 && len(artifactIDs) > 0 {
		if artifacts, err := d.GetArtifactsByIDs(artifactIDs); err == nil {
			for _, a := range artifacts {
				if f := strings.ToLower(strings.TrimSpace(a.Format)); f != "" {
					set[f] = true
				}
			}
		}
	}
	if len(set) == 0 {
		return "unknown"
	}
	out := make([]string, 0, len(set))
	for f := range set {
		out = append(out, f)
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

func learningFingerprint(format, vuln, title, pattern string) string {
	norm := strings.ToLower(strings.Join([]string{format, vuln, title, clipLearning(pattern, 400)}, "|"))
	sum := sha256.Sum256([]byte(norm))
	return hex.EncodeToString(sum[:])
}

func clipLearning(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max]
}

func firstLearningLine(s string, max int) string {
	for _, line := range strings.Split(s, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			return clipLearning(line, max)
		}
	}
	return ""
}

func firstLearningLines(s string, max int) string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
			if len(out) >= 3 {
				break
			}
		}
	}
	return clipLearning(strings.Join(out, "\n"), max)
}

// SearchLearnings filters by task/format/vuln class, then ranks lexically. No
// embedding model: the corpus is small and technical terms are literal.
func (d *DB) SearchLearnings(q LearningQuery) ([]*Learning, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = 5
	}
	if limit > 20 {
		limit = 20
	}
	formats := []string{}
	if q.Format != "" {
		formats = []string{strings.ToLower(strings.TrimSpace(q.Format))}
	} else if q.TaskID > 0 {
		if artifacts, err := d.ListTaskArtifacts(q.TaskID); err == nil {
			seen := map[string]bool{}
			for _, a := range artifacts {
				f := strings.ToLower(strings.TrimSpace(a.Format))
				if f != "" && !seen[f] {
					seen[f] = true
					formats = append(formats, f)
				}
			}
		}
	}

	sqlText := `SELECT ` + learningSelectCols + ` FROM task_learnings`
	var conds []string
	var args []any
	if len(formats) > 0 {
		parts := make([]string, 0, len(formats))
		for _, f := range formats {
			args = append(args, "%"+f+"%")
			parts = append(parts, fmt.Sprintf("target_format ILIKE $%d", len(args)))
		}
		conds = append(conds, "(target_format='' OR "+strings.Join(parts, " OR ")+")")
	}
	if strings.TrimSpace(q.VulnClass) != "" {
		args = append(args, "%"+strings.TrimSpace(q.VulnClass)+"%")
		conds = append(conds, fmt.Sprintf("vuln_class ILIKE $%d", len(args)))
	}
	if len(conds) > 0 {
		sqlText += " WHERE " + strings.Join(conds, " AND ")
	}
	sqlText += " ORDER BY confidence DESC, confirmations DESC, updated_at DESC LIMIT 500"
	rows, err := d.Query(sqlText, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var all []*Learning
	for rows.Next() {
		l, err := scanLearning(rows)
		if err != nil {
			return nil, err
		}
		all = append(all, l)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	text := strings.ToLower(strings.TrimSpace(q.Text))
	tokens := learningTokens(text)
	for _, l := range all {
		hay := strings.ToLower(l.Title + " " + l.Pattern + " " + l.VulnClass + " " + l.TargetFormat)
		score := l.Confidence*3 + float64(minInt(l.Confirmations, 10))*0.15 - float64(l.FalsePositives)*0.3
		if text != "" && strings.Contains(hay, text) {
			score += 2
		}
		for _, tok := range tokens {
			if strings.Contains(hay, tok) {
				score += 0.6
			}
		}
		for _, f := range formats {
			if strings.Contains(strings.ToLower(l.TargetFormat), f) {
				score += 1.5
			}
		}
		if q.VulnClass != "" && strings.Contains(strings.ToLower(l.VulnClass), strings.ToLower(q.VulnClass)) {
			score += 1.5
		}
		// score is not persisted; use a shadow field via a wrapper.
		l.confidenceScore = score
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].confidenceScore > all[j].confidenceScore })
	if len(all) > limit {
		all = all[:limit]
	}
	return all, nil
}

// confidenceScore is kept unexported so API payloads stay clean.

func learningTokens(text string) []string {
	fields := strings.FieldsFunc(text, func(r rune) bool {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '_', r == '-':
			return false
		default:
			return true
		}
	})
	out := make([]string, 0, len(fields))
	seen := map[string]bool{}
	for _, f := range fields {
		f = strings.TrimSpace(f)
		if len([]rune(f)) < 2 || seen[f] {
			continue
		}
		seen[f] = true
		out = append(out, f)
		if len(out) >= 12 {
			break
		}
	}
	// CJK text has no spaces; keep short character n-grams from the raw query.
	runes := []rune(text)
	for i := 0; i+1 < len(runes) && len(out) < 16; i++ {
		bigram := string(runes[i : i+2])
		if strings.ContainsAny(bigram, " \t\n") {
			continue
		}
		if !seen[bigram] {
			seen[bigram] = true
			out = append(out, bigram)
		}
	}
	return out
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// FeedbackLearning applies a human signal to one learning.
func (d *DB) FeedbackLearning(id int64, signal string) (*Learning, error) {
	var query string
	switch strings.ToLower(strings.TrimSpace(signal)) {
	case "confirmed":
		query = `UPDATE task_learnings SET confidence=LEAST(1, ROUND((confidence+0.05)::numeric, 2)::double precision), confirmations=confirmations+1, updated_at=now() WHERE id=$1`
	case "false_positive", "false-positive":
		query = `UPDATE task_learnings SET confidence=GREATEST(0, ROUND((confidence-0.25)::numeric, 2)::double precision), false_positives=false_positives+1, updated_at=now() WHERE id=$1`
	case "used":
		query = `UPDATE task_learnings SET usage_count=usage_count+1, last_used_at=now(), updated_at=now() WHERE id=$1`
	default:
		return nil, fmt.Errorf("signal 只支持 confirmed / false_positive / used")
	}
	if _, err := d.Exec(query, id); err != nil {
		return nil, err
	}
	if strings.EqualFold(strings.TrimSpace(signal), "false_positive") || strings.EqualFold(strings.TrimSpace(signal), "false-positive") {
		d.rollbackProposalsForLearning(id)
	}
	return d.GetLearning(id)
}

func (d *DB) GetLearning(id int64) (*Learning, error) {
	row := d.QueryRow(`SELECT `+learningSelectCols+` FROM task_learnings WHERE id=$1`, id)
	l, err := scanLearning(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return l, nil
}

func (d *DB) ListLearnings(limit int) ([]*Learning, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	rows, err := d.Query(`SELECT `+learningSelectCols+` FROM task_learnings ORDER BY confidence DESC, confirmations DESC, updated_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Learning{}
	for rows.Next() {
		l, err := scanLearning(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

func (d *DB) TaskLearningsDistilled(taskID int64) (bool, error) {
	var at *time.Time
	if err := d.QueryRow(`SELECT learnings_distilled_at FROM tasks WHERE id=$1`, taskID).Scan(&at); err != nil {
		return false, err
	}
	return at != nil, nil
}

// SearchLearnings on the exploration handle defaults the task filter to this
// store's task, so planner/worker tools do not have to pass it explicitly.
func (s *ExplorationStore) SearchLearnings(q LearningQuery) ([]*Learning, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("exploration store 不可用")
	}
	if q.TaskID == 0 {
		if id, err := s.TaskID(); err == nil {
			q.TaskID = id
		}
	}
	return s.db.SearchLearnings(q)
}

// learningPayloadText extracts the human-readable intent description.
func learningPayloadText(obj map[string]any) string {
	for _, k := range []string{"description", "goal", "summary", "title"} {
		if v, ok := obj[k].(string); ok {
			if v = strings.TrimSpace(v); v != "" {
				return v
			}
		}
	}
	return ""
}
