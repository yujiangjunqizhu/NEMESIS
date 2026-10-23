package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
)

// =====================================================================
// 交付产物（逆向工作台）
// =====================================================================
//
// 产物是"分析什么"，网络资产是"打到哪"——两者刻意分开：assets 表的 kind 约束与
// 资产图都是网络向的（domain/ip/cidr/icp/keyword），把二进制产物塞进去会污染按
// kind 的统计与范围判定。产物因此有自己的表与自己的页面。

// Artifact is one row in the artifacts table. Identity is the SHA-256: the same
// bytes registered twice is the same artifact, however it was named.
type Artifact struct {
	ID           int64  `json:"id"`
	Name         string `json:"name"`
	Path         string `json:"path"`
	SHA256       string `json:"sha256"`
	SizeBytes    int64  `json:"size_bytes"`
	Format       string `json:"format,omitempty"`
	Architecture string `json:"architecture,omitempty"`
	Note         string `json:"note,omitempty"`
	CreatedAt    string `json:"created_at"`
	UpdatedAt    string `json:"updated_at"`
}

// ArtifactProbe is one REA probe result. Status is deliberately three-valued:
// REA reports "engine not installed" / "format not applicable" as a structured
// conclusion (capability_unavailable / unsupported_target plus a remediation),
// which is an answer worth keeping, not a failure to swallow.
type ArtifactProbe struct {
	ID          int64           `json:"id"`
	ArtifactID  int64           `json:"artifact_id"`
	Operation   string          `json:"operation"`
	Status      string          `json:"status"` // ok | unavailable | error
	Code        string          `json:"code,omitempty"`
	EvidenceID  string          `json:"evidence_id,omitempty"`
	Provider    string          `json:"provider,omitempty"`
	Message     string          `json:"message,omitempty"`
	Remediation string          `json:"remediation,omitempty"`
	Payload     json.RawMessage `json:"payload,omitempty"`
	CreatedAt   string          `json:"created_at"`
}

// ArtifactWithProbes is what the workbench detail view needs: identity plus the
// latest probe per operation.
type ArtifactWithProbes struct {
	Artifact
	Probes []*ArtifactProbe `json:"probes"`
}

// UpsertArtifact registers a product by digest. Re-registering the same bytes
// under a different name/path refreshes where it lives without creating a second
// row — the digest is the identity.
func (d *DB) UpsertArtifact(a *Artifact) (*Artifact, error) {
	var out Artifact
	var format, arch, note sql.NullString
	err := d.QueryRow(`
INSERT INTO artifacts(name, path, sha256, size_bytes, format, architecture, note)
VALUES ($1, $2, $3, $4, NULLIF($5,''), NULLIF($6,''), NULLIF($7,''))
ON CONFLICT (sha256) DO UPDATE
  SET name = EXCLUDED.name,
      path = EXCLUDED.path,
      size_bytes = EXCLUDED.size_bytes,
      format = COALESCE(EXCLUDED.format, artifacts.format),
      architecture = COALESCE(EXCLUDED.architecture, artifacts.architecture),
      note = COALESCE(EXCLUDED.note, artifacts.note)
RETURNING id, name, path, sha256, COALESCE(size_bytes,0), format, architecture, note,
          created_at::text, updated_at::text`,
		a.Name, a.Path, a.SHA256, a.SizeBytes, a.Format, a.Architecture, a.Note,
	).Scan(&out.ID, &out.Name, &out.Path, &out.SHA256, &out.SizeBytes, &format, &arch, &note,
		&out.CreatedAt, &out.UpdatedAt)
	if err != nil {
		return nil, fmt.Errorf("upsert artifact: %w", err)
	}
	out.Format, out.Architecture, out.Note = format.String, arch.String, note.String
	return &out, nil
}

const artifactCols = `id, name, path, sha256, COALESCE(size_bytes,0), format, architecture, note,
	created_at::text, updated_at::text`

func scanArtifact(row interface{ Scan(...any) error }) (*Artifact, error) {
	var a Artifact
	var format, arch, note sql.NullString
	if err := row.Scan(&a.ID, &a.Name, &a.Path, &a.SHA256, &a.SizeBytes,
		&format, &arch, &note, &a.CreatedAt, &a.UpdatedAt); err != nil {
		return nil, err
	}
	a.Format, a.Architecture, a.Note = format.String, arch.String, note.String
	return &a, nil
}

// SetArtifactIdentity records what a probe learned about the bytes. Probes are
// the only source of format/architecture, so this is how a registered artifact
// stops being just (name, path, digest).
func (d *DB) SetArtifactIdentity(id int64, format, arch string) error {
	_, err := d.Exec(`
UPDATE artifacts SET format = COALESCE(NULLIF($2,''), format),
                     architecture = COALESCE(NULLIF($3,''), architecture)
WHERE id = $1`, id, format, arch)
	if err != nil {
		return fmt.Errorf("set artifact identity: %w", err)
	}
	return nil
}

// ListArtifacts returns newest first.
func (d *DB) ListArtifacts() ([]*Artifact, error) {
	rows, err := d.Query(`SELECT ` + artifactCols + ` FROM artifacts ORDER BY id DESC`)
	if err != nil {
		return nil, fmt.Errorf("list artifacts: %w", err)
	}
	defer rows.Close()
	// 空表返回空切片而非 nil：nil 会被编码成 JSON null，调用方少判一次空就是一次白屏。
	out := []*Artifact{}
	for rows.Next() {
		a, err := scanArtifact(rows)
		if err != nil {
			return nil, fmt.Errorf("scan artifact: %w", err)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// GetArtifact returns one artifact by id.
func (d *DB) GetArtifact(id int64) (*Artifact, error) {
	a, err := scanArtifact(d.QueryRow(`SELECT `+artifactCols+` FROM artifacts WHERE id = $1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get artifact: %w", err)
	}
	return a, nil
}

// SaveArtifactProbe appends one probe result.
func (d *DB) SaveArtifactProbe(p *ArtifactProbe) error {
	payload := p.Payload
	if len(payload) == 0 {
		payload = json.RawMessage(`null`)
	}
	_, err := d.Exec(`
INSERT INTO artifact_probes(artifact_id, operation, status, code, evidence_id, provider, message, remediation, payload)
VALUES ($1, $2, $3, NULLIF($4,''), NULLIF($5,''), NULLIF($6,''), NULLIF($7,''), NULLIF($8,''), $9)`,
		p.ArtifactID, p.Operation, p.Status, p.Code, p.EvidenceID, p.Provider, p.Message, p.Remediation, payload)
	if err != nil {
		return fmt.Errorf("save artifact probe: %w", err)
	}
	return nil
}

// ListArtifactProbes returns the newest probe per operation, so a re-run replaces
// what the UI shows instead of stacking duplicates.
func (d *DB) ListArtifactProbes(artifactID int64) ([]*ArtifactProbe, error) {
	rows, err := d.Query(`
SELECT DISTINCT ON (operation)
       id, artifact_id, operation, status, code, evidence_id, provider, message, remediation, payload, created_at::text
FROM artifact_probes
WHERE artifact_id = $1
ORDER BY operation, id DESC`, artifactID)
	if err != nil {
		return nil, fmt.Errorf("list artifact probes: %w", err)
	}
	defer rows.Close()
	// 空表也要返回空切片而不是 nil：nil 切片会被编码成 JSON 的 null，前端拿到
	// null 再 .find() 就整页崩（实测：产物的探测全失败时页面上一点就白屏）。
	out := []*ArtifactProbe{}
	for rows.Next() {
		var p ArtifactProbe
		var code, ev, prov, msg, rem sql.NullString
		var payload []byte
		if err := rows.Scan(&p.ID, &p.ArtifactID, &p.Operation, &p.Status,
			&code, &ev, &prov, &msg, &rem, &payload, &p.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan artifact probe: %w", err)
		}
		p.Code, p.EvidenceID, p.Provider = code.String, ev.String, prov.String
		p.Message, p.Remediation = msg.String, rem.String
		p.Payload = json.RawMessage(payload)
		out = append(out, &p)
	}
	return out, rows.Err()
}

// ClearArtifactProbesExcept removes the artifact's probe rows whose operation is not
// in keep, and returns how many went.
//
// Re-probing must REPLACE the probe set, not accumulate onto it:
// ListArtifactProbes collapses to newest-per-operation, so a probe the new plan
// dropped would linger forever and the UI would keep showing it. 实测：一个 PE 文件
// 重新探测后，界面上仍挂着上一轮按「未知格式」采的 inspect-binary-layout
// （Linux x64 only）——看上去像跑过 Linux 分析。格式探测变准了，不该把旧计划的答案
// 留在屏幕上。
func (d *DB) ClearArtifactProbesExcept(artifactID int64, keep []string) (int64, error) {
	keepSet := make(map[string]bool, len(keep))
	for _, k := range keep {
		keepSet[k] = true
	}
	existing, err := d.ListArtifactProbes(artifactID)
	if err != nil {
		return 0, err
	}
	var removed int64
	for _, p := range existing {
		if keepSet[p.Operation] {
			continue
		}
		res, err := d.Exec(`DELETE FROM artifact_probes WHERE artifact_id=$1 AND operation=$2`,
			artifactID, p.Operation)
		if err != nil {
			return removed, fmt.Errorf("clear stale probe %q: %w", p.Operation, err)
		}
		if n, _ := res.RowsAffected(); n > 0 {
			removed += n
		}
	}
	return removed, nil
}

// DeleteArtifact removes an artifact and (by cascade) its probes. The file on
// disk is untouched — the workbench indexes artifacts, it does not own them.
func (d *DB) DeleteArtifact(id int64) error {
	_, err := d.Exec(`DELETE FROM artifacts WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("delete artifact: %w", err)
	}
	return nil
}

// GetArtifactsByIDs loads several artifacts at once. Used to attach names to
// findings without an N+1 query per row.
func (d *DB) GetArtifactsByIDs(ids []int64) ([]*Artifact, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	rows, err := d.Query(`SELECT `+artifactCols+` FROM artifacts WHERE id = ANY($1)`, ids)
	if err != nil {
		return nil, fmt.Errorf("get artifacts by ids: %w", err)
	}
	defer rows.Close()
	var out []*Artifact
	for rows.Next() {
		a, err := scanArtifact(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// LinkTaskArtifacts attaches artifacts to a task. Re-linking the same pair is a
// no-op rather than an error: the create-task form may resubmit, and a duplicate
// row would carry no information.
func (d *DB) LinkTaskArtifacts(taskID int64, artifactIDs []int64) error {
	if taskID <= 0 || len(artifactIDs) == 0 {
		return nil
	}
	for _, aid := range artifactIDs {
		if _, err := d.Exec(
			`INSERT INTO task_artifacts(task_id, artifact_id) VALUES ($1, $2)
			 ON CONFLICT DO NOTHING`, taskID, aid); err != nil {
			return fmt.Errorf("link artifact %d to task %d: %w", aid, taskID, err)
		}
	}
	return nil
}

// UnlinkTaskArtifact removes the association only; the artifact and its probes
// stay registered in the reverse workbench.
func (d *DB) UnlinkTaskArtifact(taskID, artifactID int64) error {
	_, err := d.Exec(`DELETE FROM task_artifacts WHERE task_id=$1 AND artifact_id=$2`, taskID, artifactID)
	if err != nil {
		return fmt.Errorf("unlink artifact %d from task %d: %w", artifactID, taskID, err)
	}
	return nil
}

// ListTaskArtifacts returns the artifacts linked to a task, newest first. The
// task agents use this to learn what binaries the operator handed them.
func (d *DB) ListTaskArtifacts(taskID int64) ([]*Artifact, error) {
	rows, err := d.Query(`
		SELECT a.id, a.name, a.path, a.sha256,
		       COALESCE(a.size_bytes,0), a.format,
		       a.architecture, a.note,
		       a.created_at::text, a.updated_at::text
		  FROM task_artifacts ta
		  JOIN artifacts a ON a.id = ta.artifact_id
		 WHERE ta.task_id = $1
		 ORDER BY ta.created_at DESC, a.id DESC`, taskID)
	if err != nil {
		return nil, fmt.Errorf("list task artifacts: %w", err)
	}
	defer rows.Close()
	var out []*Artifact
	for rows.Next() {
		a, err := scanArtifact(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ListTaskArtifacts exposes the link table through the store the agents already
// hold, so per-task ToolSets need no extra wiring.
func (s *ExplorationStore) ListTaskArtifacts(taskID int64) ([]*Artifact, error) {
	return s.db.ListTaskArtifacts(taskID)
}
