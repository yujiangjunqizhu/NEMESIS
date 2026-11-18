package db

import (
	"database/sql"
	"errors"
)

// ErrFindingCVSSNotFound is returned when the finding row does not exist.
var ErrFindingCVSSNotFound = errors.New("finding not found")

// FindingCVSS is the optional CVSS assessment attached to one finding. It lives
// in its own table so the finding list scan (findingSelectCols/scanFindings) does
// not change; only the detail and patch paths read it.
type FindingCVSS struct {
	Score  float64 `json:"score"`
	Vector string  `json:"vector"`
}

// SetFindingCVSS upserts the score/vector for a finding. An empty vector clears
// the vector while keeping the numeric score (the UI clears both together).
func (d *DB) SetFindingCVSS(id int64, score float64, vector string) error {
	var exists bool
	if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM findings WHERE id=$1)`, id).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return ErrFindingCVSSNotFound
	}
	_, err := d.Exec(`INSERT INTO finding_cvss(finding_id, score, vector)
VALUES($1,$2,$3)
ON CONFLICT (finding_id) DO UPDATE
SET score=EXCLUDED.score, vector=EXCLUDED.vector, updated_at=now()`, id, score, vector)
	return err
}

// GetFindingCVSS returns nil (no error) when the finding has no assessment yet.
func (d *DB) GetFindingCVSS(id int64) (*FindingCVSS, error) {
	var cv FindingCVSS
	err := d.QueryRow(`SELECT score, vector FROM finding_cvss WHERE finding_id=$1`, id).Scan(&cv.Score, &cv.Vector)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &cv, nil
}
