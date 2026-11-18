package db

import (
	"database/sql"
	"time"
)

// ToolAudit is one durable tool-call audit row.
type ToolAudit struct {
	ID      int64     `json:"id"`
	TS      time.Time `json:"ts"`
	TaskID  int64     `json:"task_id,omitempty"`
	ConvID  int64     `json:"conversation_id,omitempty"`
	Tool    string    `json:"tool"`
	Action  string    `json:"action"`
	Reason  string    `json:"reason,omitempty"`
	Command string    `json:"command,omitempty"`
}

// AppendToolAudit persists one gated tool call. In-memory timestamps are unix
// seconds; the DB column is authoritative for ordering (BIGSERIAL id).
func (d *DB) AppendToolAudit(taskID, convID int64, tool, action, reason, command string) error {
	var taskArg, convArg any
	if taskID > 0 {
		taskArg = taskID
	}
	if convID > 0 {
		convArg = convID
	}
	_, err := d.Exec(
		`INSERT INTO tool_audit(task_id, conversation_id, tool, action, reason, command)
		 VALUES($1,$2,$3,$4,$5,$6)`,
		taskArg, convArg, tool, action, reason, command)
	return err
}

// ListToolAudit returns the most recent audit rows, newest first. taskID 0 means
// all tasks (the global audit view).
func (d *DB) ListToolAudit(taskID int64, limit int) ([]*ToolAudit, error) {
	if limit <= 0 || limit > 2000 {
		limit = 200
	}
	var (
		rows *sql.Rows
		err  error
	)
	if taskID > 0 {
		rows, err = d.Query(`SELECT id, ts, COALESCE(task_id,0), COALESCE(conversation_id,0), tool, action, reason, command
			FROM tool_audit WHERE task_id=$1 ORDER BY id DESC LIMIT $2`, taskID, limit)
	} else {
		rows, err = d.Query(`SELECT id, ts, COALESCE(task_id,0), COALESCE(conversation_id,0), tool, action, reason, command
			FROM tool_audit ORDER BY id DESC LIMIT $1`, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*ToolAudit
	for rows.Next() {
		a := &ToolAudit{}
		if err := rows.Scan(&a.ID, &a.TS, &a.TaskID, &a.ConvID, &a.Tool, &a.Action, &a.Reason, &a.Command); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
