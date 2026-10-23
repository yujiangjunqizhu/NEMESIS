package db

import (
	"encoding/json"
	"fmt"
	"time"
)

// RuntimeSession is one LLDB observation run of an artifact. file_address and
// load_address both come from REA's observation payload; keeping them here means
// every consumer gets the slide without re-deriving it.
type RuntimeSession struct {
	ID               int64             `json:"id"`
	ArtifactID       int64             `json:"artifact_id"`
	EvidenceID       string            `json:"evidence_id"`
	PayloadDigest    string            `json:"payload_digest"`
	PID              *int              `json:"pid,omitempty"`
	Architecture     string            `json:"architecture"`
	ModulePath       string            `json:"module_path"`
	ModuleUUID       string            `json:"module_uuid"`
	Slide            int64             `json:"slide"`
	Arguments        []string          `json:"arguments"`
	Environment      map[string]string `json:"environment"`
	WorkingDir       string            `json:"working_directory"`
	Debugger         string            `json:"debugger"`
	Outcome          string            `json:"outcome"`
	ExitStatus       *int              `json:"exit_status,omitempty"`
	ElapsedMS        int64             `json:"elapsed_ms"`
	ObservationCount int               `json:"observation_count"`
	CreatedAt        time.Time         `json:"created_at"`
}

// Observation is one breakpoint hit: which symbol/method, the static and runtime
// addresses, the argument registers, and the backtrace.
type Observation struct {
	ID              int64           `json:"id"`
	SessionID       int64           `json:"session_id"`
	ArtifactID      int64           `json:"artifact_id"`
	Sequence        int             `json:"sequence"`
	BreakpointIndex int             `json:"breakpoint_index"`
	TargetName      string          `json:"target_name"`
	Module          string          `json:"module"`
	StaticVA        *int64          `json:"static_va,omitempty"`
	RuntimeVA       *int64          `json:"runtime_va,omitempty"`
	ThreadID        *int            `json:"thread_id,omitempty"`
	ElapsedMS       int64           `json:"elapsed_ms"`
	ReceiverClass   string          `json:"receiver_class,omitempty"`
	Registers       json.RawMessage `json:"registers"`
	Backtrace       json.RawMessage `json:"backtrace"`
	CreatedAt       time.Time       `json:"created_at"`
}

// SaveRuntimeSession inserts a run (or returns the existing row for the same
// evidence). Evidence IDs repeat because the conversation panel re-parses the
// same payload on every poll.
func (d *DB) SaveRuntimeSession(s *RuntimeSession) (int64, error) {
	args, _ := json.Marshal(s.Arguments)
	env, _ := json.Marshal(s.Environment)
	if args == nil {
		args = []byte("[]")
	}
	if env == nil {
		env = []byte("{}")
	}
	if s.PayloadDigest != "" {
		var id int64
		err := d.QueryRow(`
INSERT INTO artifact_runtime_sessions
  (artifact_id,evidence_id,payload_digest,pid,architecture,module_path,module_uuid,slide,
   arguments,environment,working_dir,debugger,outcome,exit_status,elapsed_ms)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
ON CONFLICT (artifact_id, payload_digest) WHERE payload_digest <> ''
DO UPDATE SET evidence_id = EXCLUDED.evidence_id
RETURNING id`,
			s.ArtifactID, s.EvidenceID, s.PayloadDigest, s.PID, s.Architecture, s.ModulePath, s.ModuleUUID, s.Slide,
			args, env, s.WorkingDir, s.Debugger, s.Outcome, s.ExitStatus, s.ElapsedMS).Scan(&id)
		if err != nil {
			return 0, fmt.Errorf("save runtime session: %w", err)
		}
		return id, nil
	}
	var id int64
	err := d.QueryRow(`
INSERT INTO artifact_runtime_sessions
  (artifact_id,evidence_id,payload_digest,pid,architecture,module_path,module_uuid,slide,
   arguments,environment,working_dir,debugger,outcome,exit_status,elapsed_ms)
VALUES ($1,'','',$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
RETURNING id`,
		s.ArtifactID, s.PID, s.Architecture, s.ModulePath, s.ModuleUUID, s.Slide,
		args, env, s.WorkingDir, s.Debugger, s.Outcome, s.ExitStatus, s.ElapsedMS).Scan(&id)
	if err != nil {
		return 0, fmt.Errorf("save runtime session: %w", err)
	}
	return id, nil
}

// AddObservation inserts one hit. Re-parsing the same payload is a no-op.
func (d *DB) AddObservation(o *Observation) error {
	regs := o.Registers
	if len(regs) == 0 {
		regs = json.RawMessage("[]")
	}
	bt := o.Backtrace
	if len(bt) == 0 {
		bt = json.RawMessage("[]")
	}
	_, err := d.Exec(`
INSERT INTO artifact_observations
  (session_id,artifact_id,sequence,breakpoint_index,target_name,module,
   static_va,runtime_va,thread_id,elapsed_ms,receiver_class,registers,backtrace)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
ON CONFLICT (session_id, sequence) DO NOTHING`,
		o.SessionID, o.ArtifactID, o.Sequence, o.BreakpointIndex, o.TargetName, o.Module,
		o.StaticVA, o.RuntimeVA, o.ThreadID, o.ElapsedMS, o.ReceiverClass, regs, bt)
	if err != nil {
		return fmt.Errorf("add observation: %w", err)
	}
	return nil
}

// ListRuntimeSessions returns newest-first, with the hit count per session.
func (d *DB) ListRuntimeSessions(artifactID int64, limit int) ([]*RuntimeSession, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := d.Query(`
SELECT s.id, s.artifact_id, s.evidence_id, s.payload_digest, s.pid, s.architecture, s.module_path, s.module_uuid,
       s.slide, s.arguments, s.environment, s.working_dir, s.debugger, s.outcome,
       s.exit_status, s.elapsed_ms, s.created_at,
       (SELECT count(*) FROM artifact_observations o WHERE o.session_id = s.id)
  FROM artifact_runtime_sessions s
 WHERE s.artifact_id = $1
 ORDER BY s.id DESC
 LIMIT $2`, artifactID, limit)
	if err != nil {
		return nil, fmt.Errorf("list runtime sessions: %w", err)
	}
	defer rows.Close()
	var out []*RuntimeSession
	for rows.Next() {
		s := &RuntimeSession{}
		var args, env []byte
		if err := rows.Scan(&s.ID, &s.ArtifactID, &s.EvidenceID, &s.PayloadDigest, &s.PID, &s.Architecture,
			&s.ModulePath, &s.ModuleUUID, &s.Slide, &args, &env, &s.WorkingDir, &s.Debugger,
			&s.Outcome, &s.ExitStatus, &s.ElapsedMS, &s.CreatedAt, &s.ObservationCount); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(args, &s.Arguments)
		_ = json.Unmarshal(env, &s.Environment)
		out = append(out, s)
	}
	return out, rows.Err()
}

// ListObservations returns hits for one artifact, newest first. staticVA > 0
// narrows to hits whose static address falls in [staticVA, staticVA+size).
func (d *DB) ListObservations(artifactID int64, limit int, staticVA, size int64) ([]*Observation, error) {
	if limit <= 0 {
		limit = 200
	}
	q := `SELECT id, session_id, artifact_id, sequence, breakpoint_index, target_name, module,
	             static_va, runtime_va, thread_id, elapsed_ms, receiver_class, registers, backtrace, created_at
	        FROM artifact_observations
	       WHERE artifact_id = $1`
	args := []any{artifactID}
	if staticVA > 0 && size > 0 {
		q += ` AND static_va >= $2 AND static_va < $3`
		args = append(args, staticVA, staticVA+size)
	}
	q += ` ORDER BY id DESC LIMIT $` + fmt.Sprint(len(args)+1)
	args = append(args, limit)
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, fmt.Errorf("list observations: %w", err)
	}
	defer rows.Close()
	var out []*Observation
	for rows.Next() {
		o := &Observation{}
		if err := rows.Scan(&o.ID, &o.SessionID, &o.ArtifactID, &o.Sequence, &o.BreakpointIndex,
			&o.TargetName, &o.Module, &o.StaticVA, &o.RuntimeVA, &o.ThreadID, &o.ElapsedMS,
			&o.ReceiverClass, &o.Registers, &o.Backtrace, &o.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}