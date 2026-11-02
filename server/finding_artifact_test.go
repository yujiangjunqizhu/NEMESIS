package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/yujiangjunqizhu/nemesis/agent"
	"github.com/yujiangjunqizhu/nemesis/db"
)

// report_finding in a task must attach the task's delivery artifacts even when
// the model forgets artifact_ids. The reverse workbench filters the "findings
// for this artifact" view by findings.artifact_ids, so an unlinked finding is
// invisible there even though the task recorded it.
func TestReportFindingAutoBindsTaskArtifact(t *testing.T) {
	s, initial, _ := trafficEvidenceServer(t)
	fixture, err := s.m.pg.GetFinding(initial.FindingID)
	if err != nil || fixture == nil || fixture.TaskID == nil {
		t.Fatalf("fixture finding has no task id: %+v err=%v", fixture, err)
	}
	taskID := *fixture.TaskID
	task := s.m.ResolveTask(fmt.Sprint(taskID))
	if task == nil {
		t.Fatalf("task %d not loaded", taskID)
	}
	art, err := s.m.pg.UpsertArtifact(&db.Artifact{
		Name:      "finding-artifact-fixture",
		Path:      "/tmp/finding-artifact-fixture.exe",
		SHA256:    strings.Repeat("a", 64),
		SizeBytes: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.m.pg.DeleteArtifact(art.ID) })
	if err := s.m.pg.LinkTaskArtifacts(taskID, []int64{art.ID}); err != nil {
		t.Fatal(err)
	}

	ts := agent.NewToolSet(task.Store, "worker")
	ts.SetTaskID(taskID)
	var report = workflowTool(t, ts.WorkerTools(), "report_finding")
	result := workflowCall(t, context.Background(), report, map[string]any{
		"vulnclass": "TEST", "name": "artifact auto-bind", "severity": "low",
		"summary": "finding without explicit artifact_ids", "evidence": "test evidence",
	}, false)
	parts := strings.SplitN(result, "\n", 2)
	if len(parts) != 2 {
		t.Fatalf("unexpected report_finding result: %s", result)
	}
	var recorded struct {
		FindingID int64 `json:"finding_id,string"`
	}
	if err := json.Unmarshal([]byte(parts[1]), &recorded); err != nil {
		t.Fatalf("parse report_finding result: %v (%s)", err, result)
	}
	if recorded.FindingID <= 0 {
		t.Fatalf("missing finding id: %s", result)
	}
	f, err := s.m.pg.GetFinding(recorded.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if f == nil || len(f.ArtifactIDs) != 1 || f.ArtifactIDs[0] != art.ID {
		t.Fatalf("finding artifact_ids=%v, want [%d]", f.ArtifactIDs, art.ID)
	}
}
