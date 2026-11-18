package db

import (
	"strings"
	"testing"
)

func TestSchemaRevisionIsStableHash(t *testing.T) {
	rev := SchemaRevision()
	if len(rev) != 64 {
		t.Fatalf("schema revision = %q, want a 64-char sha256 hex", rev)
	}
	if strings.ToLower(rev) != rev {
		t.Fatalf("schema revision should be lowercase hex: %q", rev)
	}
	if SchemaRevision() != rev {
		t.Fatal("schema revision must be computed once and stable")
	}
}

func TestToolAuditRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	const marker = "audit-roundtrip-marker"
	const fakeTask = int64(987654321)
	defer d.Exec(`DELETE FROM tool_audit WHERE command LIKE $1`, marker+"%")

	if err := d.AppendToolAudit(fakeTask, 42, "Bash", "block", "policy", marker+" rm -rf /"); err != nil {
		t.Fatal(err)
	}

	rows, err := d.ListToolAudit(fakeTask, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 {
		t.Fatal("no rows returned for the task filter")
	}
	got := rows[0]
	if got.Tool != "Bash" || got.Action != "block" || got.Reason != "policy" || got.ConvID != 42 {
		t.Fatalf("unexpected audit row: %+v", got)
	}
	if !strings.HasPrefix(got.Command, marker) {
		t.Fatalf("command = %q", got.Command)
	}
	if got.TS.IsZero() {
		t.Fatal("ts was not populated by the DB")
	}

	all, err := d.ListToolAudit(0, 10)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range all {
		if r.TaskID == fakeTask && strings.HasPrefix(r.Command, marker) {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("unfiltered listing did not include the row")
	}
}

func TestSchemaRevisionRecorded(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	var applied string
	if err := d.QueryRow(
		`SELECT version FROM schema_migrations ORDER BY applied_at DESC, version DESC LIMIT 1`).Scan(&applied); err != nil {
		t.Fatal(err)
	}
	if applied != SchemaRevision() {
		t.Fatalf("recorded schema revision = %q, want %q", applied, SchemaRevision())
	}

	// Re-opening must be a no-op migration, not a second recorded apply.
	before := 0
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version=$1`, applied).Scan(&before); err != nil {
		t.Fatal(err)
	}
	d2, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()
	after := 0
	if err := d2.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version=$1`, applied).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("schema row count changed on reopen: %d -> %d", before, after)
	}
}
