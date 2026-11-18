package guard

import (
	"context"
	"testing"
	"time"
)

func TestAuditSinkReceivesRecords(t *testing.T) {
	g := New()
	ch := make(chan AuditEntry, 4)
	g.SetAuditSink(func(e AuditEntry) { ch <- e })

	g.record(context.Background(), "Bash", "allow", "", "id")

	select {
	case e := <-ch:
		if e.Tool != "Bash" || e.Action != "allow" || e.Command != "id" {
			t.Fatalf("unexpected sink entry: %+v", e)
		}
	case <-time.After(time.Second):
		t.Fatal("sink was not called")
	}

	// The live ring still has the entry.
	if got := g.Audit(); len(got) != 1 || got[0].Tool != "Bash" {
		t.Fatalf("in-memory audit = %+v", got)
	}
}

func TestAuditSinkNotCalledWithoutInstallingOne(t *testing.T) {
	g := New()
	g.record(context.Background(), "Bash", "allow", "", "id") // must not panic
	if len(g.Audit()) != 1 {
		t.Fatal("entry missing from ring")
	}
}
