package server

import (
	"context"
	"testing"
)

func TestSteerWorkRequiresLiveWork(t *testing.T) {
	e := NewEngine(nil)
	_, cancel := context.WithCancelCause(context.Background())
	e.registerWork(7, cancel)

	if err := e.SteerWork(7, "change direction"); err != nil {
		t.Fatalf("steer with live work: %v", err)
	}
	if msg, ok := e.drainSteer(7); !ok || msg != "change direction" {
		t.Fatalf("drained (%q, %v)", msg, ok)
	}

	// detachWork removes the work and its queue; a later steer must fail instead of
	// leaving an orphaned message that a future run on the same intent would drain.
	e.detachWork(7)
	if err := e.SteerWork(7, "late"); err == nil {
		t.Fatal("steer after work finished should fail")
	}
	if _, ok := e.drainSteer(7); ok {
		t.Fatal("no steering should be queued after detach")
	}
}
