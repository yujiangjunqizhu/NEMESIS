package server

import (
	"context"
	"testing"
	"time"
)

func TestCancelFinalRound(t *testing.T) {
	e := NewEngine(nil)
	ctx, cancel := context.WithCancelCause(context.Background())
	e.registerFinalRound("t1", cancel)
	e.cancelFinalRound("t1", context.Canceled)
	if ctx.Err() == nil {
		t.Fatal("final planner round was not cancelled")
	}
	e.finishFinalRound("t1")
	e.finalMu.Lock()
	_, still := e.finalCancel["t1"]
	e.finalMu.Unlock()
	if still {
		t.Fatal("finishFinalRound should unregister the cancel func")
	}
}

func TestWaitInflight(t *testing.T) {
	e := NewEngine(nil)
	if !e.beginTaskOperation("t1") {
		t.Fatal("beginTaskOperation should admit when not deleting")
	}
	if e.waitInflight("t1", 20*time.Millisecond) {
		t.Fatal("waitInflight must not report drained while an operation is in flight")
	}
	e.decInflight("t1")
	if !e.waitInflight("t1", time.Second) {
		t.Fatal("waitInflight should observe the drain")
	}
}

func TestStopAllInstallsShutdownBarrier(t *testing.T) {
	e := NewEngine(nil)
	e.StopAll()
	if !e.shuttingDown.Load() {
		t.Fatal("StopAll should set the shutdown barrier")
	}
	// Run must return before touching e.m (nil) once shutting down.
	e.Run(context.Background(), nil)
}
