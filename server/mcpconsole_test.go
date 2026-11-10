package server

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

type fakeMCPClient struct{ closed int32 }

func (f *fakeMCPClient) Tools(context.Context) ([]actool.CoreTool, error) { return nil, nil }
func (f *fakeMCPClient) Close() error {
	atomic.AddInt32(&f.closed, 1)
	return nil
}

type countingMCPClient struct{ calls int32 }

func (c *countingMCPClient) Tools(context.Context) ([]actool.CoreTool, error) {
	atomic.AddInt32(&c.calls, 1)
	return []actool.CoreTool{}, nil
}
func (c *countingMCPClient) Close() error { return nil }

func TestServerCloseClosesCachedSessions(t *testing.T) {
	a, b := &fakeMCPClient{}, &fakeMCPClient{}
	s := &Server{mcpSessions: map[int64]*mcpConsoleSession{
		1: {cl: a, sem: make(chan struct{}, 1)},
		2: {cl: b, sem: make(chan struct{}, 1)},
	}}
	s.Close()
	if s.mcpSessions != nil {
		t.Error("Close should drop the session map")
	}
	if atomic.LoadInt32(&a.closed) != 1 || atomic.LoadInt32(&b.closed) != 1 {
		t.Errorf("sessions not closed: a=%d b=%d", a.closed, b.closed)
	}
}

func TestSessionAcquireHonorsContext(t *testing.T) {
	s := &mcpConsoleSession{sem: make(chan struct{}, 1)}
	if err := s.acquire(context.Background()); err != nil {
		t.Fatalf("first acquire: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := s.acquire(ctx); err == nil {
		t.Fatal("second acquire should give up when ctx expires, not block forever")
	}
	s.release()
	if err := s.acquire(context.Background()); err != nil {
		t.Fatalf("acquire after release: %v", err)
	}
	s.release()
}

func TestSessionCachesToolList(t *testing.T) {
	cl := &countingMCPClient{}
	s := &mcpConsoleSession{cl: cl, sem: make(chan struct{}, 1)}
	for i := 0; i < 3; i++ {
		if _, err := s.toolList(context.Background()); err != nil {
			t.Fatalf("toolList: %v", err)
		}
	}
	if got := atomic.LoadInt32(&cl.calls); got != 1 {
		t.Errorf("tools/list called %d times, want 1 (cached)", got)
	}
}
