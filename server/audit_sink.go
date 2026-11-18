package server

import (
	"log"
	"sync"

	"github.com/yujiangjunqizhu/nemesis/db"
	"github.com/yujiangjunqizhu/nemesis/guard"
)

// auditWriter persists tool-call audit entries asynchronously. Audit entries are
// produced on the tool-call hot path, so the sink never blocks: when the buffer
// is full the entry is dropped from the durable stream (the in-memory ring still
// has it) rather than stalling an agent.
type auditWriter struct {
	pg   *db.DB
	ch   chan auditRecord
	done chan struct{}

	mu     sync.Mutex
	closed bool
}

type auditRecord struct {
	taskID, convID                int64
	tool, action, reason, command string
}

func newAuditWriter(pg *db.DB) *auditWriter {
	if pg == nil {
		return nil
	}
	w := &auditWriter{pg: pg, ch: make(chan auditRecord, 4096), done: make(chan struct{})}
	go func() {
		defer close(w.done)
		for rec := range w.ch {
			if err := w.pg.AppendToolAudit(rec.taskID, rec.convID, rec.tool, rec.action, rec.reason, rec.command); err != nil {
				log.Printf("[audit] persist: %v", err)
			}
		}
	}()
	return w
}

// sink returns a guard callback tagged with the owning task id (0 for chat
// conversations, where the conversation id travels in the entry itself).
func (w *auditWriter) sink(taskID int64) func(guard.AuditEntry) {
	if w == nil {
		return nil
	}
	return func(e guard.AuditEntry) {
		// The mutex is what makes close-vs-send safe: a tool call racing shutdown
		// must not send on a closed channel. It is held only for a non-blocking
		// send, so it never stalls an agent.
		w.mu.Lock()
		defer w.mu.Unlock()
		if w.closed {
			return
		}
		select {
		case w.ch <- auditRecord{taskID: taskID, convID: e.ConvID, tool: e.Tool, action: e.Action, reason: e.Reason, command: e.Command}:
		default:
			// Buffer full: prefer dropping history to blocking an agent. The live
			// ring in the guard still shows the call.
		}
	}
}

// Close drains what is buffered and stops the writer. Must run before the DB
// pool closes, or the last entries fail with "database is closed".
func (w *auditWriter) Close() {
	if w == nil {
		return
	}
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return
	}
	w.closed = true
	close(w.ch)
	w.mu.Unlock()
	<-w.done
}
