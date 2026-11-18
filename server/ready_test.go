package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestReadyFailsWithoutDatabase(t *testing.T) {
	s := &Server{m: &Manager{}}
	rec := httptest.NewRecorder()
	s.ready(rec, httptest.NewRequest("GET", "/api/ready", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d, want 503", rec.Code)
	}
}

func TestReadyReportsReachableDatabase(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	s := &Server{m: m}
	rec := httptest.NewRecorder()
	s.ready(rec, httptest.NewRequest("GET", "/api/ready", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d, want 200; body=%s", rec.Code, rec.Body.String())
	}
}
