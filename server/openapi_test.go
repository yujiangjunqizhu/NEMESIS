package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOpenAPIDocumentCoversRegisteredRoutes(t *testing.T) {
	s := &Server{}
	mux := http.NewServeMux()
	s.resetRouteTable()
	s.route(mux, "GET /api/things/{id}", func(http.ResponseWriter, *http.Request) {})
	s.route(mux, "POST /api/auth/login", func(http.ResponseWriter, *http.Request) {})

	spec := s.openAPISpec()
	paths, ok := spec["paths"].(map[string]any)
	if !ok {
		t.Fatalf("paths missing: %#v", spec)
	}
	thing, ok := paths["/api/things/{id}"].(map[string]any)
	if !ok {
		t.Fatalf("registered path missing from spec: %#v", paths)
	}
	get, ok := thing["get"].(map[string]any)
	if !ok {
		t.Fatalf("method missing from path: %#v", thing)
	}
	if _, has := get["security"]; has {
		t.Fatal("protected operation should inherit the global bearerAuth requirement")
	}

	login, ok := paths["/api/auth/login"].(map[string]any)["post"].(map[string]any)
	if !ok {
		t.Fatalf("login operation missing: %#v", paths["/api/auth/login"])
	}
	sec, ok := login["security"].([]any)
	if !ok || len(sec) != 0 {
		t.Fatalf("auth-exempt operation must opt out of security, got %#v", login["security"])
	}
}

func TestOpenAPIConvertsRestWildcards(t *testing.T) {
	s := &Server{}
	mux := http.NewServeMux()
	s.resetRouteTable()
	s.route(mux, "GET /api/files/{path...}", func(http.ResponseWriter, *http.Request) {})

	paths := s.openAPISpec()["paths"].(map[string]any)
	if _, ok := paths["/api/files/{path}"]; !ok {
		t.Fatalf("Go rest wildcard was not converted: %#v", paths)
	}
}

func TestOpenAPIEndpointServesJSON(t *testing.T) {
	s := &Server{}
	mux := http.NewServeMux()
	s.resetRouteTable()
	s.route(mux, "GET /api/openapi.json", s.openAPI)

	rec := httptest.NewRecorder()
	s.openAPI(rec, httptest.NewRequest("GET", "/api/openapi.json", nil))
	if rec.Code != 200 {
		t.Fatalf("status=%d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("content-type=%q", ct)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `"openapi":"3.1.0"`) || !strings.Contains(body, `"/api/openapi.json"`) {
		t.Fatalf("unexpected body: %s", body)
	}
}
