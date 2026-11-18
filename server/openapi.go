package server

import (
	"net/http"
	"sort"
	"strings"
	"sync"
)

// routeInfo is one registered /api route. It is captured by (s *Server).route at
// registration time, so the OpenAPI document can never drift from the mux.
type routeInfo struct {
	Method string
	Path   string
}

// routeTable collects registrations. Handler() may be called more than once (as
// tests do), so the table is reset per build and guarded.
type routeTable struct {
	mu     sync.Mutex
	routes []routeInfo
}

func (s *Server) route(mux *http.ServeMux, pattern string, h http.HandlerFunc) {
	mux.HandleFunc(pattern, h)
	method, path, ok := strings.Cut(pattern, " ")
	if !ok {
		method, path = "ANY", pattern
	}
	s.routes.mu.Lock()
	s.routes.routes = append(s.routes.routes, routeInfo{Method: method, Path: path})
	s.routes.mu.Unlock()
}

func (s *Server) resetRouteTable() {
	s.routes.mu.Lock()
	s.routes.routes = nil
	s.routes.mu.Unlock()
}

func (s *Server) routeSnapshot() []routeInfo {
	s.routes.mu.Lock()
	defer s.routes.mu.Unlock()
	out := make([]routeInfo, len(s.routes.routes))
	copy(out, s.routes.routes)
	return out
}

// authExempt reports whether a path is reachable without a JWT (mirrors
// requireAuth's exemption rule).
func authExempt(path string) bool {
	return strings.HasPrefix(path, "/api/auth/") || path == "/api/health" || path == "/api/ready"
}

// openAPISpec renders a minimal but accurate OpenAPI 3.1 document: every route
// the mux serves, the auth requirement per operation, and generic response
// envelopes. It deliberately does not invent request/response schemas — the
// handlers accept free-form JSON and a wrong schema is worse than none.
func (s *Server) openAPISpec() map[string]any {
	type op struct{ method, path string }
	paths := map[string]map[string]any{}
	for _, r := range s.routeSnapshot() {
		if !strings.HasPrefix(r.Path, "/api/") {
			continue
		}
		// OpenAPI has no rest-wildcard syntax; {name...} becomes {name}.
		path := strings.ReplaceAll(r.Path, "...}", "}")
		if paths[path] == nil {
			paths[path] = map[string]any{}
		}
		method := strings.ToLower(r.Method)
		operationID := strings.NewReplacer("/", "_", "{", "", "}", "").Replace(method + r.Path)
		opDoc := map[string]any{
			"operationId": strings.Trim(operationID, "_"),
			"summary":     r.Method + " " + r.Path,
			"responses": map[string]any{
				"200": map[string]any{"description": "成功"},
				"400": map[string]any{"description": "请求格式错误"},
				"401": map[string]any{"description": "未授权"},
				"500": map[string]any{"description": "服务端错误"},
			},
		}
		if authExempt(r.Path) {
			opDoc["security"] = []any{}
		}
		paths[path][method] = opDoc
	}

	// Stable ordering makes the document diffable.
	orderedPaths := make(map[string]any, len(paths))
	keys := make([]string, 0, len(paths))
	for k := range paths {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		orderedPaths[k] = paths[k]
	}

	return map[string]any{
		"openapi": "3.1.0",
		"info": map[string]any{
			"title":       "NEMESIS API",
			"version":     BuildVersion,
			"description": "由路由表自动生成。请求/响应体为自由 JSON，具体字段见 handlers 与 README。",
		},
		"servers": []any{map[string]any{"url": "/"}},
		"components": map[string]any{
			"securitySchemes": map[string]any{
				"bearerAuth": map[string]any{"type": "http", "scheme": "bearer", "bearerFormat": "JWT"},
			},
		},
		"security": []any{map[string]any{"bearerAuth": []any{}}},
		"paths":    orderedPaths,
	}
}

func (s *Server) openAPI(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.openAPISpec())
}
