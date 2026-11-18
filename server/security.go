package server

import (
	"net/http"
	"strings"
)

// maxJSONBody bounds request bodies on JSON endpoints. Uploads use their own
// handlers and their own limits (workspace: 512 MiB), so they are excluded here.
const maxJSONBody = 16 << 20

// uploadPaths are the only routes allowed to stream a large body. Everything else
// is JSON and is capped by maxJSONBody.
var uploadPaths = map[string]bool{
	"/api/workspace/upload": true,
	"/api/chat/upload":      true,
	"/api/skills/upload":    true,
}

// securityHeaders adds the browser-side hardening headers that do not depend on
// application behaviour. The CSP keeps inline script/style because the static
// Next.js export relies on both for hydration; the important part is that no
// external script origin is allowed. connect-src stays broad so the SSE stream,
// configured proxies and remote MCP checks keep working.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Content-Security-Policy",
			"default-src 'self'; "+
				"script-src 'self' 'unsafe-inline' 'unsafe-eval'; "+
				"style-src 'self' 'unsafe-inline'; "+
				"img-src 'self' data: blob: https:; "+
				"font-src 'self' data:; "+
				"connect-src 'self' https: http: ws: wss:; "+
				"frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			// Responses can contain tokens, findings and audit rows; never let a
			// shared cache keep them.
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

// limitRequestBody caps JSON request bodies. It has to happen before the handler
// decodes (or streams) the body, and it must be per-request because MaxBytesReader
// is tied to the ResponseWriter for its "too large" error path.
func limitRequestBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil &&
			strings.HasPrefix(r.URL.Path, "/api/") &&
			!uploadPaths[r.URL.Path] &&
			r.Method != http.MethodGet && r.Method != http.MethodHead {
			r.Body = http.MaxBytesReader(w, r.Body, maxJSONBody)
		}
		next.ServeHTTP(w, r)
	})
}
