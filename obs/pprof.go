package obs

import (
	"net/http"
	"net/http/pprof"
)

// RegisterPprof mounts the standard Go profiling handlers on mux. It is only
// called when NEMESIS_PPROF=1; callers must keep the handlers local-only (the
// profiles expose heap contents, goroutine stacks and command line).
//
// The handlers are registered explicitly instead of importing net/http/pprof for
// its side effect, because the global DefaultServeMux is never served here.
func RegisterPprof(mux *http.ServeMux, localOnly func(*http.Request) bool) {
	guard := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !localOnly(r) {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			h(w, r)
		}
	}
	mux.HandleFunc("GET /debug/pprof/", guard(pprof.Index))
	mux.HandleFunc("GET /debug/pprof/cmdline", guard(pprof.Cmdline))
	mux.HandleFunc("GET /debug/pprof/profile", guard(pprof.Profile))
	mux.HandleFunc("GET /debug/pprof/symbol", guard(pprof.Symbol))
	mux.HandleFunc("POST /debug/pprof/symbol", guard(pprof.Symbol))
	mux.HandleFunc("GET /debug/pprof/trace", guard(pprof.Trace))
	mux.HandleFunc("GET /debug/pprof/allocs", guard(pprof.Handler("allocs").ServeHTTP))
	mux.HandleFunc("GET /debug/pprof/block", guard(pprof.Handler("block").ServeHTTP))
	mux.HandleFunc("GET /debug/pprof/goroutine", guard(pprof.Handler("goroutine").ServeHTTP))
	mux.HandleFunc("GET /debug/pprof/heap", guard(pprof.Handler("heap").ServeHTTP))
	mux.HandleFunc("GET /debug/pprof/mutex", guard(pprof.Handler("mutex").ServeHTTP))
	mux.HandleFunc("GET /debug/pprof/threadcreate", guard(pprof.Handler("threadcreate").ServeHTTP))
}
