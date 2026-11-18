package obs

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var processStart = time.Now()

// counter is an atomic monotonic counter.
type counter struct{ v atomic.Uint64 }

func (c *counter) Inc()          { c.v.Add(1) }
func (c *counter) Add(n uint64)  { c.v.Add(n) }
func (c *counter) Value() uint64 { return c.v.Load() }

// Series is a labelled counter family keyed by a canonical label string.
type Series struct {
	name string
	help string

	mu   sync.Mutex
	vals map[string]*counter
}

// Counter returns (creating if needed) a named counter family. Names must be
// stable and low-cardinality: they become Prometheus series names.
func Counter(name, help string) *Series {
	global.mu.Lock()
	defer global.mu.Unlock()
	if s, ok := global.series[name]; ok {
		return s
	}
	s := &Series{name: name, help: help, vals: map[string]*counter{}}
	global.series[name] = s
	return s
}

// Inc increments the series for the given label values (label order is fixed by
// the call site).
func (s *Series) Inc(labels ...string) { s.Add(1, labels...) }

// Add increases the series by n for the given label values.
func (s *Series) Add(n uint64, labels ...string) {
	key := strings.Join(labels, "\x00")
	s.mu.Lock()
	c, ok := s.vals[key]
	if !ok {
		c = &counter{}
		s.vals[key] = c
	}
	s.mu.Unlock()
	c.Add(n)
}

// Value reads one label combination (used by tests).
func (s *Series) Value(labels ...string) uint64 {
	key := strings.Join(labels, "\x00")
	s.mu.Lock()
	defer s.mu.Unlock()
	if c, ok := s.vals[key]; ok {
		return c.Value()
	}
	return 0
}

// histogram is a sum/count pair — enough for average latency and rate(), which is
// what an operator needs from this service. Full buckets would triple the code
// for no decision anyone makes differently.
type histogram struct {
	sum   atomic.Uint64 // nanoseconds
	count atomic.Uint64
}

// HTTP metrics.
var (
	httpRequests = Counter("nemesis_http_requests_total", "HTTP requests by method, route pattern and status.")
	httpDur      = &SeriesHist{}
)

// SeriesHist is a labelled sum/count family for durations.
type SeriesHist struct {
	mu   sync.Mutex
	vals map[string]*histogram
}

func (h *SeriesHist) observe(key string, d time.Duration) {
	h.mu.Lock()
	v, ok := h.vals[key]
	if !ok {
		if h.vals == nil {
			h.vals = map[string]*histogram{}
		}
		v = &histogram{}
		h.vals[key] = v
	}
	h.mu.Unlock()
	v.sum.Add(uint64(d))
	v.count.Add(1)
}

type registry struct {
	mu       sync.Mutex
	series   map[string]*Series
	gauges   []gaugeEntry
	families []gaugeFamily
}

type gaugeEntry struct {
	name, help string
	fn         func() float64
}

type gaugeFamily struct {
	name, help string
	fn         func() map[string]float64
}

var global = &registry{series: map[string]*Series{}}

// GaugeFunc registers a callback evaluated at scrape time. Use it for state that
// is cheaper to count on demand than to keep in sync on every transition (active
// tasks, pending approvals). Re-registering the same name replaces it.
func GaugeFunc(name, help string, fn func() float64) {
	if fn == nil {
		return
	}
	global.mu.Lock()
	defer global.mu.Unlock()
	for i, g := range global.gauges {
		if g.name == name {
			global.gauges[i] = gaugeEntry{name: name, help: help, fn: fn}
			return
		}
	}
	global.gauges = append(global.gauges, gaugeEntry{name: name, help: help, fn: fn})
}

// GaugeFuncLabels registers a labelled gauge evaluated at scrape time. The
// callback returns label value → number (e.g. task status → count).
func GaugeFuncLabels(name, help string, fn func() map[string]float64) {
	if fn == nil {
		return
	}
	global.mu.Lock()
	defer global.mu.Unlock()
	for i, g := range global.families {
		if g.name == name {
			global.families[i] = gaugeFamily{name: name, help: help, fn: fn}
			return
		}
	}
	global.families = append(global.families, gaugeFamily{name: name, help: help, fn: fn})
}

// Handler serves the Prometheus text exposition format.
func Handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		var b strings.Builder

		fmt.Fprintf(&b, "# HELP nemesis_uptime_seconds Process uptime in seconds.\n")
		fmt.Fprintf(&b, "# TYPE nemesis_uptime_seconds gauge\n")
		fmt.Fprintf(&b, "nemesis_uptime_seconds %d\n", int64(time.Since(processStart).Seconds()))

		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		fmt.Fprintf(&b, "# HELP nemesis_goroutines Current number of goroutines.\n")
		fmt.Fprintf(&b, "# TYPE nemesis_goroutines gauge\nnemesis_goroutines %d\n", runtime.NumGoroutine())
		fmt.Fprintf(&b, "# HELP nemesis_memory_alloc_bytes Bytes of allocated heap objects.\n")
		fmt.Fprintf(&b, "# TYPE nemesis_memory_alloc_bytes gauge\nnemesis_memory_alloc_bytes %d\n", ms.Alloc)
		fmt.Fprintf(&b, "# HELP nemesis_memory_heap_inuse_bytes Bytes in in-use heap spans.\n")
		fmt.Fprintf(&b, "# TYPE nemesis_memory_heap_inuse_bytes gauge\nnemesis_memory_heap_inuse_bytes %d\n", ms.HeapInuse)
		fmt.Fprintf(&b, "# HELP go_goroutines Current number of goroutines.\n")
		fmt.Fprintf(&b, "# TYPE go_goroutines gauge\ngo_goroutines %d\n", runtime.NumGoroutine())
		fmt.Fprintf(&b, "# HELP go_info Go runtime information.\n")
		fmt.Fprintf(&b, "# TYPE go_info gauge\ngo_info{version=%q} 1\n", runtime.Version())

		// HTTP request counters.
		fmt.Fprintf(&b, "# HELP %s %s\n", httpRequests.name, httpRequests.help)
		fmt.Fprintf(&b, "# TYPE %s counter\n", httpRequests.name)
		httpRequests.mu.Lock()
		keys := make([]string, 0, len(httpRequests.vals))
		for k := range httpRequests.vals {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			parts := strings.Split(k, "\x00")
			var labels []string
			for i, p := range parts {
				if i >= 3 {
					break
				}
				names := []string{"method", "route", "status"}
				labels = append(labels, fmt.Sprintf("%s=%q", names[i], p))
			}
			fmt.Fprintf(&b, "%s{%s} %d\n", httpRequests.name, strings.Join(labels, ","), httpRequests.vals[k].Value())
		}
		httpRequests.mu.Unlock()

		// Latency sum/count.
		httpDur.mu.Lock()
		hkeys := make([]string, 0, len(httpDur.vals))
		for k := range httpDur.vals {
			hkeys = append(hkeys, k)
		}
		sort.Strings(hkeys)
		fmt.Fprintf(&b, "# HELP nemesis_http_request_duration_seconds HTTP request latency.\n")
		fmt.Fprintf(&b, "# TYPE nemesis_http_request_duration_seconds summary\n")
		for _, k := range hkeys {
			parts := strings.SplitN(k, "\x00", 2)
			route := ""
			if len(parts) > 1 {
				route = parts[1]
			}
			v := httpDur.vals[k]
			fmt.Fprintf(&b, "nemesis_http_request_duration_seconds_sum{method=%q,route=%q} %.6f\n", parts[0], route, float64(v.sum.Load())/1e9)
			fmt.Fprintf(&b, "nemesis_http_request_duration_seconds_count{method=%q,route=%q} %d\n", parts[0], route, v.count.Load())
		}
		httpDur.mu.Unlock()

		// Application counters registered by other packages.
		global.mu.Lock()
		gauges := append([]gaugeEntry(nil), global.gauges...)
		families := append([]gaugeFamily(nil), global.families...)
		global.mu.Unlock()
		for _, g := range gauges {
			fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s gauge\n%s %g\n", g.name, g.help, g.name, g.name, g.fn())
		}
		for _, g := range families {
			fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s gauge\n", g.name, g.help, g.name)
			vals := g.fn()
			keys := make([]string, 0, len(vals))
			for k := range vals {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				fmt.Fprintf(&b, "%s{label=%q} %g\n", g.name, k, vals[k])
			}
		}

		global.mu.Lock()
		names := make([]string, 0, len(global.series))
		for n := range global.series {
			if n == httpRequests.name {
				continue
			}
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			s := global.series[n]
			fmt.Fprintf(&b, "# TYPE %s counter\n", s.name)
			s.mu.Lock()
			vals := make([]string, 0, len(s.vals))
			for k := range s.vals {
				vals = append(vals, k)
			}
			sort.Strings(vals)
			for _, k := range vals {
				fmt.Fprintf(&b, "%s{%s} %d\n", s.name, labelsFromKey(k), s.vals[k].Value())
			}
			s.mu.Unlock()
		}
		global.mu.Unlock()

		_, _ = w.Write([]byte(b.String()))
	}
}

// labelsFromKey renders a stored label key as a Prometheus label set. Application
// counters use the "name=value" convention in their key parts.
func labelsFromKey(k string) string {
	if k == "" {
		return ""
	}
	parts := strings.Split(k, "\x00")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		name, val, ok := strings.Cut(p, "=")
		if !ok {
			continue
		}
		out = append(out, name+"="+strconv.Quote(val))
	}
	return strings.Join(out, ",")
}

// statusRecorder captures the response status without buffering the body.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(p []byte) (int, error) {
	if s.status == 0 {
		s.status = 200
	}
	return s.ResponseWriter.Write(p)
}

// Unwrap lets http.ResponseController reach Flush (SSE) and Hijack through this
// wrapper — without it every streaming route would break.
func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// Flush is required in addition to Unwrap: the SSE handlers type-assert
// http.Flusher directly (`w.(http.Flusher)`), and an interface assertion does
// not follow Unwrap.
func (s *statusRecorder) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// requestSeq is the fallback source when crypto/rand fails (never in practice).
var requestSeq atomic.Uint64

// requestID echoes a caller-supplied X-Request-ID (bounded) or generates one.
// The ID is returned in the response header and attached to failure/slow logs,
// so a user-reported error can be traced to backend lines.
func requestID(r *http.Request) string {
	if id := strings.TrimSpace(r.Header.Get("X-Request-ID")); id != "" && len(id) <= 128 {
		return id
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err == nil {
		return hex.EncodeToString(b[:])
	}
	return strconv.FormatUint(requestSeq.Add(1), 10)
}

// HTTPMiddleware records every request into the metrics registry. It is the
// outermost handler so auth rejections are counted too.
func HTTPMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		id := requestID(r)
		w.Header().Set("X-Request-ID", id)
		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		if rec.status == 0 {
			rec.status = 200
		}
		route := r.Pattern
		if route == "" {
			// The mux never ran (auth rejection / panic before routing). Keep the
			// label bounded rather than indexing by the raw path.
			route = "unmatched"
		} else if _, p, ok := strings.Cut(route, " "); ok {
			// r.Pattern is the full pattern including the method ("GET /api/tasks").
			// The method is already its own label; keep only the path.
			route = p
		}
		status := strconv.Itoa(rec.status)
		httpRequests.Inc(r.Method, route, status)
		httpDur.observe(r.Method+"\x00"+route, time.Since(start))

		switch {
		case rec.status >= 500:
			Logger().Error("http request failed", slog.String("request_id", id), slog.String("method", r.Method), slog.String("route", route), slog.Int("status", rec.status), slog.Duration("dur", time.Since(start)))
		case time.Since(start) > 5*time.Second:
			Logger().Warn("slow http request", slog.String("request_id", id), slog.String("method", r.Method), slog.String("route", route), slog.Duration("dur", time.Since(start)))
		}
	})
}

// IsLoopback reports whether the request came from the local machine. Used to
// gate unauthenticated operational endpoints (/metrics, /debug/pprof).
func IsLoopback(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// ExternalURLAllowedForMetrics reports whether metrics are enabled for this
// request. Loopback is always allowed; remote scrapers must present
// NEMESIS_METRICS_TOKEN via the X-Metrics-Token header (or ?token=).
// NEMESIS_METRICS=0 disables the endpoint entirely.
func ExternalURLAllowedForMetrics(r *http.Request) bool {
	if os.Getenv("NEMESIS_METRICS") == "0" {
		return false
	}
	if IsLoopback(r) {
		return true
	}
	want := os.Getenv("NEMESIS_METRICS_TOKEN")
	if want == "" {
		return false
	}
	got := r.Header.Get("X-Metrics-Token")
	if got == "" {
		got = r.URL.Query().Get("token")
	}
	return subtleEqual(got, want)
}

func subtleEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := 0; i < len(a); i++ {
		v |= a[i] ^ b[i]
	}
	return v == 0
}
