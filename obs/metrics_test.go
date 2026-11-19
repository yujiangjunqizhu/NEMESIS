package obs

import (
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHTTPMiddlewareRecordsRouteAndStatus(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /test/route", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	})
	h := HTTPMiddleware(mux)

	req := httptest.NewRequest("GET", "/test/route", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if got := httpRequests.Value("GET", "/test/route", "418"); got != 1 {
		t.Fatalf("request counter = %d, want 1", got)
	}
	if rec.Code != http.StatusTeapot {
		t.Fatalf("handler status was not passed through: %d", rec.Code)
	}
}

func TestHTTPMiddlewareLabelsUnmatchedRequests(t *testing.T) {
	// An auth-style rejection happens before the mux runs; the route label must
	// stay bounded instead of indexing by the requested path.
	h := HTTPMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	req := httptest.NewRequest("GET", "/api/tasks/secret-id", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if got := httpRequests.Value("GET", "unmatched", "401"); got != 1 {
		t.Fatalf("unmatched counter = %d, want 1", got)
	}
}

func TestMetricsHandlerExposesProcessGauges(t *testing.T) {
	req := httptest.NewRequest("GET", "/metrics", nil)
	req.RemoteAddr = "127.0.0.1:5555"
	rec := httptest.NewRecorder()
	Handler()(rec, req)

	body := rec.Body.String()
	for _, want := range []string{
		"nemesis_uptime_seconds",
		"nemesis_goroutines",
		"go_info",
		"nemesis_http_requests_total",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics body missing %q", want)
		}
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/plain") {
		t.Errorf("Content-Type=%q, want Prometheus text", ct)
	}
}

func TestMetricsAccessRule(t *testing.T) {
	loopback := httptest.NewRequest("GET", "/metrics", nil)
	loopback.RemoteAddr = "127.0.0.1:1"
	if !ExternalURLAllowedForMetrics(loopback) {
		t.Fatal("loopback must be allowed without a token")
	}

	remote := httptest.NewRequest("GET", "/metrics", nil)
	remote.RemoteAddr = "203.0.113.9:1"
	if ExternalURLAllowedForMetrics(remote) {
		t.Fatal("a remote address must not be allowed without a token")
	}

	t.Setenv("NEMESIS_METRICS_TOKEN", "s3cret")
	remote.Header.Set("X-Metrics-Token", "s3cret")
	if !ExternalURLAllowedForMetrics(remote) {
		t.Fatal("matching X-Metrics-Token must be allowed")
	}

	t.Setenv("NEMESIS_METRICS", "0")
	if ExternalURLAllowedForMetrics(loopback) {
		t.Fatal("NEMESIS_METRICS=0 must disable the endpoint")
	}
}

func TestStatusRecorderKeepsFlusher(t *testing.T) {
	// SSE handlers assert http.Flusher directly; the metrics wrapper must still
	// satisfy that assertion or every streaming route breaks.
	var got string
	h := HTTPMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f, ok := w.(http.Flusher)
		if !ok {
			got = "not-a-flusher"
			return
		}
		got = "flusher"
		_, _ = w.Write([]byte("x"))
		f.Flush()
	}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/stream", nil))
	if got != "flusher" {
		t.Fatalf("handler saw %q, want a working Flusher", got)
	}
}

func TestGaugeFuncIsEvaluatedAtScrape(t *testing.T) {
	value := 3.0
	GaugeFunc("nemesis_test_gauge", "gauge used by tests", func() float64 { return value })
	value = 7

	rec := httptest.NewRecorder()
	Handler()(rec, httptest.NewRequest("GET", "/metrics", nil))
	body := rec.Body.String()
	if !strings.Contains(body, "nemesis_test_gauge 7") {
		t.Fatalf("gauge not evaluated at scrape time:\n%s", body)
	}
	if !strings.Contains(body, "# TYPE nemesis_test_gauge gauge") {
		t.Fatal("gauge type declaration missing")
	}
}

func TestGaugeFuncLabelsAreSortedAndRendered(t *testing.T) {
	GaugeFuncLabels("nemesis_test_task_states", "labelled gauge used by tests", func() map[string]float64 {
		return map[string]float64{"running": 2, "queued": 1}
	})
	rec := httptest.NewRecorder()
	Handler()(rec, httptest.NewRequest("GET", "/metrics", nil))
	body := rec.Body.String()
	for _, want := range []string{
		`nemesis_test_task_states{label="queued"} 1`,
		`nemesis_test_task_states{label="running"} 2`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in:\n%s", want, body)
		}
	}
}

func TestHTTPMiddlewareEchoesOrGeneratesRequestID(t *testing.T) {
	h := HTTPMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))

	req := httptest.NewRequest("GET", "/x", nil)
	req.Header.Set("X-Request-ID", "caller-supplied")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if got := rec.Header().Get("X-Request-ID"); got != "caller-supplied" {
		t.Fatalf("X-Request-ID=%q, want the caller value echoed", got)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/x", nil))
	if got := rec.Header().Get("X-Request-ID"); len(got) != 16 {
		t.Fatalf("generated X-Request-ID=%q, want 16 hex chars", got)
	}
}

func TestSetupDoesNotDeadlockStandardLog(t *testing.T) {
	// slog.SetDefault rewires the standard log package to the slog handler. If the
	// handler writes with log.Print, the two call each other forever. This guards
	// that loop with a timeout instead of hanging the suite.
	Setup()
	done := make(chan struct{})
	go func() {
		Infof("slog line")
		log.Print("standard log line")
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("standard log call deadlocked after obs.Setup")
	}
}
