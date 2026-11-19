// Package obs holds the process-wide observability primitives: a slog logger that
// also feeds the existing UI log sink, a small Prometheus-text metrics registry,
// and the HTTP middleware that records request counts/latency.
//
// It deliberately depends on nothing but the standard library: the backend ships
// as a single binary and an extra metrics SDK is not worth the build surface for
// the handful of series this service needs.
package obs

import (
	"context"
	"fmt"
	"io"
	"log"
	"log/slog"
	"os"
	"strings"
	"sync"
)

// levelVar is the process-wide slog level. Set via NEMESIS_LOG_LEVEL.
var levelVar = new(slog.LevelVar)

// sinkHandler adapts slog to the standard log package, which is what the UI log
// capture (server.StartLogCapture) and the terminal both read. Writing through
// log.Print keeps one output path instead of forking a second one.
type sinkHandler struct {
	attrs []slog.Attr
	group string
	// out is the standard-log writer captured *before* slog.SetDefault. Writing
	// to it directly is essential: after SetDefault the log package forwards to
	// this handler, so calling log.Print here would recurse into itself.
	out io.Writer
}

func (h *sinkHandler) Enabled(_ context.Context, l slog.Level) bool {
	return l >= levelVar.Level()
}

func (h *sinkHandler) Handle(_ context.Context, r slog.Record) error {
	var b strings.Builder
	if h.group != "" {
		b.WriteString("[" + h.group + "] ")
	}
	b.WriteString(r.Message)
	appendAttr := func(a slog.Attr) {
		v := a.Value.Resolve()
		if v.Kind() == slog.KindString {
			s := v.String()
			if strings.ContainsAny(s, " \t\"=") {
				fmt.Fprintf(&b, " %s=%q", a.Key, s)
				return
			}
			fmt.Fprintf(&b, " %s=%s", a.Key, s)
			return
		}
		fmt.Fprintf(&b, " %s=%v", a.Key, v.Any())
	}
	for _, a := range h.attrs {
		appendAttr(a)
	}
	r.Attrs(func(a slog.Attr) bool {
		appendAttr(a)
		return true
	})
	if h.out != nil {
		_, _ = h.out.Write([]byte(b.String() + "\n"))
	} else {
		_, _ = os.Stderr.Write([]byte(b.String() + "\n"))
	}
	return nil
}

func (h *sinkHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	cp := &sinkHandler{group: h.group, out: h.out}
	cp.attrs = append(cp.attrs, h.attrs...)
	cp.attrs = append(cp.attrs, attrs...)
	return cp
}

func (h *sinkHandler) WithGroup(name string) slog.Handler {
	cp := &sinkHandler{attrs: append([]slog.Attr(nil), h.attrs...), out: h.out}
	cp.group = name
	return cp
}

var (
	mu     sync.RWMutex
	logger = slog.New(&sinkHandler{})
)

// Setup installs the process logger. Call once at startup, before anything else
// logs, so the level from the environment applies to all packages.
//
// NEMESIS_LOG_LEVEL: debug | info | warn | error (default info).
func Setup() {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("NEMESIS_LOG_LEVEL"))) {
	case "debug":
		levelVar.Set(slog.LevelDebug)
	case "warn", "warning":
		levelVar.Set(slog.LevelWarn)
	case "error":
		levelVar.Set(slog.LevelError)
	default:
		levelVar.Set(slog.LevelInfo)
	}
	// Capture the standard logger's current writer (the UI log sink, installed by
	// server.StartLogCapture) before SetDefault rewires it. The handler writes to
	// that writer directly instead of calling log.Print.
	out := log.Writer()
	l := slog.New(&sinkHandler{out: out})
	mu.Lock()
	logger = l
	mu.Unlock()
	slog.SetDefault(l)
}

// Logger returns the process logger. New code should prefer slog directly with
// this logger so attributes stay structured.
func Logger() *slog.Logger {
	mu.RLock()
	defer mu.RUnlock()
	return logger
}

// Debugf/Infof/Warnf/Errorf are thin convenience wrappers for call sites that
// have a plain formatted string and no attributes to attach yet.
func Debugf(format string, args ...any) { Logger().Debug(fmt.Sprintf(format, args...)) }
func Infof(format string, args ...any)  { Logger().Info(fmt.Sprintf(format, args...)) }
func Warnf(format string, args ...any)  { Logger().Warn(fmt.Sprintf(format, args...)) }
func Errorf(format string, args ...any) { Logger().Error(fmt.Sprintf(format, args...)) }
