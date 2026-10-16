package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// 没有这层中间件时，handler 里的 panic 由 net/http 兜住：它记一条栈、把连接挂断，
// 前端拿到的是一个没有 body 的 socket 错误。这个 API 各处都是 JSON，前端也只认
// {"error":...}，所以 panic 应该变成 500 JSON。
func TestRecoverPanicReturns500JSON(t *testing.T) {
	h := recoverPanic(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("boom")
	}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/api/stats", nil))

	if w.Code != 500 {
		t.Fatalf("status=%d want 500", w.Code)
	}
	var body struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("响应不是 JSON（前端只能靠它取 error）: %v; body=%q", err, w.Body.String())
	}
	if body.Error == "" {
		t.Fatalf("500 必须带上 error 文案，得到 %q", w.Body.String())
	}
}

// 正常返回不能被中间件改动。
func TestRecoverPanicPassesThroughNormalResponses(t *testing.T) {
	h := recoverPanic(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"ok": true})
	}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/api/stats", nil))

	if w.Code != 200 {
		t.Fatalf("status=%d want 200; body=%s", w.Code, w.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["ok"] != true {
		t.Fatalf("响应被改动了: %v", body)
	}
}

// http.ErrAbortHandler 是"故意中止这次响应"的约定信号（流式处理会用它），必须原样抛出。
// 把它吞成 500 会把故意的中止变成一次错误。
func TestRecoverPanicRethrowsAbortHandler(t *testing.T) {
	defer func() {
		rec := recover()
		if rec == nil {
			t.Fatal("ErrAbortHandler 被吞掉了，应当原样抛出")
		}
		if rec != http.ErrAbortHandler {
			t.Fatalf("抛出的不是 ErrAbortHandler: %v", rec)
		}
	}()
	h := recoverPanic(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic(http.ErrAbortHandler)
	}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/api/logs/stream", nil))
}
