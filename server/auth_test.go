package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// GetSetting 对"键不存在"和"读取出错"的返回值只差一个 error：两种情况 value 都是
// 空串。密码相关的 handler 一旦把 error 当成"还没设置密码"，就会在数据库抖动期间
// 敞开初始化入口——authInit 会放行一个未认证请求去覆盖已有的管理员密码，
// authStatus 则会把前端直接送到 /setup 去照着做这件事。
//
// 这两个测试把 handler 的连接池关掉来制造读取失败，断言两处都 fail closed。
func TestAuthStatusFailsClosedWhenDataSourceUnavailable(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	// 关掉池子，让后续 GetSetting 返回 error 而不是 sql.ErrNoRows。
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}
	w := httptest.NewRecorder()
	s.authStatus(w, httptest.NewRequest("GET", "/api/auth/status", nil))

	if w.Code != 503 {
		t.Fatalf("status=%d want 503 (读失败被当成未初始化会把用户送去 /setup 覆盖密码); body=%s", w.Code, w.Body.String())
	}
	var payload struct {
		Initialized *bool `json:"initialized"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err == nil && payload.Initialized != nil {
		t.Fatalf("读失败时不应回答 initialized，得到 %v", *payload.Initialized)
	}
}

func TestAuthInitFailsClosedWhenDataSourceUnavailable(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}
	w := httptest.NewRecorder()
	body := strings.NewReader(`{"password":"correct horse battery"}`)
	s.authInit(w, httptest.NewRequest("POST", "/api/auth/init", body))

	if w.Code != 503 {
		t.Fatalf("status=%d want 503 (读失败时放行会让未认证请求覆盖已有密码); body=%s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "token") {
		t.Fatalf("读失败时不应签发 token: %s", w.Body.String())
	}
}

func TestValidatePassword(t *testing.T) {
	for _, tc := range []struct {
		name, pw string
		wantErr  bool
	}{
		{"空", "", true},
		{"七位", "1234567", true},
		{"八位", "12345678", false},
		{"八个汉字按字符数而非字节数计", "密码密码密码密码", false},
		{"三个汉字够 9 字节但只有 3 个字符", "密码强", true},
		{"72 字节", strings.Repeat("a", 72), false},
		{"73 字节超出 bcrypt 上限", strings.Repeat("a", 73), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := validatePassword(tc.pw); (got != "") != tc.wantErr {
				t.Fatalf("validatePassword(%q)=%q, wantErr=%v", tc.pw, got, tc.wantErr)
			}
		})
	}
}

// ?token= 曾经对**所有** requireAuth 保护的路由生效，注释却写着"for SSE connections"。
// URL 比请求头容易泄漏得多（access log、浏览器历史、Referer），所以这个口子只应留给
// EventSource —— 它没法设置请求头，且 NEXT_PUBLIC_SSE_BASE 指向别的 host 时也拿不到 cookie。
func TestQueryTokenOnlyAllowedOnSSEStreams(t *testing.T) {
	for _, p := range []string{
		"/api/logs/stream",
		"/api/update/stream",
		"/api/exploration/activity/stream",
		"/api/side-questions/12/events",
	} {
		if !queryTokenAllowed(p) {
			t.Errorf("%s 应当允许 ?token=：EventSource 设不了请求头", p)
		}
	}
	for _, p := range []string{
		"/api/tasks",
		"/api/tasks/1/chat",
		"/api/findings",
		"/api/intercept/rules",
		"/api/logs",           // 非流式的日志接口
		"/api/logs/history",   // 前缀相同但不是流
		"/api/side-questions", // 同一前缀但不是流
		"/api/side-questions/12/cancel",
	} {
		if queryTokenAllowed(p) {
			t.Errorf("%s 不应接受 ?token=：URL 比请求头更容易泄漏", p)
		}
	}
}

func TestExtractTokenPrefersHeaderAndCookieOverQuery(t *testing.T) {
	// 不允许 query 时，URL 里的 token 必须被忽略。
	r := httptest.NewRequest("GET", "/api/tasks?token=leaked-jwt", nil)
	if got := extractToken(r, false); got != "" {
		t.Errorf("非流式路由从 ?token= 取到了 %q，期望空串", got)
	}

	want := "stream-jwt"
	r = httptest.NewRequest("GET", "/api/logs/stream?token="+want, nil)
	if got := extractToken(r, true); got != want {
		t.Errorf("SSE 路由 ?token= 得到 %q，期望 %q", got, want)
	}

	// 请求头 / cookie 的优先级仍高于 query，避免流式路由上的降级。
	r = httptest.NewRequest("GET", "/api/logs/stream?token=query-jwt", nil)
	r.Header.Set("Authorization", "Bearer header-jwt")
	if got := extractToken(r, true); got != "header-jwt" {
		t.Errorf("Authorization 应优先于 ?token=，得到 %q", got)
	}
	r = httptest.NewRequest("GET", "/api/logs/stream?token=query-jwt", nil)
	r.AddCookie(&http.Cookie{Name: "nemesis_token", Value: "cookie-jwt"})
	if got := extractToken(r, true); got != "cookie-jwt" {
		t.Errorf("cookie 应优先于 ?token=，得到 %q", got)
	}
}

// 端到端：同一枚合法 token，放在 ?token= 里访问普通路由要被拒，放在请求头里要放行，
// 放在流式路由的 ?token= 里要放行。
func TestRequireAuthScopesQueryToken(t *testing.T) {
	key := []byte("test-signing-key-for-require-auth-scope")
	tok, err := signJWT(key)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{jwtKey: key}
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	h := s.requireAuth(ok)

	for _, tc := range []struct {
		name, url, header string
		want              int
	}{
		{"普通路由 + ?token=", "/api/tasks?token=" + tok, "", 401},
		{"普通路由 + 请求头", "/api/tasks", "Bearer " + tok, 200},
		{"流式路由 + ?token=", "/api/logs/stream?token=" + tok, "", 200},
		{"流式路由 + 无效 ?token=", "/api/logs/stream?token=bogus", "", 401},
		{"探活豁免", "/api/health", "", 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", tc.url, nil)
			if tc.header != "" {
				req.Header.Set("Authorization", tc.header)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code != tc.want {
				t.Fatalf("status=%d want %d; body=%s", w.Code, tc.want, w.Body.String())
			}
		})
	}
}
