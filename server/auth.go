package server

import (
	"crypto/rand"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

const (
	jwtKeyFilename = "jwt.key"
	authPassKey    = "auth.password_hash"
	jwtTTL         = 7 * 24 * time.Hour
	keyChars       = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

	// 下限与 setup 页的前端校验一致——校验只放在前端等于没放，直接打 API 就能
	// 绕过。上限是 bcrypt 的硬限制：超过 72 字节 GenerateFromPassword 会返回
	// ErrPasswordTooLong，提前挡掉好过让用户收到一句含义不明的「密码加密失败」。
	minPasswordRunes = 8
	maxPasswordBytes = 72

	// tokenEpochKey 存在 settings 里，是当前令牌世代。改密时 +1，于是所有旧
	// token（claim 里的 epoch 不再是当前值）立即失效——JWT 无状态，不做这一步
	// 的话被偷走的 token 会一直有效到 7 天过期。
	tokenEpochKey = "auth.token_epoch"

	// 登录失败限速：同一来源 15 分钟内失败 5 次后锁到窗口结束。阈值宽松到不会
	// 影响记错密码的人，但足以让在线爆破不可行。
	loginFailWindow = 15 * time.Minute
	loginFailLimit  = 5
)

// errDataSourceUnavailable 是密码相关读操作失败时统一的回复。这些 handler 绝不能
// 把"读不到"当成"没有设置"：authInit 曾因此在数据库报错时放行，让未认证请求覆盖
// 掉已有的管理员密码。
const errDataSourceUnavailable = "数据源暂时不可用，请稍后重试"

// validatePassword 返回空串表示通过，否则返回可直接展示给用户的中文原因。
func validatePassword(pw string) string {
	if utf8.RuneCountInString(pw) < minPasswordRunes {
		return fmt.Sprintf("密码长度至少 %d 位", minPasswordRunes)
	}
	if len(pw) > maxPasswordBytes {
		return fmt.Sprintf("密码长度不能超过 %d 字节", maxPasswordBytes)
	}
	return ""
}

// loadOrCreateJWTKey reads the 32-byte signing key from keyDir/jwt.key. keyDir is
// the project base dir (next to the executable), NOT the browsable workspace root
// (dataDir) — the signing key must never be listable/downloadable via the file
// manager. Legacy installs kept it at dataDir/jwt.key; if present there and not yet
// at the new location, it is migrated (key preserved, so sessions stay valid) and
// the old file removed so it disappears from the workspace. On first run a random
// key is generated and persisted.
func loadOrCreateJWTKey(keyDir, dataDir string) ([]byte, error) {
	path := filepath.Join(keyDir, jwtKeyFilename)
	// one-time migration out of the old in-workspace location.
	if legacy := filepath.Join(dataDir, jwtKeyFilename); legacy != path {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			if data, rerr := os.ReadFile(legacy); rerr == nil {
				if werr := os.WriteFile(path, data, 0o600); werr == nil {
					_ = os.Remove(legacy)
					log.Printf("[auth] JWT key 已从 %s 迁移到 %s（移出可浏览工作区）", legacy, path)
				}
			}
		}
	}
	if data, err := os.ReadFile(path); err == nil && len(strings.TrimSpace(string(data))) >= 32 {
		return []byte(strings.TrimSpace(string(data))), nil
	}
	buf := make([]byte, 32)
	for i := range buf {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(keyChars))))
		if err != nil {
			return nil, fmt.Errorf("generate jwt key: %w", err)
		}
		buf[i] = keyChars[n.Int64()]
	}
	if err := os.WriteFile(path, buf, 0600); err != nil {
		return nil, fmt.Errorf("write jwt key: %w", err)
	}
	log.Printf("[auth] 新 JWT key 已写入 %s", path)
	return buf, nil
}

// tokenClaims carries the token epoch alongside the standard claims. Tokens
// issued before the epoch existed have no claim and decode as 0, which matches
// installations that never changed their password after upgrading.
type tokenClaims struct {
	Epoch int64 `json:"epoch"`
	jwt.RegisteredClaims
}

// signJWT issues a 7-day HS256 token for user NEMESIS at epoch 0. Kept for
// callers (and tests) that do not care about revocation; the login path uses
// signJWTEpoch.
func signJWT(key []byte) (string, error) {
	return signJWTEpoch(key, 0)
}

func signJWTEpoch(key []byte, epoch int64) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, tokenClaims{
		Epoch: epoch,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "NEMESIS",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(jwtTTL)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	}).SignedString(key)
}

// verifyJWT returns true when tokenStr is a valid, non-expired HS256 token. It
// does not check the epoch; verifyJWTAt is the request-path check.
func verifyJWT(tokenStr string, key []byte) bool {
	_, err := parseJWT(tokenStr, key)
	return err == nil
}

// verifyJWTAt additionally requires the token to have been issued at or after
// the current epoch. A password change bumps the epoch, so every previously
// issued token stops working without a server-side token store.
func verifyJWTAt(tokenStr string, key []byte, epoch int64) bool {
	c, err := parseJWT(tokenStr, key)
	if err != nil {
		return false
	}
	return c.Epoch >= epoch
}

func parseJWT(tokenStr string, key []byte) (*tokenClaims, error) {
	claims := &tokenClaims{}
	t, err := jwt.ParseWithClaims(tokenStr, claims, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method")
		}
		return key, nil
	})
	if err != nil || !t.Valid {
		return nil, fmt.Errorf("invalid token")
	}
	return claims, nil
}

// sseStreamPaths are the endpoints served as Server-Sent Events. EventSource cannot
// set request headers, and when NEXT_PUBLIC_SSE_BASE points at another host the auth
// cookie is not sent either — so these, and only these, accept the JWT as ?token=.
//
// Everywhere else the token stays in the Authorization header or the cookie. That
// matters because a URL is far easier to leak than a header: it lands in access logs,
// browser history, and the Referer of anything the page links out to. Confining it
// keeps a leaked URL a credential for one read-only stream instead of for the whole
// API — which is what it used to be, since extractToken reached for ?token= on every
// route that requireAuth guards.
var sseStreamPaths = map[string]bool{
	"/api/logs/stream":                 true,
	"/api/update/stream":               true,
	"/api/exploration/activity/stream": true,
}

// The side-question event stream (/api/side-questions/{requestID}/events) is
// parameterised, so it needs a shape test rather than a map lookup.
const (
	sseEventsPathPrefix = "/api/side-questions/"
	sseEventsPathSuffix = "/events"
)

// queryTokenAllowed reports whether path may authenticate with ?token=.
func queryTokenAllowed(path string) bool {
	if sseStreamPaths[path] {
		return true
	}
	return strings.HasPrefix(path, sseEventsPathPrefix) && strings.HasSuffix(path, sseEventsPathSuffix)
}

// extractToken reads the JWT from Authorization: Bearer header, the nemesis_token
// cookie, or — only when allowQuery says so — ?token=.
func extractToken(r *http.Request, allowQuery bool) string {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return strings.TrimPrefix(h, "Bearer ")
	}
	if c, err := r.Cookie("nemesis_token"); err == nil && c.Value != "" {
		return c.Value
	}
	if !allowQuery {
		return ""
	}
	return r.URL.Query().Get("token")
}

// requireAuth wraps h with JWT validation.
// /api/auth/* and /api/health are exempt.
func (s *Server) requireAuth(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if strings.HasPrefix(p, "/api/auth/") || p == "/api/health" || p == "/api/ready" {
			h.ServeHTTP(w, r)
			return
		}
		tok := extractToken(r, queryTokenAllowed(p))
		if tok == "" {
			writeErr(w, 401, "未授权")
			return
		}
		if !verifyJWTAt(tok, s.jwtKey, s.authEpoch.Load()) {
			writeErr(w, 401, "token 无效或已过期")
			return
		}
		h.ServeHTTP(w, r)
	})
}

// GET /api/auth/status — reports whether the admin password has been initialised.
// 读失败必须回 503 而不是 initialized:false：前端在 initialized:false 时会把用户
// 送到 /setup 去设置密码（login/page.tsx），把数据库故障包装成 200 等于把用户往
// 覆盖已有密码的路上推。
func (s *Server) authStatus(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	hash, _, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	writeJSON(w, 200, map[string]any{"initialized": hash != ""})
}

// POST /api/auth/init — sets the password for the first time; rejected if already set.
func (s *Server) authInit(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	existing, _, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if existing != "" {
		writeErr(w, 403, "密码已设置")
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := decode(r, &req); err != nil || req.Password == "" {
		writeErr(w, 400, "密码不能为空")
		return
	}
	if msg := validatePassword(req.Password); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "密码加密失败")
		return
	}
	// 用 INSERT ... ON CONFLICT DO NOTHING 而不是 upsert：上面那次 GetSetting 只是
	// 快速失败路径，真正"仅首次可设"的保证落在主键约束上。bcrypt 要跑几十毫秒，
	// 这期间别的请求完全可能先把密码设好，而读检查本身也可能因故障而失效。
	inserted, err := pg.InsertSettingIfAbsent(authPassKey, string(hash))
	if err != nil {
		writeErr(w, 500, "保存失败: "+err.Error())
		return
	}
	if !inserted {
		writeErr(w, 403, "密码已设置")
		return
	}
	tok, err := signJWTEpoch(s.jwtKey, s.authEpoch.Load())
	if err != nil {
		writeErr(w, 500, "token 生成失败")
		return
	}
	writeJSON(w, 200, map[string]any{"token": tok})
}

// POST /api/auth/change-password — changes the admin password. Requires a valid
// token (this route is under /api/auth/* which requireAuth exempts, so the token
// is validated here) AND the current password.
func (s *Server) authChangePassword(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	if !verifyJWTAt(extractToken(r, false), s.jwtKey, s.authEpoch.Load()) {
		writeErr(w, 401, "未授权")
		return
	}
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	if req.NewPassword == "" {
		writeErr(w, 400, "新密码不能为空")
		return
	}
	if msg := validatePassword(req.NewPassword); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	hash, ok, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if !ok || hash == "" {
		writeErr(w, 403, "密码未初始化，请先设置密码")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.OldPassword)); err != nil {
		writeErr(w, 401, "当前密码错误")
		return
	}
	newHash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "密码加密失败")
		return
	}
	// Persist the new token epoch BEFORE the password. If the epoch write fails we
	// abort with the password untouched (nothing to roll back); if the password
	// write then fails, the epoch is rolled back. The reverse order would leave a
	// window where a failed epoch write silently keeps old tokens valid after a
	// restart.
	epoch := s.authEpoch.Add(1)
	if err := pg.SetSetting(tokenEpochKey, strconv.FormatInt(epoch, 10)); err != nil {
		s.authEpoch.Add(-1)
		writeErr(w, 500, "保存失败: "+err.Error())
		return
	}
	if err := pg.SetSetting(authPassKey, string(newHash)); err != nil {
		s.authEpoch.Add(-1)
		if rbErr := pg.SetSetting(tokenEpochKey, strconv.FormatInt(epoch-1, 10)); rbErr != nil {
			log.Printf("[auth] 回滚 token epoch 失败: %v", rbErr)
		}
		writeErr(w, 500, "保存失败: "+err.Error())
		return
	}
	tok, err := signJWTEpoch(s.jwtKey, epoch)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": true})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "token": tok})
}

// POST /api/auth/login — validates username/password and returns a JWT.
func (s *Server) authLogin(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	client := clientIP(r)
	lim := s.loginGuard()
	if ok, wait := lim.allowed(client); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		writeErr(w, 429, "登录尝试过于频繁，请稍后再试")
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	if req.Username != "NEMESIS" {
		lim.fail(client)
		writeErr(w, 401, "用户名或密码错误")
		return
	}
	hash, ok, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if !ok || hash == "" {
		writeErr(w, 403, "密码未初始化，请先设置密码")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Password)); err != nil {
		lim.fail(client)
		writeErr(w, 401, "用户名或密码错误")
		return
	}
	lim.success(client)
	tok, err := signJWTEpoch(s.jwtKey, s.authEpoch.Load())
	if err != nil {
		writeErr(w, 500, "token 生成失败")
		return
	}
	writeJSON(w, 200, map[string]any{"token": tok})
}

// POST /api/auth/logout — clears the auth cookie. The token itself is stateless;
// the browser drops its local copy too. Password change is what revokes tokens
// for every device (see the epoch bump in authChangePassword).
func (s *Server) authLogout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     "nemesis_token",
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	writeJSON(w, 200, map[string]any{"ok": true})
}

// loginGuard returns the lazily-created login limiter. Constructing a Server as
// a struct literal (as tests do) leaves it nil, so it is created on first use.
func (s *Server) loginGuard() *loginLimiter {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	if s.loginLim == nil {
		s.loginLim = &loginLimiter{
			fails: map[string]loginFail{},
			now:   time.Now,
		}
	}
	return s.loginLim
}

// clientIP resolves the source address for rate limiting. X-Forwarded-For is
// only honored when the deployment says a trusted proxy is in front
// (NEMESIS_TRUST_PROXY=1); otherwise it is attacker-controlled and would let
// a brute-forcer rotate the limiter key at will.
func clientIP(r *http.Request) string {
	if os.Getenv("NEMESIS_TRUST_PROXY") == "1" {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			if first, _, ok := strings.Cut(xff, ","); ok {
				return strings.TrimSpace(first)
			}
			return strings.TrimSpace(xff)
		}
		if xr := r.Header.Get("X-Real-IP"); xr != "" {
			return strings.TrimSpace(xr)
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

type loginFail struct {
	count int
	until time.Time
}

type loginLimiter struct {
	mu    sync.Mutex
	fails map[string]loginFail
	now   func() time.Time
}

func (l *loginLimiter) allowed(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.pruneLocked(now)
	f, ok := l.fails[key]
	if !ok {
		return true, 0
	}
	if now.After(f.until) {
		delete(l.fails, key)
		return true, 0
	}
	if f.count < loginFailLimit {
		return true, 0
	}
	return false, f.until.Sub(now)
}

func (l *loginLimiter) fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	f := l.fails[key]
	if now.After(f.until) {
		f = loginFail{until: now.Add(loginFailWindow)}
	}
	f.count++
	// The window is anchored to the first failure; repeated failures extend it
	// only once the current window has already expired (handled above).
	if f.until.IsZero() || f.until.Before(now) {
		f.until = now.Add(loginFailWindow)
	}
	l.fails[key] = f
}

func (l *loginLimiter) success(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.fails, key)
}

// pruneLocked keeps the map from growing without bound under a distributed
// brute-force attempt (one key per source address).
func (l *loginLimiter) pruneLocked(now time.Time) {
	if len(l.fails) < 1024 {
		return
	}
	for k, f := range l.fails {
		if now.After(f.until) {
			delete(l.fails, k)
		}
	}
}
