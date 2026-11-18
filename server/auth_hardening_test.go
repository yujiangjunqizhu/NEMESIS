package server

import (
	"net/http/httptest"
	"testing"
	"time"
)

func TestTokenEpochInvalidatesOldTokens(t *testing.T) {
	key := []byte("test-signing-key-for-token-epoch")
	old, err := signJWTEpoch(key, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !verifyJWTAt(old, key, 0) {
		t.Fatal("epoch-0 token must verify at epoch 0")
	}
	if verifyJWTAt(old, key, 1) {
		t.Fatal("epoch-0 token must NOT verify after the epoch was bumped")
	}
	fresh, err := signJWTEpoch(key, 1)
	if err != nil {
		t.Fatal(err)
	}
	if !verifyJWTAt(fresh, key, 1) {
		t.Fatal("epoch-1 token must verify at epoch 1")
	}
	// A token issued before the epoch feature (no claim) decodes as 0 and keeps
	// working on installations that never bumped it.
	legacy, err := signJWT(key)
	if err != nil {
		t.Fatal(err)
	}
	if !verifyJWTAt(legacy, key, 0) {
		t.Fatal("legacy token must keep verifying at epoch 0")
	}
}

func TestLoginLimiterLocksThenRecovers(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	l := &loginLimiter{fails: map[string]loginFail{}, now: func() time.Time { return now }}
	const ip = "203.0.113.9"

	for i := 0; i < loginFailLimit; i++ {
		if ok, _ := l.allowed(ip); !ok {
			t.Fatalf("attempt %d blocked too early", i+1)
		}
		l.fail(ip)
	}
	ok, wait := l.allowed(ip)
	if ok {
		t.Fatal("limiter must block after the failure limit")
	}
	if wait <= 0 {
		t.Fatalf("blocked attempt must report a positive wait, got %v", wait)
	}

	// Another source is unaffected.
	if ok, _ := l.allowed("198.51.100.7"); !ok {
		t.Fatal("a different source must not inherit the lock")
	}

	// Success clears the counter for that source.
	l.success(ip)
	if ok, _ := l.allowed(ip); !ok {
		t.Fatal("successful login must reset the limiter")
	}

	// Or let the window expire.
	for i := 0; i < loginFailLimit; i++ {
		l.fail(ip)
	}
	now = now.Add(loginFailWindow + time.Second)
	if ok, _ := l.allowed(ip); !ok {
		t.Fatal("limiter must recover after the window expires")
	}
}

func TestClientIPIgnoresForwardedHeaderByDefault(t *testing.T) {
	t.Setenv("NEMESIS_TRUST_PROXY", "")
	req := httptest.NewRequest("POST", "/api/auth/login", nil)
	req.RemoteAddr = "203.0.113.5:1234"
	req.Header.Set("X-Forwarded-For", "10.0.0.1")
	if got := clientIP(req); got != "203.0.113.5" {
		t.Fatalf("clientIP=%q want the socket address when no proxy is trusted", got)
	}

	t.Setenv("NEMESIS_TRUST_PROXY", "1")
	if got := clientIP(req); got != "10.0.0.1" {
		t.Fatalf("clientIP=%q want the first X-Forwarded-For entry when a proxy is trusted", got)
	}
}
