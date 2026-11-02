package server

import "testing"

func TestParseTargetRejectsInvalidIPv4FromFilename(t *testing.T) {
	text := "对交付产物「WorkBuddy-win32-x64-user-5.8.3.41334564-db0e9b51.exe」做授权逆向与漏洞挖掘"
	if scheme, host, port, ok := parseTarget(text); ok {
		t.Fatalf("version-looking filename parsed as target: %s://%s:%d", scheme, host, port)
	}
}

func TestParseTargetStillAcceptsRealTargets(t *testing.T) {
	cases := []struct {
		text   string
		scheme string
		host   string
		port   int
	}{
		{"https://example.com/path", "https", "example.com", 443},
		{"http://127.0.0.1:8899", "http", "127.0.0.1", 8899},
		{"10.0.0.1:8080", "http", "10.0.0.1", 8080},
	}
	for _, tc := range cases {
		scheme, host, port, ok := parseTarget(tc.text)
		if !ok || scheme != tc.scheme || host != tc.host || port != tc.port {
			t.Fatalf("parseTarget(%q) = %s://%s:%d ok=%v, want %s://%s:%d", tc.text, scheme, host, port, ok, tc.scheme, tc.host, tc.port)
		}
	}
}
