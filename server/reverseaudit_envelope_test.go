package server

import "testing"

// REA reports a failed tool as an ordinary reply carrying an error object, not
// as a transport error. The bodies below were captured from REA 7.0.0 for a
// sample whose file had been moved off disk.
func TestREAEnvelopeError(t *testing.T) {
	const targetMissing = `{"error":{"code":"target_unavailable","category":"unavailable",
	  "message":"Cannot open artifact: target does not exist or a path component is not a directory: ENOENT: no such file or directory",
	  "retryable":false,"remediation":{"action":"check the path"},"details":{"failure_kind":"not_found"}}}`
	const noAppOpen = `{"error":{"code":"target_unavailable","category":"unavailable",
	  "message":"No app is open. Ask the user which app to investigate, then call open_binary with its local path."}}`

	cases := map[string]struct{ in, want string }{
		"target missing":    {targetMissing, "Cannot open artifact: target does not exist or a path component is not a directory: ENOENT: no such file or directory"},
		"no app open":       {noAppOpen, "No app is open. Ask the user which app to investigate, then call open_binary with its local path."},
		"code only":         {`{"code":"provider_unavailable","message":"no engine"}`, "no engine"},
		"code without text": {`{"code":"provider_unavailable"}`, "provider_unavailable"},
		"evidence envelope": {`{"evidence_id":"ev_1","operation":"read_bytes","normalized_result":{"bytes_hex":"90"}}`, ""},
		"bare result":       {`{"result":{"opened":true}}`, ""},
		"result plus code":  {`{"result":{"x":1},"code":"ok"}`, ""},
		"not json":          {`[183 characters truncated]`, ""},
		"empty":             {``, ""},
	}
	for name, c := range cases {
		if got := reaEnvelopeError(c.in); got != c.want {
			t.Errorf("%s: reaEnvelopeError = %q, want %q", name, got, c.want)
		}
	}
}
