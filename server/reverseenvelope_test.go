package server

import (
	"encoding/json"
	"testing"
)

// REA 7 emits Evidence format 2, which nests the file identity under
// subject.identity. Both bodies below describe the same file; the older flat
// shape must keep parsing so a downgrade of the vendored REA is harmless.
const reaEnvelopeFormat2 = `{
  "evidence_format": 2,
  "evidence_id": "ev_aac170865da9f973e6f1ddc9eccd7580c32c7",
  "operation": "inspect-binary-hardening",
  "subject": {
    "identity": {
      "kind": "file",
      "sha256": "625cd93eb0043214d5f74974d34f0b4d748977473e236a2e7f4704ecc2b95950",
      "selection": null,
      "format": "mach-o-universal",
      "architecture": null
    },
    "name": "curl",
    "local_path": "/usr/bin/curl"
  },
  "normalized_result": {"artifact": {}, "images": [], "limitations": []}
}`

const reaEnvelopeFlat = `{
  "evidence_id": "ev_flat",
  "operation": "list-architectures",
  "subject": {
    "name": "demo",
    "digest": {"sha256": "abc"},
    "format": "pe",
    "architecture": "x86-64",
    "local_path": "/tmp/demo.exe"
  }
}`

func TestREAEnvelopeReadsIdentityFromEitherShape(t *testing.T) {
	var v2 reaEnvelope
	if err := json.Unmarshal([]byte(reaEnvelopeFormat2), &v2); err != nil {
		t.Fatalf("format 2: %v", err)
	}
	if got := v2.subjectFormat(); got != "mach-o-universal" {
		t.Fatalf("format 2 format = %q", got)
	}
	if got := v2.subjectSHA256(); got != "625cd93eb0043214d5f74974d34f0b4d748977473e236a2e7f4704ecc2b95950" {
		t.Fatalf("format 2 sha256 = %q", got)
	}
	if got := v2.subjectArchitecture(); got != "" {
		t.Fatalf("a null architecture must read as empty, got %q", got)
	}

	var flat reaEnvelope
	if err := json.Unmarshal([]byte(reaEnvelopeFlat), &flat); err != nil {
		t.Fatalf("flat: %v", err)
	}
	if flat.subjectFormat() != "pe" || flat.subjectArchitecture() != "x86-64" || flat.subjectSHA256() != "abc" {
		t.Fatalf("flat shape = %q / %q / %q", flat.subjectFormat(), flat.subjectArchitecture(), flat.subjectSHA256())
	}
}

func TestREAEnvelopeFailureShapeStillParses(t *testing.T) {
	// REA 7 reports a target failure with failure_kind and a top-level retry hint.
	body := `{"code":"provider_unavailable","category":"unavailable","message":"no engine",
	  "retryable":true,"remediation":{"action":"run rea doctor"},
	  "details":{"failure_kind":"not_configured","rejections":[]}}`
	var env reaEnvelope
	if err := json.Unmarshal([]byte(body), &env); err != nil {
		t.Fatalf("failure: %v", err)
	}
	if env.Code != "provider_unavailable" || env.Remediation.Action != "run rea doctor" {
		t.Fatalf("failure side = %q / %q", env.Code, env.Remediation.Action)
	}
	if env.subjectFormat() != "" || env.subjectSHA256() != "" {
		t.Fatal("a failure envelope must not expose a subject identity")
	}
}
