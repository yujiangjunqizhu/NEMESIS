package db

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

func TestSecretBoxRoundTrip(t *testing.T) {
	t.Setenv("NEMESIS_SECRET_KEY", strings.Repeat("ab", 32))
	b, err := loadSecretBox()
	if err != nil {
		t.Fatal(err)
	}
	if b == nil {
		t.Fatal("expected a secret box with a configured key")
	}
	const plain = "sk-live-very-secret"
	ct, err := b.encrypt(plain)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ct, secretCipherPrefix) {
		t.Fatalf("ciphertext %q missing prefix", ct)
	}
	if strings.Contains(ct, plain) {
		t.Fatal("ciphertext leaks the plaintext")
	}
	got, err := b.decrypt(ct)
	if err != nil {
		t.Fatal(err)
	}
	if got != plain {
		t.Fatalf("round trip = %q, want %q", got, plain)
	}

	// A different nonce per encryption.
	ct2, err := b.encrypt(plain)
	if err != nil {
		t.Fatal(err)
	}
	if ct2 == ct {
		t.Fatal("two encryptions produced the same ciphertext")
	}
}

func TestDecodeSecretKeyAcceptsSupportedForms(t *testing.T) {
	raw := strings.Repeat("k", 32)
	for name, in := range map[string]string{
		"raw":    raw,
		"hex":    hex.EncodeToString([]byte(raw)),
		"base64": base64.StdEncoding.EncodeToString([]byte(raw)),
	} {
		got, err := decodeSecretKey(in)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if string(got) != raw {
			t.Fatalf("%s: got %q", name, got)
		}
	}
	if _, err := decodeSecretKey("too-short"); err == nil {
		t.Fatal("malformed key must be rejected")
	}
}

func TestDecryptSecretPassesPlaintextThrough(t *testing.T) {
	// Existing installations store plaintext; those rows must keep working.
	got, err := decryptSecret("sk-plain-legacy")
	if err != nil {
		t.Fatal(err)
	}
	if got != "sk-plain-legacy" {
		t.Fatalf("got %q", got)
	}
}
