package db

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestNotificationConfigEncryptsDeclaredSecretsOnly(t *testing.T) {
	t.Setenv("NEMESIS_SECRET_KEY", strings.Repeat("cd", 32))
	b, err := loadSecretBox()
	if err != nil || b == nil {
		t.Fatalf("loadSecretBox: %v", err)
	}
	prevBox, prevErr := secretBoxInst, secretErr
	setSecretBoxForTest(b)
	t.Cleanup(func() { secretBoxInst, secretErr = prevBox, prevErr })

	raw := json.RawMessage(`{
		"url": "https://example.test/hook?token=SECRET",
		"headers": {"Authorization": "Bearer abc", "X-Trace": "keep"},
		"method": "POST"
	}`)
	enc, err := encryptNotificationConfig("webhook", raw)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(enc), "SECRET") || strings.Contains(string(enc), "Bearer abc") {
		t.Fatalf("ciphertext leaked a secret: %s", enc)
	}
	// The whole headers object is declared secret, so every value inside it is
	// encrypted; only the unrelated `method` field stays readable.
	if !strings.Contains(string(enc), `"method":"POST"`) {
		t.Fatalf("non-secret fields must stay readable: %s", enc)
	}
	if strings.Contains(string(enc), `"X-Trace":"keep"`) {
		t.Fatalf("header values should be encrypted with the headers secret: %s", enc)
	}

	dec, err := decryptNotificationConfig("webhook", enc)
	if err != nil {
		t.Fatal(err)
	}
	var want, got map[string]any
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(dec, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(want, got) {
		t.Fatalf("round trip mismatch:\nwant %#v\ngot  %#v", want, got)
	}
}

func TestNotificationConfigUnknownKindUnchanged(t *testing.T) {
	raw := json.RawMessage(`{"url":"https://example.test"}`)
	enc, err := encryptNotificationConfig("not-a-channel", raw)
	if err != nil {
		t.Fatal(err)
	}
	if string(enc) != string(raw) {
		t.Fatalf("unknown kind must be left untouched: %s", enc)
	}
}
