package db

import (
	"encoding/json"
	"strings"

	"github.com/yujiangjunqizhu/nemesis/notify"
)

// Notification channel configs are JSON blobs whose secret fields are declared by
// the channel implementation (notify.Channel.SecretKeys). They are encrypted in
// place, preserving the JSON shape, so masking/merge logic in the server keeps
// working unchanged. Nested objects (e.g. a webhook's headers map) are walked so
// an Authorization header is covered too.
//
// Only string values can be encrypted. Non-string secret values keep their shape
// and stay in the clear — none of the registered channels use one today.

func notificationSecretKeys(kind string) []string {
	if ch, ok := notify.Get(kind); ok {
		return ch.SecretKeys()
	}
	return nil
}

// encryptNotificationConfig returns raw unchanged when encryption is off, when
// the kind has no declared secrets, or when there is nothing to encrypt.
func encryptNotificationConfig(kind string, raw json.RawMessage) (json.RawMessage, error) {
	keys := notificationSecretKeys(kind)
	if len(keys) == 0 || len(raw) == 0 {
		return raw, nil
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		// Leave malformed configs alone; validation reports the real problem.
		return raw, nil
	}
	changed := false
	for _, k := range keys {
		v, ok := cfg[k]
		if !ok {
			continue
		}
		nv, c, err := encryptConfigValue(v)
		if err != nil {
			return nil, err
		}
		if c {
			cfg[k] = nv
			changed = true
		}
	}
	if !changed {
		return raw, nil
	}
	return json.Marshal(cfg)
}

func decryptNotificationConfig(kind string, raw json.RawMessage) (json.RawMessage, error) {
	keys := notificationSecretKeys(kind)
	if len(keys) == 0 || len(raw) == 0 {
		return raw, nil
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return raw, nil
	}
	changed := false
	for _, k := range keys {
		v, ok := cfg[k]
		if !ok {
			continue
		}
		nv, c, err := decryptConfigValue(v)
		if err != nil {
			return nil, err
		}
		if c {
			cfg[k] = nv
			changed = true
		}
	}
	if !changed {
		return raw, nil
	}
	return json.Marshal(cfg)
}

func encryptConfigValue(v any) (any, bool, error) {
	switch typed := v.(type) {
	case string:
		if typed == "" || strings.HasPrefix(typed, secretCipherPrefix) {
			return v, false, nil
		}
		ct, err := encryptSecret(typed)
		if err != nil || ct == typed {
			return v, false, err
		}
		return ct, true, nil
	case map[string]any:
		out := make(map[string]any, len(typed))
		changed := false
		for k, child := range typed {
			nv, c, err := encryptConfigValue(child)
			if err != nil {
				return nil, false, err
			}
			out[k] = nv
			changed = changed || c
		}
		if !changed {
			return v, false, nil
		}
		return out, true, nil
	case []any:
		out := make([]any, len(typed))
		changed := false
		for i, child := range typed {
			nv, c, err := encryptConfigValue(child)
			if err != nil {
				return nil, false, err
			}
			out[i] = nv
			changed = changed || c
		}
		if !changed {
			return v, false, nil
		}
		return out, true, nil
	default:
		return v, false, nil
	}
}

func decryptConfigValue(v any) (any, bool, error) {
	switch typed := v.(type) {
	case string:
		if !strings.HasPrefix(typed, secretCipherPrefix) {
			return v, false, nil
		}
		pt, err := decryptSecret(typed)
		if err != nil {
			return nil, false, err
		}
		return pt, true, nil
	case map[string]any:
		out := make(map[string]any, len(typed))
		changed := false
		for k, child := range typed {
			nv, c, err := decryptConfigValue(child)
			if err != nil {
				return nil, false, err
			}
			out[k] = nv
			changed = changed || c
		}
		if !changed {
			return v, false, nil
		}
		return out, true, nil
	case []any:
		out := make([]any, len(typed))
		changed := false
		for i, child := range typed {
			nv, c, err := decryptConfigValue(child)
			if err != nil {
				return nil, false, err
			}
			out[i] = nv
			changed = changed || c
		}
		if !changed {
			return v, false, nil
		}
		return out, true, nil
	default:
		return v, false, nil
	}
}
