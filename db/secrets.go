package db

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
)

// Secrets stored in the database (currently the LLM profile api_key) can be
// encrypted at rest with AES-256-GCM when NEMESIS_SECRET_KEY is set. The stored
// form is `enc:v1:<base64(nonce||ciphertext)>`; values without the prefix are
// read as-is, so enabling the key on an existing installation is a no-op
// migration and disabling it never locks anyone out.
//
// The key may be 32 raw bytes, 64 hex characters, or base64. Losing the key means
// the stored api keys must be re-entered — there is no recovery by design.
const secretCipherPrefix = "enc:v1:"

// NEMESIS_SECRET_KEY is read once. A missing value disables encryption (the
// historical behavior); a malformed value is reported at startup rather than
// silently falling back to plaintext.
var (
	secretOnce    sync.Once
	secretBoxInst *atRestBox
	secretErr     error
)

type atRestBox struct {
	aead cipher.AEAD
}

func loadSecretBox() (*atRestBox, error) {
	raw := strings.TrimSpace(os.Getenv("NEMESIS_SECRET_KEY"))
	if raw == "" {
		return nil, nil
	}
	key, err := decodeSecretKey(raw)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &atRestBox{aead: aead}, nil
}

func decodeSecretKey(raw string) ([]byte, error) {
	if len(raw) == 64 {
		if b, err := hex.DecodeString(raw); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	if b, err := base64.StdEncoding.DecodeString(raw); err == nil && len(b) == 32 {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(raw); err == nil && len(b) == 32 {
		return b, nil
	}
	if len(raw) == 32 {
		return []byte(raw), nil
	}
	return nil, errors.New("NEMESIS_SECRET_KEY 必须是 32 字节原始值、64 位十六进制或 base64")
}

func currentSecretBox() (*atRestBox, error) {
	secretOnce.Do(func() { secretBoxInst, secretErr = loadSecretBox() })
	return secretBoxInst, secretErr
}

// ValidateSecretKey fails fast when a key is configured but malformed. Called
// from Open so a typo can't silently leave secrets in plaintext.
func ValidateSecretKey() error {
	_, err := currentSecretBox()
	return err
}

// SecretsEnabled reports whether at-rest encryption is active.
func SecretsEnabled() bool {
	b, err := currentSecretBox()
	return err == nil && b != nil
}

func (b *atRestBox) encrypt(plain string) (string, error) {
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	out := b.aead.Seal(nonce, nonce, []byte(plain), nil)
	return secretCipherPrefix + base64.RawStdEncoding.EncodeToString(out), nil
}

func (b *atRestBox) decrypt(stored string) (string, error) {
	if !strings.HasPrefix(stored, secretCipherPrefix) {
		return stored, nil
	}
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(stored, secretCipherPrefix))
	if err != nil {
		return "", fmt.Errorf("解码密文失败: %w", err)
	}
	ns := b.aead.NonceSize()
	if len(raw) < ns {
		return "", errors.New("密文长度不足")
	}
	plain, err := b.aead.Open(nil, raw[:ns], raw[ns:], nil)
	if err != nil {
		return "", errors.New("解密失败：NEMESIS_SECRET_KEY 与写入时不一致")
	}
	return string(plain), nil
}

// encryptSecret is a no-op when encryption is off.
func encryptSecret(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	b, err := currentSecretBox()
	if err != nil {
		return "", err
	}
	if b == nil {
		return plain, nil
	}
	return b.encrypt(plain)
}

// decryptSecret passes plaintext through unchanged. A ciphertext with no key
// available is an error: returning it as the api key would produce a confusing
// upstream 401 instead of naming the missing configuration.
func decryptSecret(stored string) (string, error) {
	if stored == "" || !strings.HasPrefix(stored, secretCipherPrefix) {
		return stored, nil
	}
	b, err := currentSecretBox()
	if err != nil {
		return "", err
	}
	if b == nil {
		return "", errors.New("数据库中的密钥已加密，但未配置 NEMESIS_SECRET_KEY")
	}
	return b.decrypt(stored)
}

// warnOncePlaintextSecrets tells the operator once per process that api keys are
// stored unencrypted. It is a notice, not a failure: existing installs must keep
// working without a key.
var plaintextWarnOnce sync.Once

func warnOncePlaintextSecrets() {
	if SecretsEnabled() || secretErr != nil || os.Getenv("NEMESIS_SECRET_KEY") != "" {
		return
	}
	plaintextWarnOnce.Do(func() {
		log.Printf("[pg] NEMESIS_SECRET_KEY 未设置：LLM API key 以明文存入数据库")
	})
}

// setSecretBoxForTest swaps the cached box so tests can exercise encryption
// without depending on environment timing. Tests only.
func setSecretBoxForTest(b *atRestBox) {
	secretBoxInst, secretErr = b, nil
}
