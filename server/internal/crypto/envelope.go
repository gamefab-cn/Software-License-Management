package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
)

const envelopePrefix = "enc:v1:"

// EnvelopeCipher protects private keys at rest using AES-256-GCM.
type EnvelopeCipher struct {
	key []byte // 32 bytes
}

func NewEnvelopeCipher(masterKey string) *EnvelopeCipher {
	sum := sha256.Sum256([]byte(masterKey))
	return &EnvelopeCipher{key: sum[:]}
}

func (c *EnvelopeCipher) Encrypt(plaintext []byte) (string, error) {
	block, err := aes.NewCipher(c.key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ciphertext := gcm.Seal(nil, nonce, plaintext, nil)
	return fmt.Sprintf("%s%s:%s",
		envelopePrefix,
		base64.StdEncoding.EncodeToString(nonce),
		base64.StdEncoding.EncodeToString(ciphertext),
	), nil
}

func (c *EnvelopeCipher) Decrypt(encoded string) ([]byte, error) {
	if !strings.HasPrefix(encoded, envelopePrefix) {
		return nil, errors.New("invalid envelope ciphertext prefix")
	}
	rest := strings.TrimPrefix(encoded, envelopePrefix)
	parts := strings.SplitN(rest, ":", 2)
	if len(parts) != 2 {
		return nil, errors.New("malformed envelope ciphertext")
	}
	nonce, err := base64.StdEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("decode nonce: %w", err)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decode ciphertext: %w", err)
	}
	block, err := aes.NewCipher(c.key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, ciphertext, nil)
}
