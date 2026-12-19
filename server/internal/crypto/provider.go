package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
)

const AlgEd25519 = "Ed25519"

type GeneratedKeyPair struct {
	Algorithm       string
	PublicKeyPEM    string
	PublicKeyRawB64 string
	EncryptedPriv   string
}

// CryptoProvider abstracts signing algorithms (Ed25519 default, extensible to SM2/RSA-PSS/KMS).
type CryptoProvider interface {
	Algorithm() string
	GenerateKeyPair() (GeneratedKeyPair, error)
	Sign(kmsKeyRef string, message []byte) ([]byte, error)
	Verify(publicKeyRawOrPEM string, message []byte, signature []byte) error
}

type Ed25519Provider struct {
	cipher *EnvelopeCipher
}

func NewEd25519Provider(cipher *EnvelopeCipher) *Ed25519Provider {
	return &Ed25519Provider{cipher: cipher}
}

func (p *Ed25519Provider) Algorithm() string {
	return AlgEd25519
}

func (p *Ed25519Provider) GenerateKeyPair() (GeneratedKeyPair, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return GeneratedKeyPair{}, fmt.Errorf("generate ed25519 key: %w", err)
	}
	return p.wrapKeyPair(pub, priv)
}

// ImportSeedKeyPair creates a deterministic keypair from a 32-byte seed (useful for test vectors).
func (p *Ed25519Provider) ImportSeedKeyPair(seed []byte) (GeneratedKeyPair, error) {
	if len(seed) != ed25519.SeedSize {
		return GeneratedKeyPair{}, fmt.Errorf("invalid seed length: %d", len(seed))
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	return p.wrapKeyPair(pub, priv)
}

func (p *Ed25519Provider) wrapKeyPair(pub ed25519.PublicKey, priv ed25519.PrivateKey) (GeneratedKeyPair, error) {
	pkixBytes, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return GeneratedKeyPair{}, fmt.Errorf("marshal pkix public key: %w", err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: pkixBytes,
	}))
	encPriv, err := p.cipher.Encrypt(priv)
	if err != nil {
		return GeneratedKeyPair{}, fmt.Errorf("encrypt private key: %w", err)
	}
	return GeneratedKeyPair{
		Algorithm:       AlgEd25519,
		PublicKeyPEM:    pubPEM,
		PublicKeyRawB64: base64.StdEncoding.EncodeToString(pub),
		EncryptedPriv:   encPriv,
	}, nil
}

func (p *Ed25519Provider) Sign(kmsKeyRef string, message []byte) ([]byte, error) {
	privBytes, err := p.cipher.Decrypt(kmsKeyRef)
	if err != nil {
		return nil, fmt.Errorf("decrypt private key: %w", err)
	}
	if len(privBytes) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid ed25519 private key length: %d", len(privBytes))
	}
	return ed25519.Sign(ed25519.PrivateKey(privBytes), message), nil
}

func (p *Ed25519Provider) Verify(publicKeyRawOrPEM string, message []byte, signature []byte) error {
	pub, err := ParseEd25519PublicKey(publicKeyRawOrPEM)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, message, signature) {
		return errors.New("ed25519 signature verification failed")
	}
	return nil
}

func ParseEd25519PublicKey(rawOrPEM string) (ed25519.PublicKey, error) {
	trimmed := strings.TrimSpace(rawOrPEM)
	if strings.Contains(trimmed, "BEGIN PUBLIC KEY") {
		block, _ := pem.Decode([]byte(trimmed))
		if block == nil {
			return nil, errors.New("failed to decode PEM public key")
		}
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse pkix public key: %w", err)
		}
		pub, ok := parsed.(ed25519.PublicKey)
		if !ok {
			return nil, errors.New("public key is not Ed25519")
		}
		return pub, nil
	}
	raw, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		raw, err = base64.RawURLEncoding.DecodeString(trimmed)
		if err != nil {
			return nil, fmt.Errorf("decode base64 public key: %w", err)
		}
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid ed25519 public key length: %d", len(raw))
	}
	return ed25519.PublicKey(raw), nil
}
