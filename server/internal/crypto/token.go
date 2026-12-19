package crypto

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/licenguard/server/internal/domain"
)

const (
	TokenPrefix          = "LG1"
	DomainLicenseSign    = "licenguard.v1:"
	DomainEnvelopeSign   = "licenguard.env.v1:"
	PEMLicenseBegin      = "-----BEGIN LICENGUARD LICENSE-----"
	PEMLicenseEnd        = "-----END LICENGUARD LICENSE-----"
)

func SignLicensePayload(provider CryptoProvider, kmsKeyRef string, payload domain.LicensePayload) (token string, canonicalBytes []byte, payloadSHA256 string, err error) {
	canonicalBytes, err = CanonicalizeJSON(payload)
	if err != nil {
		return "", nil, "", err
	}
	msg := append([]byte(DomainLicenseSign), canonicalBytes...)
	sig, err := provider.Sign(kmsKeyRef, msg)
	if err != nil {
		return "", nil, "", err
	}
	payloadB64 := base64.RawURLEncoding.EncodeToString(canonicalBytes)
	sigB64 := base64.RawURLEncoding.EncodeToString(sig)
	token = TokenPrefix + "." + payloadB64 + "." + sigB64
	sum := sha256.Sum256(canonicalBytes)
	return token, canonicalBytes, hex.EncodeToString(sum[:]), nil
}

func VerifyLicenseToken(provider CryptoProvider, publicKey string, rawOrPEMToken string) (*domain.LicensePayload, error) {
	token := UnwrapPEM(rawOrPEMToken)
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != TokenPrefix {
		return nil, errors.New("invalid license token format")
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decode token payload: %w", err)
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("decode token signature: %w", err)
	}
	msg := append([]byte(DomainLicenseSign), payloadBytes...)
	if err := provider.Verify(publicKey, msg, sigBytes); err != nil {
		return nil, err
	}
	var payload domain.LicensePayload
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		return nil, fmt.Errorf("unmarshal license payload: %w", err)
	}
	return &payload, nil
}

func WrapPEM(token string) string {
	var lines []string
	lines = append(lines, PEMLicenseBegin)
	for i := 0; i < len(token); i += 76 {
		end := i + 76
		if end > len(token) {
			end = len(token)
		}
		lines = append(lines, token[i:end])
	}
	lines = append(lines, PEMLicenseEnd)
	return strings.Join(lines, "\n")
}

func UnwrapPEM(input string) string {
	trimmed := strings.TrimSpace(input)
	if !strings.Contains(trimmed, PEMLicenseBegin) {
		return trimmed
	}
	lines := strings.Split(trimmed, "\n")
	var sb strings.Builder
	for _, line := range lines {
		l := strings.TrimSpace(line)
		if l == "" || l == PEMLicenseBegin || l == PEMLicenseEnd || strings.HasPrefix(l, "-----") {
			continue
		}
		sb.WriteString(l)
	}
	return sb.String()
}

type envelopeSigningBody struct {
	EnvelopeVersion string `json:"envelope_version"`
	Code            string `json:"code"`
	Message         string `json:"message,omitempty"`
	ServerTime      int64  `json:"server_time"`
	Nonce           string `json:"nonce"`
	PayloadB64      string `json:"payload_b64"`
	EnvelopeAlg     string `json:"envelope_alg"`
	EnvelopeKID     string `json:"envelope_kid"`
}

func SignResponseEnvelope(provider CryptoProvider, kmsKeyRef, kid string, serverTime int64, nonce, code, message string, data any) (*domain.SignedEnvelope, error) {
	var payloadB64 string
	if data != nil {
		dataCanonical, err := CanonicalizeJSON(data)
		if err != nil {
			return nil, fmt.Errorf("canonicalize envelope data: %w", err)
		}
		payloadB64 = base64.RawURLEncoding.EncodeToString(dataCanonical)
	}
	body := envelopeSigningBody{
		EnvelopeVersion: "LG-ENV-1",
		Code:            code,
		Message:         message,
		ServerTime:      serverTime,
		Nonce:           nonce,
		PayloadB64:      payloadB64,
		EnvelopeAlg:     provider.Algorithm(),
		EnvelopeKID:     kid,
	}
	canonicalBody, err := CanonicalizeJSON(body)
	if err != nil {
		return nil, fmt.Errorf("canonicalize envelope body: %w", err)
	}
	msg := append([]byte(DomainEnvelopeSign), canonicalBody...)
	sig, err := provider.Sign(kmsKeyRef, msg)
	if err != nil {
		return nil, err
	}
	return &domain.SignedEnvelope{
		EnvelopeVersion: body.EnvelopeVersion,
		Code:            body.Code,
		Message:         body.Message,
		ServerTime:      body.ServerTime,
		Nonce:           body.Nonce,
		PayloadB64:      body.PayloadB64,
		EnvelopeAlg:     body.EnvelopeAlg,
		EnvelopeKID:     body.EnvelopeKID,
		EnvelopeSig:     base64.RawURLEncoding.EncodeToString(sig),
	}, nil
}

func VerifyResponseEnvelope(provider CryptoProvider, publicKey string, env domain.SignedEnvelope) error {
	body := envelopeSigningBody{
		EnvelopeVersion: env.EnvelopeVersion,
		Code:            env.Code,
		Message:         env.Message,
		ServerTime:      env.ServerTime,
		Nonce:           env.Nonce,
		PayloadB64:      env.PayloadB64,
		EnvelopeAlg:     env.EnvelopeAlg,
		EnvelopeKID:     env.EnvelopeKID,
	}
	canonicalBody, err := CanonicalizeJSON(body)
	if err != nil {
		return err
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(env.EnvelopeSig)
	if err != nil {
		return fmt.Errorf("decode envelope sig: %w", err)
	}
	msg := append([]byte(DomainEnvelopeSign), canonicalBody...)
	return provider.Verify(publicKey, msg, sigBytes)
}
