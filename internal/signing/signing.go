// Package signing signs and verifies CageProof reports with Ed25519 keys.
package signing

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/kdsmith18542/cageproof/internal/report"
)

const (
	Scheme          = "ed25519"
	privateKeyLabel = "PRIVATE KEY"
	publicKeyLabel  = "PUBLIC KEY"
)

// KeyID returns the lowercase SHA-256 fingerprint of a public key.
func KeyID(publicKey ed25519.PublicKey) string {
	sum := sha256.Sum256(publicKey)
	return hex.EncodeToString(sum[:])
}

// GenerateKey creates a new Ed25519 key pair. A nil reader uses crypto/rand.
func GenerateKey(reader io.Reader) (ed25519.PrivateKey, ed25519.PublicKey, error) {
	if reader == nil {
		reader = rand.Reader
	}
	publicKey, privateKey, err := ed25519.GenerateKey(reader)
	if err != nil {
		return nil, nil, fmt.Errorf("signing: generate key: %w", err)
	}
	return privateKey, publicKey, nil
}

// EncodePrivateKeyPEM encodes a private key as unencrypted PKCS#8 PEM.
func EncodePrivateKeyPEM(privateKey ed25519.PrivateKey) ([]byte, error) {
	if len(privateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("signing: invalid Ed25519 private key length")
	}
	der, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return nil, fmt.Errorf("signing: encode private key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: privateKeyLabel, Bytes: der}), nil
}

// ParsePrivateKeyPEM parses an unencrypted PKCS#8 Ed25519 private key.
func ParsePrivateKeyPEM(data []byte) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != privateKeyLabel {
		return nil, errors.New("signing: private key must be a PEM " + privateKeyLabel + " block")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("signing: parse private key: %w", err)
	}
	privateKey, ok := parsed.(ed25519.PrivateKey)
	if !ok || len(privateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("signing: private key is not an Ed25519 key")
	}
	return privateKey, nil
}

// EncodePublicKeyPEM encodes a public key as PKIX PEM.
func EncodePublicKeyPEM(publicKey ed25519.PublicKey) ([]byte, error) {
	if len(publicKey) != ed25519.PublicKeySize {
		return nil, errors.New("signing: invalid Ed25519 public key length")
	}
	der, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		return nil, fmt.Errorf("signing: encode public key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: publicKeyLabel, Bytes: der}), nil
}

// ParsePublicKeyPEM parses a PKIX Ed25519 public key.
func ParsePublicKeyPEM(data []byte) (ed25519.PublicKey, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != publicKeyLabel {
		return nil, errors.New("signing: public key must be a PEM " + publicKeyLabel + " block")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("signing: parse public key: %w", err)
	}
	publicKey, ok := parsed.(ed25519.PublicKey)
	if !ok || len(publicKey) != ed25519.PublicKeySize {
		return nil, errors.New("signing: public key is not an Ed25519 key")
	}
	return publicKey, nil
}

// Sign adds or replaces an Ed25519 signature on a validated report. The
// signature covers the canonical report JSON with signature_b64 cleared and
// includes the scheme, key id and signing time metadata.
func Sign(value *report.Report, privateKey ed25519.PrivateKey, signedAt time.Time) error {
	if value == nil {
		return errors.New("signing: nil report")
	}
	if len(privateKey) != ed25519.PrivateKeySize {
		return errors.New("signing: invalid Ed25519 private key length")
	}
	if signedAt.IsZero() {
		return errors.New("signing: signing time is required")
	}
	if err := value.Validate(); err != nil {
		return fmt.Errorf("signing: report invalid: %w", err)
	}
	publicKey, ok := privateKey.Public().(ed25519.PublicKey)
	if !ok {
		return errors.New("signing: private key has no Ed25519 public key")
	}
	signature := &report.Signature{
		Scheme:   Scheme,
		KeyID:    KeyID(publicKey),
		SignedAt: signedAt.UTC().Format(time.RFC3339),
	}
	signed := *value
	signed.Signature = signature
	payload, err := signingPayload(&signed)
	if err != nil {
		return err
	}
	signature.SignatureB64 = base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, payload))
	if err := signed.Validate(); err != nil {
		return fmt.Errorf("signing: signed report invalid: %w", err)
	}
	value.Signature = signature
	return nil
}

// Verify checks a report's Ed25519 signature. The report must be schema-valid
// and include a non-empty ed25519 signature.
func Verify(value *report.Report, publicKey ed25519.PublicKey) error {
	if value == nil {
		return errors.New("signing: nil report")
	}
	if len(publicKey) != ed25519.PublicKeySize {
		return errors.New("signing: invalid Ed25519 public key length")
	}
	if err := value.Validate(); err != nil {
		return fmt.Errorf("signing: report invalid: %w", err)
	}
	if value.Signature == nil {
		return errors.New("signing: report has no signature")
	}
	if value.Signature.Scheme != Scheme {
		return fmt.Errorf("signing: unsupported signature scheme %q", value.Signature.Scheme)
	}
	if value.Signature.KeyID != "" && value.Signature.KeyID != KeyID(publicKey) {
		return errors.New("signing: key id does not match public key")
	}
	signature, err := base64.StdEncoding.DecodeString(value.Signature.SignatureB64)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return errors.New("signing: invalid signature encoding")
	}
	payload, err := signingPayload(value)
	if err != nil {
		return err
	}
	if !ed25519.Verify(publicKey, payload, signature) {
		return errors.New("signing: signature verification failed")
	}
	return nil
}

func signingPayload(value *report.Report) ([]byte, error) {
	if value == nil || value.Signature == nil {
		return nil, errors.New("signing: missing signature metadata")
	}
	copyReport := *value
	signature := *value.Signature
	signature.SignatureB64 = ""
	copyReport.Signature = &signature
	encoded, err := json.Marshal(&copyReport)
	if err != nil {
		return nil, fmt.Errorf("signing: encode canonical report: %w", err)
	}
	return encoded, nil
}
