package evidence

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
)

// Key formats
//
// Private keys are PKCS#8 ("PRIVATE KEY") PEM; public keys are PKIX
// ("PUBLIC KEY") PEM. Only Ed25519 keys are accepted. Error messages describe
// the PEM or key type but never include key bytes.

// GenerateKeyPair creates a new Ed25519 key pair and returns it as PEM:
//
//   - privatePEM: PKCS#8 "PRIVATE KEY" block containing the 64-byte Ed25519
//     private key;
//   - publicPEM: PKIX "PUBLIC KEY" block containing the 32-byte public key.
//
// The private key is returned in the clear and should be stored with
// restrictive permissions (the CLI's keygen uses 0600) and never committed.
// The output is compatible with [ParsePrivateKeyPEM] and [ParsePublicKeyPEM].
func GenerateKeyPair() (privatePEM, publicPEM []byte, err error) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("evidence: generate Ed25519 key pair: %w", err)
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return nil, nil, fmt.Errorf("evidence: marshal Ed25519 private key as PKCS#8: %w", err)
	}
	publicDER, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		return nil, nil, fmt.Errorf("evidence: marshal Ed25519 public key as PKIX: %w", err)
	}
	privatePEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER})
	publicPEM = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER})
	return privatePEM, publicPEM, nil
}

// decodeSinglePEM decodes exactly one PEM block, allowing whitespace around
// it but refusing other data before or after it. pem.Decode on its own skips
// arbitrary leading bytes, which would make the parsers accept malformed
// files, so this helper is deliberately stricter.
func decodeSinglePEM(data []byte) (*pem.Block, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("PEM data is empty")
	}
	if !bytes.HasPrefix(trimmed, []byte("-----BEGIN ")) {
		return nil, errors.New("PEM data does not start with a \"-----BEGIN \" marker")
	}
	block, rest := pem.Decode(trimmed)
	if block == nil {
		return nil, errors.New("PEM data is malformed or has no complete block")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("unexpected data after the first PEM block")
	}
	return block, nil
}

// ParsePrivateKeyPEM parses a PKCS#8 PEM "PRIVATE KEY" block as an Ed25519
// private key. It rejects other PEM block types (including public keys and
// legacy "ED25519 PRIVATE KEY" or encrypted blocks), keys of other algorithms,
// malformed wrappers and trailing data.
func ParsePrivateKeyPEM(data []byte) (ed25519.PrivateKey, error) {
	block, err := decodeSinglePEM(data)
	if err != nil {
		return nil, fmt.Errorf("evidence: parse private key PEM: %w", err)
	}
	if block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("evidence: parse private key PEM: got PEM block type %q, want PKCS#8 \"PRIVATE KEY\"", block.Type)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("evidence: parse PKCS#8 private key: %w", err)
	}
	private, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("evidence: PKCS#8 private key is %T, want Ed25519", parsed)
	}
	if len(private) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("evidence: Ed25519 private key has length %d, want %d", len(private), ed25519.PrivateKeySize)
	}
	return private, nil
}

// ParsePublicKeyPEM parses a PKIX PEM "PUBLIC KEY" block as an Ed25519 public
// key. It rejects other PEM block types (including private keys), keys of
// other algorithms, malformed wrappers and trailing data.
func ParsePublicKeyPEM(data []byte) (ed25519.PublicKey, error) {
	block, err := decodeSinglePEM(data)
	if err != nil {
		return nil, fmt.Errorf("evidence: parse public key PEM: %w", err)
	}
	if block.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf("evidence: parse public key PEM: got PEM block type %q, want PKIX \"PUBLIC KEY\"", block.Type)
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("evidence: parse PKIX public key: %w", err)
	}
	public, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("evidence: PKIX public key is %T, want Ed25519", parsed)
	}
	if len(public) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("evidence: Ed25519 public key has length %d, want %d", len(public), ed25519.PublicKeySize)
	}
	return public, nil
}
