package evidence

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"proofgate/internal/model"
)

// Signing
//
// The signed payload is the canonical JSON of the full bundle with only the
// top-level "signature" member omitted. It covers bundle_id, created_at, run
// durations and start times and every other recorded field. Verify rebuilds
// the same payload from the received bundle, so any change to a covered field
// invalidates the signature.

// PublicKeyID returns the lowercase hex SHA-256 digest of the raw 32-byte
// Ed25519 public key, which is the key id recorded in signature.key_id.
// It returns "" for a key that is not exactly 32 bytes, so a malformed key
// can never produce a key id that matches.
func PublicKeyID(pub ed25519.PublicKey) string {
	if len(pub) != ed25519.PublicKeySize {
		return ""
	}
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

// signingPayload returns the canonical bundle with only "signature" omitted.
// bundle_id, created_at and all timing fields are included.
func signingPayload(b *model.Bundle) ([]byte, error) {
	generic, err := toGenericJSON(b)
	if err != nil {
		return nil, err
	}
	obj, ok := generic.(map[string]any)
	if !ok {
		return nil, errors.New("bundle did not encode as a JSON object")
	}
	delete(obj, "signature")
	return canonicalizeGeneric(obj)
}

// Sign attaches an Ed25519 signature to a sealed bundle.
//
// The bundle must already be sealed: BundleID must be non-empty and equal to
// [ComputeBundleID] for the current content. Sign also re-validates the
// bundle against the schema (ignoring any existing signature block, which is
// replaced). If any check fails, b is not modified.
//
// On success b.Signature is replaced with:
//
//	scheme        "ed25519"
//	signature_b64 standard base64 of the 64-byte Ed25519 signature
//	key_id        PublicKeyID(public key of priv)
//	signed_at     current UTC time in RFC 3339
//
// Ed25519 signatures are deterministic, so signing the same sealed bundle
// with the same key twice yields the same signature_b64 (signed_at may
// differ). Sign never panics on a malformed key; it returns an error instead.
func Sign(b *model.Bundle, priv ed25519.PrivateKey) error {
	if b == nil {
		return errors.New("evidence: cannot sign a nil bundle")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("evidence: invalid Ed25519 private key length %d (want %d bytes)", len(priv), ed25519.PrivateKeySize)
	}
	if b.BundleID == "" {
		return errors.New("evidence: bundle is not sealed (bundle_id is empty); call Seal before Sign")
	}
	id, err := ComputeBundleID(b)
	if err != nil {
		return fmt.Errorf("evidence: compute bundle id before signing: %w", err)
	}
	if id != b.BundleID {
		return fmt.Errorf("evidence: bundle is not sealed with its current content (bundle_id %q, computed %q); call Seal before Sign", b.BundleID, id)
	}
	// Validate a copy without the old signature, so replacing an invalid or
	// stale signature block can never block re-signing.
	check := *b
	check.Signature = nil
	if err := Validate(&check); err != nil {
		return fmt.Errorf("evidence: refusing to sign an invalid bundle: %w", err)
	}
	payload, err := signingPayload(b)
	if err != nil {
		return fmt.Errorf("evidence: build signing payload: %w", err)
	}
	signature := ed25519.Sign(priv, payload)
	public, ok := priv.Public().(ed25519.PublicKey)
	if !ok || len(public) != ed25519.PublicKeySize {
		return errors.New("evidence: private key does not carry an Ed25519 public key")
	}
	b.Signature = &model.Signature{
		Scheme:       model.SignatureEd25519,
		SignatureB64: base64.StdEncoding.EncodeToString(signature),
		KeyID:        PublicKeyID(public),
		SignedAt:     time.Now().UTC().Format(time.RFC3339),
	}
	return nil
}

// VerifySignature checks the Ed25519 signature carried by b against pub.
//
// It requires, in order: a well-formed 32-byte Ed25519 public key; a present
// signature block; scheme "ed25519" (other schemes accepted by the schema,
// such as cosign, are not verifiable here); key_id equal to [PublicKeyID]
// when key_id is present; canonical standard base64 holding exactly 64
// bytes; a sealed bundle whose BundleID equals [ComputeBundleID]; and a valid
// Ed25519 signature over the canonical bundle with only "signature" omitted.
//
// Requiring the bundle id to match [ComputeBundleID] means VerifySignature
// never blesses a self-consistent signature over an unsealed or stale bundle.
// Note that key_id, signed_at and scheme live inside the signature block and
// are not covered by the signature itself: scheme is restricted and key_id is
// checked against pub, but signed_at is unauthenticated signer metadata.
func VerifySignature(b *model.Bundle, pub ed25519.PublicKey) error {
	if b == nil {
		return errors.New("evidence: cannot verify a signature on a nil bundle")
	}
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("evidence: invalid Ed25519 public key length %d (want %d bytes)", len(pub), ed25519.PublicKeySize)
	}
	signature := b.Signature
	if signature == nil {
		return errors.New("evidence: bundle has no signature block")
	}
	if signature.Scheme != model.SignatureEd25519 {
		return fmt.Errorf("evidence: unsupported signature scheme %q (only %q is supported)", signature.Scheme, model.SignatureEd25519)
	}
	if signature.KeyID != "" {
		if want := PublicKeyID(pub); signature.KeyID != want {
			return fmt.Errorf("evidence: signature key_id %q does not match the supplied public key (key id %q)", signature.KeyID, want)
		}
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(signature.SignatureB64)
	if err != nil {
		return fmt.Errorf("evidence: signature_b64 is not valid standard base64: %w", err)
	}
	if base64.StdEncoding.EncodeToString(raw) != signature.SignatureB64 {
		return errors.New("evidence: signature_b64 is not canonical standard base64")
	}
	if len(raw) != ed25519.SignatureSize {
		return fmt.Errorf("evidence: signature is %d bytes, want %d", len(raw), ed25519.SignatureSize)
	}
	if b.BundleID == "" {
		return errors.New("evidence: bundle is not sealed (bundle_id is empty)")
	}
	id, err := ComputeBundleID(b)
	if err != nil {
		return fmt.Errorf("evidence: compute bundle id during signature verification: %w", err)
	}
	if id != b.BundleID {
		return fmt.Errorf("evidence: bundle_id %q does not match the bundle content %q", b.BundleID, id)
	}
	payload, err := signingPayload(b)
	if err != nil {
		return fmt.Errorf("evidence: build signing payload: %w", err)
	}
	if !ed25519.Verify(pub, payload, raw) {
		return errors.New("evidence: Ed25519 signature does not match the bundle and public key")
	}
	return nil
}
