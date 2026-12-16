package evidence

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

	"proofgate/internal/model"
)

// Domain-separation prefixes for the hybrid Ed25519 + ML-DSA-65 scheme.
// They are bound into signed bytes and key ids so a hybrid signature or key
// id can never be confused with an Ed25519-only signature or key id.
const (
	hybridKeyIDDomain     = "proofgate:key-id:ed25519+ml-dsa-65:v1:"
	hybridSignatureDomain = "proofgate:signature:ed25519+ml-dsa-65:v1:"
)

// HybridSignatureSize is the exact decoded length of a hybrid
// "ed25519+ml-dsa-65" signature: a 64-byte Ed25519 signature followed by a
// 3309-byte ML-DSA-65 signature.
const HybridSignatureSize = ed25519.SignatureSize + mldsa65.SignatureSize

// Signing
//
// The signed payload is the canonical JSON of the full bundle with only the
// top-level "signature" member omitted. It covers bundle_id, created_at, run
// durations and start times and every other recorded field. Verify rebuilds
// the same payload from the received bundle, so any change to a covered field
// invalidates the signature.
//
// Two schemes are supported:
//
//   - "ed25519": the 64-byte Ed25519 signature over the canonical payload;
//   - "ed25519+ml-dsa-65": hybrid AND composition. The message is the
//     hybridSignatureDomain prefix concatenated with the canonical payload.
//     The decoded signature is the 64-byte Ed25519 signature followed by the
//     3309-byte ML-DSA-65 signature (hedged/randomized FIPS 204 signing), both
//     over that same message. Verification succeeds only when BOTH signatures
//     verify. There is no fallback to either component alone.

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
	if len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("evidence: invalid Ed25519 private key length %d (want %d bytes)", len(priv), ed25519.PrivateKeySize)
	}
	return SignBundle(b, &SigningKey{Scheme: model.SignatureEd25519, Ed25519: priv})
}

// SignBundle signs b with key, using the scheme identified by key.Scheme
// ("ed25519" or "ed25519+ml-dsa-65").
//
// The bundle must already be sealed: BundleID must be non-empty and equal to
// [ComputeBundleID] for the current content. SignBundle also re-validates the
// bundle against the schema (ignoring any existing signature block, which is
// replaced). If any check fails, b is not modified.
//
// For a hybrid key, both signatures are computed over the domain-separated
// hybrid message and stored concatenated (Ed25519 first, then ML-DSA-65) in
// signature_b64. ML-DSA-65 uses hedged (randomized) signing, so hybrid
// signatures are not expected to be byte-for-byte deterministic.
func SignBundle(b *model.Bundle, key *SigningKey) error {
	if b == nil {
		return errors.New("evidence: cannot sign a nil bundle")
	}
	pub, err := key.Public()
	if err != nil {
		return err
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

	var raw []byte
	switch key.Scheme {
	case model.SignatureEd25519:
		raw = ed25519.Sign(key.Ed25519, payload)
	case model.SignatureHybridEd25519MLDSA65:
		message := hybridMessage(payload)
		edSignature := ed25519.Sign(key.Ed25519, message)
		pqSignature := make([]byte, mldsa65.SignatureSize)
		if err := mldsa65.SignTo(key.MLDSA65, message, nil, true, pqSignature); err != nil {
			return fmt.Errorf("evidence: ML-DSA-65 sign: %w", err)
		}
		raw = make([]byte, 0, HybridSignatureSize)
		raw = append(raw, edSignature...)
		raw = append(raw, pqSignature...)
	default:
		return fmt.Errorf("evidence: unsupported signing key scheme %q", key.Scheme)
	}

	b.Signature = &model.Signature{
		Scheme:       key.Scheme,
		SignatureB64: base64.StdEncoding.EncodeToString(raw),
		KeyID:        pub.KeyID(),
		SignedAt:     time.Now().UTC().Format(time.RFC3339),
	}
	return nil
}

// hybridMessage returns the domain-separated message signed by both
// components of a hybrid signature.
func hybridMessage(payload []byte) []byte {
	message := make([]byte, 0, len(hybridSignatureDomain)+len(payload))
	message = append(message, hybridSignatureDomain...)
	message = append(message, payload...)
	return message
}

// VerifySignature checks the Ed25519 signature carried by b against pub.
//
// It delegates to [VerifyBundleSignature] with an "ed25519" verification key,
// so a bundle carrying any other scheme (including "ed25519+ml-dsa-65") is
// rejected.
func VerifySignature(b *model.Bundle, pub ed25519.PublicKey) error {
	if b == nil {
		return errors.New("evidence: cannot verify a signature on a nil bundle")
	}
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("evidence: invalid Ed25519 public key length %d (want %d bytes)", len(pub), ed25519.PublicKeySize)
	}
	return VerifyBundleSignature(b, &VerificationKey{Scheme: model.SignatureEd25519, Ed25519: pub})
}

// VerifyBundleSignature checks the signature carried by b against key, using
// the scheme identified by key.Scheme ("ed25519" or "ed25519+ml-dsa-65").
//
// It requires, in order: a valid verification key for its declared scheme; a
// present signature block; a signature scheme equal to the key scheme (no
// fallback or cross-scheme acceptance); key_id equal to [VerificationKey.KeyID]
// when key_id is present; canonical standard base64 holding exactly the
// scheme's decoded signature length (64 bytes for Ed25519, 64 + 3309 bytes for
// the hybrid scheme); a sealed bundle whose BundleID equals [ComputeBundleID];
// and valid signature(s) over the canonical bundle with only "signature"
// omitted. For "ed25519+ml-dsa-65" BOTH the Ed25519 and ML-DSA-65 signatures
// must verify (AND composition).
//
// Requiring the bundle id to match [ComputeBundleID] means
// VerifyBundleSignature never blesses a self-consistent signature over an
// unsealed or stale bundle. Note that key_id, signed_at and scheme live
// inside the signature block and are not covered by the signature itself:
// scheme is checked against the supplied key and key_id is checked against
// that key, but signed_at is unauthenticated signer metadata.
func VerifyBundleSignature(b *model.Bundle, key *VerificationKey) error {
	if b == nil {
		return errors.New("evidence: cannot verify a signature on a nil bundle")
	}
	if err := key.validate(); err != nil {
		return err
	}
	signature := b.Signature
	if signature == nil {
		return errors.New("evidence: bundle has no signature block")
	}
	if signature.Scheme != key.Scheme {
		return fmt.Errorf("evidence: signature scheme %q does not match the verification key scheme %q", signature.Scheme, key.Scheme)
	}
	if signature.KeyID != "" {
		if want := key.KeyID(); signature.KeyID != want {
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
	wantLen := ed25519.SignatureSize
	if key.Scheme == model.SignatureHybridEd25519MLDSA65 {
		wantLen = HybridSignatureSize
	}
	if len(raw) != wantLen {
		return fmt.Errorf("evidence: signature is %d bytes, want %d for scheme %q", len(raw), wantLen, key.Scheme)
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

	switch key.Scheme {
	case model.SignatureEd25519:
		if !ed25519.Verify(key.Ed25519, payload, raw) {
			return errors.New("evidence: Ed25519 signature does not match the bundle and public key")
		}
	case model.SignatureHybridEd25519MLDSA65:
		message := hybridMessage(payload)
		edOK := ed25519.Verify(key.Ed25519, message, raw[:ed25519.SignatureSize])
		pqOK := mldsa65.Verify(key.MLDSA65, message, nil, raw[ed25519.SignatureSize:])
		if !edOK || !pqOK {
			return fmt.Errorf("evidence: hybrid signature verification failed (ed25519 valid=%t, ml-dsa-65 valid=%t); both components are required", edOK, pqOK)
		}
	default:
		return fmt.Errorf("evidence: unsupported verification key scheme %q", key.Scheme)
	}
	return nil
}
