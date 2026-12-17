package evidence

import (
	"crypto/ed25519"
	cryptorand "crypto/rand"
	"strings"
	"testing"

	"proofgate/internal/model"
)

func signedSampleWithEd25519(t *testing.T) (*Built, []byte, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(cryptorand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	built := sealedBuilt(t, sampleInput())
	if err := Sign(built.Bundle, priv); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	raw, err := Marshal(built.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	return built, raw, pub
}

func TestVerifyBundleJSONWithKeysSupportsRotation(t *testing.T) {
	built, raw, pub1 := signedSampleWithEd25519(t)
	_, _, pub2 := signedSampleWithEd25519(t)
	_, _, pub3 := signedSampleWithEd25519(t)
	key1 := &VerificationKey{Scheme: model.SignatureEd25519, Ed25519: pub1}
	key2 := &VerificationKey{Scheme: model.SignatureEd25519, Ed25519: pub2}
	key3 := &VerificationKey{Scheme: model.SignatureEd25519, Ed25519: pub3}

	// Both old and new keys are trusted: signature by key1 verifies with the set.
	b, used, err := VerifyBundleJSONWithKeys(raw, []*VerificationKey{key1, key2}, nil)
	if err != nil {
		t.Fatalf("VerifyBundleJSONWithKeys (key1 key2): %v", err)
	}
	if b.BundleID != built.Bundle.BundleID || used == nil || used.KeyID() != key1.KeyID() {
		t.Fatalf("bundle/key mismatch: bundle=%v used=%v", b, used)
	}
	if _, used, err := VerifyBundleJSONWithKeys(raw, []*VerificationKey{key2, key3, key1}, nil); err != nil || used.KeyID() != key1.KeyID() {
		t.Fatalf("VerifyBundleJSONWithKeys order-independent: used=%v err=%v", used, err)
	}
	// Only unrelated keys fail.
	if _, _, err := VerifyBundleJSONWithKeys(raw, []*VerificationKey{key2, key3}, nil); err == nil {
		t.Fatal("VerifyBundleJSONWithKeys accepted wrong key set")
	}
	// One malformed key in the list fails closed even if another key is valid.
	if _, _, err := VerifyBundleJSONWithKeys(raw, []*VerificationKey{key1, {Scheme: model.SignatureEd25519}}, nil); err == nil || !strings.Contains(err.Error(), "invalid verification key") {
		t.Fatalf("malformed key set error = %v", err)
	}
	// No keys + no revocations behaves as consistency check; no keys + revocations fails closed.
	if b, used, err := VerifyBundleJSONWithKeys(raw, nil, nil); err != nil || b == nil || used != nil {
		t.Fatalf("no-key verification: b=%v used=%v err=%v", b, used, err)
	}
	if _, _, err := VerifyBundleJSONWithKeys(raw, nil, []string{key1.KeyID()}); err == nil {
		t.Fatal("revocation list without keys should fail closed")
	}
	// Unsigned bundle with keys still fails.
	unsigned := *built.Bundle
	unsigned.Signature = nil
	unsignedRaw, _ := Marshal(&unsigned)
	if _, _, err := VerifyBundleJSONWithKeys(unsignedRaw, []*VerificationKey{key1, key2}, nil); err == nil {
		t.Fatal("unsigned bundle accepted with key set")
	}
	// Invalid revoked ID format fails closed.
	if _, _, err := VerifyBundleJSONWithKeys(raw, []*VerificationKey{key1, key2}, []string{"NOT-HEX"}); err == nil || !strings.Contains(err.Error(), "revoked key id") {
		t.Fatalf("malformed revocation error = %v", err)
	}
	// Single key + revocation uses the multi-key path too.
	if _, _, err := VerifyBundleJSONWithKeys(raw, []*VerificationKey{key1}, []string{key1.KeyID()}); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("single key revoked error = %v", err)
	}
}

func TestVerifyBundleJSONWithKeysRevocationHandlesMissingKeyID(t *testing.T) {
	built, _, pub := signedSampleWithEd25519(t)
	key := &VerificationKey{Scheme: model.SignatureEd25519, Ed25519: pub}
	otherPub, _, _ := ed25519.GenerateKey(cryptorand.Reader)
	otherKey := &VerificationKey{Scheme: model.SignatureEd25519, Ed25519: otherPub}

	// Remove key_id from the signature block (not covered by the signature) and
	// verify with key + other key: key_id-less legacy/damaged blocks still try
	// all trusted keys of the signature scheme. Then revoke the actual key ID.
	unsignedID := *built.Bundle
	sig := *built.Bundle.Signature
	sig.KeyID = ""
	unsignedID.Signature = &sig
	raw, err := Marshal(&unsignedID)
	if err != nil {
		t.Fatal(err)
	}
	b, used, err := VerifyBundleJSONWithKeys(raw, []*VerificationKey{otherKey, key}, nil)
	if err != nil {
		t.Fatalf("key_id-less verify: %v", err)
	}
	if b == nil || used.KeyID() != key.KeyID() {
		t.Fatalf("used key = %v", used)
	}
	if _, _, err := VerifyBundleJSONWithKeys(raw, []*VerificationKey{otherKey, key}, []string{key.KeyID()}); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("key_id-less revoked verify error = %v", err)
	}
	if _, _, err := VerifyBundleJSONWithKeys(raw, []*VerificationKey{otherKey}, nil); err == nil {
		t.Fatal("key_id-less verify accepted wrong key")
	}
	// A revoked signature block key_id is rejected even before key matching.
	rawWithID := copyRaw(t, built, nil)
	if _, _, err := VerifyBundleJSONWithKeys(rawWithID, []*VerificationKey{key}, []string{key.KeyID()}); err == nil || !strings.Contains(err.Error(), "is revoked") {
		t.Fatalf("revoked signature key_id error = %v", err)
	}
}

func copyRaw(t *testing.T, built *Built, mutate func(*model.Signature)) []byte {
	t.Helper()
	clone := *built.Bundle
	sig := *built.Bundle.Signature
	if mutate != nil {
		mutate(&sig)
	}
	clone.Signature = &sig
	raw, err := Marshal(&clone)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestVerifyBundleJSONWithKeysCrossSchemeAndMultipleKeysNoKeyID(t *testing.T) {
	// Hybrid bundle verified with a set containing both an Ed25519 key and the
	// matching hybrid key; wrong-scheme-only set fails without trying Ed25519
	// against the hybrid signature.
	built := sealedBuilt(t, sampleInput())
	hybridPrivPEM, hybridPubPEM, err := GenerateHybridKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	hybridPriv, err := ParseSigningKeyPEM(hybridPrivPEM)
	if err != nil {
		t.Fatal(err)
	}
	if err := SignBundle(built.Bundle, hybridPriv); err != nil {
		t.Fatalf("SignBundle: %v", err)
	}
	hybridPub, err := ParseVerificationKeyPEM(hybridPubPEM)
	if err != nil {
		t.Fatal(err)
	}
	edPub, _, err := ed25519.GenerateKey(cryptorand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edKey := &VerificationKey{Scheme: model.SignatureEd25519, Ed25519: edPub}
	raw, err := Marshal(built.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	if b, used, err := VerifyBundleJSONWithKeys(raw, []*VerificationKey{edKey, hybridPub}, nil); err != nil || b == nil || used.KeyID() != hybridPub.KeyID() {
		t.Fatalf("hybrid key set verify: b=%v used=%v err=%v", b, used, err)
	}
	if _, _, err := VerifyBundleJSONWithKeys(raw, []*VerificationKey{edKey}, nil); err == nil {
		t.Fatal("hybrid bundle verified with Ed25519-only key set")
	}
	// Remove key_id from hybrid signature; set of only ed25519 keys must fail
	// (no matching scheme) rather than speculatively trying them.
	noID := copyRaw(t, built, func(s *model.Signature) { s.KeyID = "" })
	if _, _, err := VerifyBundleJSONWithKeys(noID, []*VerificationKey{edKey}, nil); err == nil || !strings.Contains(err.Error(), "signature scheme") {
		t.Fatalf("hybrid key_id-less with ed25519-only set error = %v", err)
	}
	if _, used, err := VerifyBundleJSONWithKeys(noID, []*VerificationKey{edKey, hybridPub}, nil); err != nil || used.KeyID() != hybridPub.KeyID() {
		t.Fatalf("hybrid key_id-less mixed key set: used=%v err=%v", used, err)
	}
	if _, _, err := VerifyBundleJSONWithKeys(noID, []*VerificationKey{nil}, nil); err == nil {
		t.Fatal("nil verification key in set accepted")
	}
}
