package evidence

import (
	"bytes"
	"crypto/ed25519"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

	"proofgate/internal/model"
)

func TestHybridKeyPairRoundTripAndPEMValidation(t *testing.T) {
	privPEM, pubPEM, err := GenerateHybridKeyPair()
	if err != nil {
		t.Fatalf("GenerateHybridKeyPair: %v", err)
	}
	privBlocks, err := decodePEMBlocks(privPEM)
	if err != nil || len(privBlocks) != 2 {
		t.Fatalf("private hybrid PEM blocks = %d, err=%v", len(privBlocks), err)
	}
	if privBlocks[0].Type != "PRIVATE KEY" || privBlocks[1].Type != HybridPrivateKeyBlockType {
		t.Fatalf("private hybrid block types = %q, %q", privBlocks[0].Type, privBlocks[1].Type)
	}
	if len(privBlocks[1].Bytes) != mldsa65.PrivateKeySize {
		t.Fatalf("ML-DSA-65 private key block = %d bytes, want %d", len(privBlocks[1].Bytes), mldsa65.PrivateKeySize)
	}
	pubBlocks, err := decodePEMBlocks(pubPEM)
	if err != nil || len(pubBlocks) != 2 {
		t.Fatalf("public hybrid PEM blocks = %d, err=%v", len(pubBlocks), err)
	}
	if pubBlocks[0].Type != "PUBLIC KEY" || pubBlocks[1].Type != HybridPublicKeyBlockType {
		t.Fatalf("public hybrid block types = %q, %q", pubBlocks[0].Type, pubBlocks[1].Type)
	}
	if len(pubBlocks[1].Bytes) != mldsa65.PublicKeySize {
		t.Fatalf("ML-DSA-65 public key block = %d bytes, want %d", len(pubBlocks[1].Bytes), mldsa65.PublicKeySize)
	}

	signKey, err := ParseSigningKeyPEM(privPEM)
	if err != nil {
		t.Fatalf("ParseSigningKeyPEM: %v", err)
	}
	verifyKey, err := ParseVerificationKeyPEM(pubPEM)
	if err != nil {
		t.Fatalf("ParseVerificationKeyPEM: %v", err)
	}
	if signKey.Scheme != model.SignatureHybridEd25519MLDSA65 || verifyKey.Scheme != model.SignatureHybridEd25519MLDSA65 {
		t.Fatalf("schemes = %q, %q", signKey.Scheme, verifyKey.Scheme)
	}
	derived, err := signKey.Public()
	if err != nil {
		t.Fatalf("SigningKey.Public: %v", err)
	}
	if !bytes.Equal(derived.Ed25519, verifyKey.Ed25519) || !derived.MLDSA65.Equal(verifyKey.MLDSA65) {
		t.Fatal("derived hybrid public key does not match PEM public key")
	}
	if got, want := derived.KeyID(), verifyKey.KeyID(); got == "" || got != want || len(got) != 64 {
		t.Fatalf("key ids = %q, %q (len %d), want 64 lowercase hex matching", got, want, len(got))
	}

	// The hybrid key id must use the documented domain-separated hash, not a
	// bare hash of either component or the Ed25519 key id.
	h := sha256.New()
	h.Write([]byte("proofgate:key-id:ed25519+ml-dsa-65:v1:"))
	h.Write(verifyKey.Ed25519)
	h.Write(verifyKey.MLDSA65.Bytes())
	wantID := hex.EncodeToString(h.Sum(nil))
	if verifyKey.KeyID() != wantID {
		t.Fatalf("hybrid key id = %q, want %q", verifyKey.KeyID(), wantID)
	}
	if verifyKey.KeyID() == PublicKeyID(verifyKey.Ed25519) {
		t.Fatal("hybrid key id must differ from the Ed25519-only key id")
	}
	if HybridPublicKeyID(ed25519.PublicKey{1}, verifyKey.MLDSA65) != "" || HybridPublicKeyID(verifyKey.Ed25519, nil) != "" {
		t.Fatal("HybridPublicKeyID accepted malformed keys")
	}

	// Single-scheme strict parsers must reject hybrid key files.
	if _, err := ParsePrivateKeyPEM(privPEM); err == nil {
		t.Fatal("ParsePrivateKeyPEM accepted a hybrid private key")
	}
	if _, err := ParsePublicKeyPEM(pubPEM); err == nil {
		t.Fatal("ParsePublicKeyPEM accepted a hybrid public key")
	}
	// Generic parsers must reject wrong-direction and malformed files.
	if _, err := ParseVerificationKeyPEM(privPEM); err == nil {
		t.Fatal("ParseVerificationKeyPEM accepted a hybrid private key")
	}
	if _, err := ParseSigningKeyPEM(pubPEM); err == nil {
		t.Fatal("ParseSigningKeyPEM accepted a hybrid public key")
	}

	reordered := append(pem.EncodeToMemory(pubBlocks[1]), pem.EncodeToMemory(pubBlocks[0])...)
	duplicated := append(append([]byte(nil), pubPEM...), pem.EncodeToMemory(pubBlocks[0])...)
	truncatedPQBlock := &pem.Block{Type: HybridPublicKeyBlockType, Bytes: pubBlocks[1].Bytes[:len(pubBlocks[1].Bytes)-1]}
	badPublicPEMs := map[string][]byte{
		"empty":             nil,
		"leading junk":      append([]byte("junk\n"), pubPEM...),
		"trailing junk":     append(append([]byte(nil), pubPEM...), []byte("junk")...),
		"reordered blocks":  reordered,
		"duplicated block":  duplicated,
		"three blocks":      duplicated,
		"short ML-DSA key":  append(pem.EncodeToMemory(pubBlocks[0]), pem.EncodeToMemory(truncatedPQBlock)...),
		"wrong second type": append(pem.EncodeToMemory(pubBlocks[0]), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubBlocks[1].Bytes})...),
	}
	for name, data := range badPublicPEMs {
		if _, err := ParseVerificationKeyPEM(data); err == nil {
			t.Errorf("ParseVerificationKeyPEM accepted %s", name)
		}
	}
}

func TestHybridSignVerifyAndTamper(t *testing.T) {
	privPEM, pubPEM, err := GenerateHybridKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	signKey, err := ParseSigningKeyPEM(privPEM)
	if err != nil {
		t.Fatal(err)
	}
	pubKey, err := ParseVerificationKeyPEM(pubPEM)
	if err != nil {
		t.Fatal(err)
	}
	built := sealedBuilt(t, sampleInput())
	if err := SignBundle(built.Bundle, signKey); err != nil {
		t.Fatalf("SignBundle: %v", err)
	}
	sig := built.Bundle.Signature
	if sig == nil || sig.Scheme != model.SignatureHybridEd25519MLDSA65 || sig.KeyID != pubKey.KeyID() {
		t.Fatalf("signature = %+v", sig)
	}
	raw, err := base64.StdEncoding.DecodeString(sig.SignatureB64)
	if err != nil {
		t.Fatalf("signature not base64: %v", err)
	}
	if HybridSignatureSize != ed25519.SignatureSize+mldsa65.SignatureSize {
		t.Fatalf("HybridSignatureSize = %d, want %d", HybridSignatureSize, ed25519.SignatureSize+mldsa65.SignatureSize)
	}
	if len(raw) != HybridSignatureSize {
		t.Fatalf("hybrid signature length = %d, want %d", len(raw), HybridSignatureSize)
	}
	if err := VerifyBundleSignature(built.Bundle, pubKey); err != nil {
		t.Fatalf("VerifyBundleSignature: %v", err)
	}
	bundleJSON, err := Marshal(built.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyBundleJSONWithKey(bundleJSON, pubKey); err != nil {
		t.Fatalf("VerifyBundleJSONWithKey signed: %v", err)
	}
	if _, err := VerifyBundleJSON(bundleJSON, nil); err != nil {
		t.Fatalf("VerifyBundleJSON signed without key: %v", err)
	}
	if _, err := VerifyBundleJSONWithKey(bundleJSON, nil); err != nil {
		t.Fatalf("VerifyBundleJSONWithKey signed without key: %v", err)
	}

	// Wrong hybrid key must fail.
	_, otherPubPEM, err := GenerateHybridKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	otherPub, err := ParseVerificationKeyPEM(otherPubPEM)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyBundleSignature(built.Bundle, otherPub); err == nil {
		t.Fatal("hybrid signature verified with wrong public key")
	}
	if _, err := VerifyBundleJSONWithKey(bundleJSON, otherPub); err == nil {
		t.Fatal("VerifyBundleJSONWithKey accepted wrong hybrid public key")
	}

	// Cross-scheme verification must fail in both directions.
	edPub, edPriv, err := ed25519.GenerateKey(cryptorand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edKey := &VerificationKey{Scheme: model.SignatureEd25519, Ed25519: edPub}
	if err := VerifyBundleSignature(built.Bundle, edKey); err == nil {
		t.Fatal("hybrid-signed bundle verified with an Ed25519-only key")
	}
	if err := VerifySignature(built.Bundle, edPub); err == nil {
		t.Fatal("VerifySignature accepted a hybrid-signed bundle")
	}
	edBuilt := sealedBuilt(t, sampleInput())
	if err := Sign(edBuilt.Bundle, edPriv); err != nil {
		t.Fatalf("Ed25519 Sign: %v", err)
	}
	if err := VerifyBundleSignature(edBuilt.Bundle, pubKey); err == nil {
		t.Fatal("Ed25519-signed bundle verified with a hybrid key")
	}
	// Relabeling a hybrid signature as Ed25519 must not bypass either check.
	relabeled := *built.Bundle
	relabeledSig := *built.Bundle.Signature
	relabeledSig.Scheme = model.SignatureEd25519
	relabeled.Signature = &relabeledSig
	if err := VerifyBundleSignature(&relabeled, pubKey); err == nil {
		t.Fatal("relabelled hybrid signature verified with hybrid key")
	}
	if err := VerifyBundleSignature(&relabeled, edKey); err == nil {
		t.Fatal("relabelled hybrid signature verified with Ed25519 key")
	}

	// AND composition: corrupting either component alone must fail. In
	// particular, a valid Ed25519 half with an invalid ML-DSA-65 half (and
	// vice versa) must never fall back to the one valid component.
	mutateSig := func(name string, mutate func([]byte)) {
		t.Helper()
		corrupted := append([]byte(nil), raw...)
		mutate(corrupted)
		clone := *built.Bundle
		cloneSig := *built.Bundle.Signature
		cloneSig.SignatureB64 = base64.StdEncoding.EncodeToString(corrupted)
		clone.Signature = &cloneSig
		if err := VerifyBundleSignature(&clone, pubKey); err == nil {
			t.Fatalf("hybrid signature verified after %s", name)
		}
	}
	mutateSig("corrupt Ed25519 half", func(b []byte) { b[0] ^= 0x01 })
	mutateSig("corrupt ML-DSA-65 half", func(b []byte) { b[len(b)-1] ^= 0x01 })
	mutateSig("zero ML-DSA-65 half", func(b []byte) {
		for i := ed25519.SignatureSize; i < len(b); i++ {
			b[i] = 0
		}
	})
	mutateSig("swap signature halves", func(b []byte) {
		swapped := append(append([]byte(nil), b[ed25519.SignatureSize:]...), b[:ed25519.SignatureSize]...)
		copy(b, swapped)
	})

	// Truncating the hybrid signature to a valid Ed25519-only signature must
	// fail the length check rather than being accepted.
	truncated := *built.Bundle
	truncatedSig := *built.Bundle.Signature
	truncatedSig.SignatureB64 = base64.StdEncoding.EncodeToString(raw[:ed25519.SignatureSize])
	truncated.Signature = &truncatedSig
	if err := VerifyBundleSignature(&truncated, pubKey); err == nil {
		t.Fatal("truncated Ed25519-only signature accepted for hybrid scheme")
	}

	// Tampering with covered content and re-sealing must fail verification.
	tampered := *built.Bundle
	tampered.Verdict = model.VerdictNotReproduced
	tampered.BundleID = ""
	id, err := ComputeBundleID(&tampered)
	if err != nil {
		t.Fatal(err)
	}
	tampered.BundleID = id
	if err := VerifyBundleSignature(&tampered, pubKey); err == nil {
		t.Fatal("hybrid signature verified after verdict tamper + re-seal")
	}
	tamperedJSON, _ := Marshal(&tampered)
	if _, err := VerifyBundleJSONWithKey(tamperedJSON, pubKey); err == nil {
		t.Fatal("VerifyBundleJSONWithKey accepted a re-sealed tamper")
	}
	createdTampered := *built.Bundle
	createdTampered.CreatedAt = "2030-01-01T00:00:00Z"
	if err := VerifyBundleSignature(&createdTampered, pubKey); err == nil {
		t.Fatal("hybrid signature verified after created_at tamper")
	}

	// Wrong scheme declarations and malformed keys must fail closed.
	unknownScheme := *built.Bundle
	unknownSig := *built.Bundle.Signature
	unknownSig.Scheme = "cosign"
	unknownScheme.Signature = &unknownSig
	if err := VerifyBundleSignature(&unknownScheme, pubKey); err == nil {
		t.Fatal("accepted signature with mismatched/unsupported scheme")
	}
	if err := VerifyBundleSignature(built.Bundle, &VerificationKey{Scheme: model.SignatureHybridEd25519MLDSA65, Ed25519: edPub}); err == nil {
		t.Fatal("accepted hybrid verification key without ML-DSA-65 component")
	}
	if err := SignBundle(built.Bundle, nil); err == nil {
		t.Fatal("SignBundle accepted nil key")
	}
	if err := SignBundle(built.Bundle, &SigningKey{Scheme: model.SignatureHybridEd25519MLDSA65, Ed25519: edPriv}); err == nil {
		t.Fatal("SignBundle accepted hybrid key without ML-DSA-65 component")
	}
	if _, err := VerifyBundleJSONWithKey(bundleJSON, &VerificationKey{Scheme: model.SignatureHybridEd25519MLDSA65}); err == nil {
		t.Fatal("VerifyBundleJSONWithKey accepted malformed hybrid key")
	}

	// An unsigned bundle must be rejected when a hybrid key is supplied.
	unsigned := *built.Bundle
	unsigned.Signature = nil
	unsignedJSON, _ := Marshal(&unsigned)
	if _, err := VerifyBundleJSONWithKey(unsignedJSON, pubKey); err == nil {
		t.Fatal("VerifyBundleJSONWithKey accepted unsigned bundle with key supplied")
	}
}

func TestHybridKeyParsingRejectsMalformedPrivateBlocks(t *testing.T) {
	privPEM, _, err := GenerateHybridKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	blocks, err := decodePEMBlocks(privPEM)
	if err != nil {
		t.Fatal(err)
	}
	reordered := append(pem.EncodeToMemory(blocks[1]), pem.EncodeToMemory(blocks[0])...)
	shortPQ := append(pem.EncodeToMemory(blocks[0]), pem.EncodeToMemory(&pem.Block{Type: HybridPrivateKeyBlockType, Bytes: blocks[1].Bytes[:10]})...)
	wrongType := append(pem.EncodeToMemory(blocks[0]), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: blocks[1].Bytes})...)
	cases := map[string][]byte{
		"reordered":        reordered,
		"short ML-DSA key": shortPQ,
		"wrong block type": wrongType,
		"duplicated":       append(append([]byte(nil), privPEM...), pem.EncodeToMemory(blocks[0])...),
		"leading junk":     append([]byte("not pem\n"), privPEM...),
		"trailing junk":    append(append([]byte(nil), privPEM...), []byte("trailing")...),
	}
	for name, data := range cases {
		if _, err := ParseSigningKeyPEM(data); err == nil {
			t.Errorf("ParseSigningKeyPEM accepted %s", name)
		}
	}
	// The single-scheme public key parser must not accept extra blocks either.
	if _, err := ParsePublicKeyPEM(append(append([]byte(nil), privPEM...), []byte("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n")...)); err == nil {
		t.Error("ParsePublicKeyPEM accepted trailing block")
	}
	if !strings.Contains(string(privPEM), "BEGIN "+HybridPrivateKeyBlockType) {
		t.Error("hybrid private PEM missing ML-DSA-65 block header")
	}
}
