package evidence

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

	"proofgate/internal/model"
)

// Key formats
//
// Ed25519 private keys are PKCS#8 ("PRIVATE KEY") PEM; Ed25519 public keys
// are PKIX ("PUBLIC KEY") PEM.
//
// A hybrid Ed25519 + ML-DSA-65 key file contains exactly two PEM blocks:
//
//   - private: a PKCS#8 "PRIVATE KEY" block for the Ed25519 key, followed by
//     an "ML-DSA-65 PRIVATE KEY" block holding the raw packed ML-DSA-65
//     private key (FIPS 204 encoding, 4032 bytes);
//   - public: a PKIX "PUBLIC KEY" block for the Ed25519 key, followed by an
//     "ML-DSA-65 PUBLIC KEY" block holding the raw packed ML-DSA-65 public
//     key (1952 bytes).
//
// The ML-DSA-65 blocks are ProofGate-specific raw-key containers, not
// standard PKCS#8/PKIX structures. Order is fixed. Error messages describe
// the PEM or key type but never include key bytes.

const (
	// HybridPrivateKeyBlockType is the PEM block type of the raw ML-DSA-65
	// private key inside a hybrid key file.
	HybridPrivateKeyBlockType = "ML-DSA-65 PRIVATE KEY"
	// HybridPublicKeyBlockType is the PEM block type of the raw ML-DSA-65
	// public key inside a hybrid key file.
	HybridPublicKeyBlockType = "ML-DSA-65 PUBLIC KEY"
)

// SigningKey is a parsed private key for a supported signature scheme.
//
// Scheme is either [model.SignatureEd25519] (only Ed25519 is populated) or
// [model.SignatureHybridEd25519MLDSA65] (both Ed25519 and MLDSA65 are
// populated).
type SigningKey struct {
	Scheme  string
	Ed25519 ed25519.PrivateKey
	MLDSA65 *mldsa65.PrivateKey
}

// VerificationKey is a parsed public key for a supported signature scheme.
//
// Scheme is either [model.SignatureEd25519] (only Ed25519 is populated) or
// [model.SignatureHybridEd25519MLDSA65] (both Ed25519 and MLDSA65 are
// populated).
type VerificationKey struct {
	Scheme  string
	Ed25519 ed25519.PublicKey
	MLDSA65 *mldsa65.PublicKey
}

// Public derives and returns the verification key for k.
func (k *SigningKey) Public() (*VerificationKey, error) {
	if k == nil {
		return nil, errors.New("evidence: nil signing key")
	}
	switch k.Scheme {
	case model.SignatureEd25519:
		if len(k.Ed25519) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("evidence: invalid Ed25519 private key length %d (want %d bytes)", len(k.Ed25519), ed25519.PrivateKeySize)
		}
		if k.MLDSA65 != nil {
			return nil, errors.New("evidence: Ed25519 signing key unexpectedly carries an ML-DSA-65 key")
		}
		public, ok := k.Ed25519.Public().(ed25519.PublicKey)
		if !ok || len(public) != ed25519.PublicKeySize {
			return nil, errors.New("evidence: Ed25519 private key does not carry an Ed25519 public key")
		}
		return &VerificationKey{Scheme: model.SignatureEd25519, Ed25519: public}, nil
	case model.SignatureHybridEd25519MLDSA65:
		if len(k.Ed25519) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("evidence: invalid Ed25519 private key length %d (want %d bytes)", len(k.Ed25519), ed25519.PrivateKeySize)
		}
		if k.MLDSA65 == nil {
			return nil, errors.New("evidence: hybrid signing key is missing its ML-DSA-65 private key")
		}
		edPublic, ok := k.Ed25519.Public().(ed25519.PublicKey)
		if !ok || len(edPublic) != ed25519.PublicKeySize {
			return nil, errors.New("evidence: Ed25519 private key does not carry an Ed25519 public key")
		}
		pqPublic, ok := k.MLDSA65.Public().(*mldsa65.PublicKey)
		if !ok || pqPublic == nil {
			return nil, errors.New("evidence: ML-DSA-65 private key does not carry an ML-DSA-65 public key")
		}
		return &VerificationKey{Scheme: model.SignatureHybridEd25519MLDSA65, Ed25519: edPublic, MLDSA65: pqPublic}, nil
	default:
		return nil, fmt.Errorf("evidence: unsupported signing key scheme %q", k.Scheme)
	}
}

// validate checks that k is a well-formed key for its declared scheme.
func (k *VerificationKey) validate() error {
	if k == nil {
		return errors.New("evidence: nil verification key")
	}
	switch k.Scheme {
	case model.SignatureEd25519:
		if len(k.Ed25519) != ed25519.PublicKeySize {
			return fmt.Errorf("evidence: invalid Ed25519 public key length %d (want %d bytes)", len(k.Ed25519), ed25519.PublicKeySize)
		}
		if k.MLDSA65 != nil {
			return errors.New("evidence: Ed25519 verification key unexpectedly carries an ML-DSA-65 key")
		}
		return nil
	case model.SignatureHybridEd25519MLDSA65:
		if len(k.Ed25519) != ed25519.PublicKeySize {
			return fmt.Errorf("evidence: invalid Ed25519 public key length %d (want %d bytes)", len(k.Ed25519), ed25519.PublicKeySize)
		}
		if k.MLDSA65 == nil {
			return errors.New("evidence: hybrid verification key is missing its ML-DSA-65 public key")
		}
		return nil
	default:
		return fmt.Errorf("evidence: unsupported verification key scheme %q", k.Scheme)
	}
}

// KeyID returns the lowercase hex key identifier for k, or "" when k is not a
// valid verification key.
//
// For scheme "ed25519" this is [PublicKeyID] (SHA-256 of the raw 32-byte
// Ed25519 public key). For "ed25519+ml-dsa-65" it is SHA-256 of the
// domain-separated concatenation
//
//	"proofgate:key-id:ed25519+ml-dsa-65:v1:" || ed25519_pub || mldsa65_pub
//
// using the raw packed public keys (32 + 1952 bytes). The domain prefix keeps
// hybrid key ids distinct from Ed25519 key ids and from any other use of
// SHA-256 in ProofGate.
func (k *VerificationKey) KeyID() string {
	if k == nil {
		return ""
	}
	switch k.Scheme {
	case model.SignatureEd25519:
		if k.MLDSA65 != nil {
			return ""
		}
		return PublicKeyID(k.Ed25519)
	case model.SignatureHybridEd25519MLDSA65:
		if len(k.Ed25519) != ed25519.PublicKeySize || k.MLDSA65 == nil {
			return ""
		}
		return HybridPublicKeyID(k.Ed25519, k.MLDSA65)
	default:
		return ""
	}
}

// PublicKeyID returns the lowercase hex SHA-256 digest of the raw 32-byte
// Ed25519 public key, which is the key id recorded in signature.key_id.
// It returns "" for a key that is not exactly 32 bytes, so a malformed
// key can never produce a key id that matches.
func PublicKeyID(pub ed25519.PublicKey) string {
	if len(pub) != ed25519.PublicKeySize {
		return ""
	}
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

// HybridPublicKeyID returns the lowercase hex SHA-256 key id for a hybrid
// Ed25519 + ML-DSA-65 public key, using the domain-separated encoding
// described on [VerificationKey.KeyID]. It returns "" for malformed keys.
func HybridPublicKeyID(edPub ed25519.PublicKey, pqPub *mldsa65.PublicKey) string {
	if len(edPub) != ed25519.PublicKeySize || pqPub == nil {
		return ""
	}
	h := sha256.New()
	h.Write([]byte(hybridKeyIDDomain))
	h.Write(edPub)
	h.Write(pqPub.Bytes())
	return hex.EncodeToString(h.Sum(nil))
}

// GenerateKeyPair creates a new Ed25519 key pair and returns it as PEM:
//
//   - privatePEM: PKCS#8 "PRIVATE KEY" block containing the 64-byte Ed25519
//     private key;
//   - publicPEM: PKIX "PUBLIC KEY" block containing the 32-byte public key.
//
// The private key is returned in the clear and should be stored with
// restrictive permissions (the CLI's keygen uses 0600) and never committed.
// The output is compatible with [ParsePrivateKeyPEM], [ParsePublicKeyPEM] and
// [ParseSigningKeyPEM]/[ParseVerificationKeyPEM].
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

// GenerateHybridKeyPair creates a new hybrid Ed25519 + ML-DSA-65 key pair and
// returns the ProofGate composite PEM files described in the package key
// format comment. The private key is returned in the clear and should be
// stored with restrictive permissions and never committed.
func GenerateHybridKeyPair() (privatePEM, publicPEM []byte, err error) {
	edPublic, edPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("evidence: generate Ed25519 key pair: %w", err)
	}
	pqPublic, pqPrivate, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("evidence: generate ML-DSA-65 key pair: %w", err)
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(edPrivate)
	if err != nil {
		return nil, nil, fmt.Errorf("evidence: marshal Ed25519 private key as PKCS#8: %w", err)
	}
	publicDER, err := x509.MarshalPKIXPublicKey(edPublic)
	if err != nil {
		return nil, nil, fmt.Errorf("evidence: marshal Ed25519 public key as PKIX: %w", err)
	}
	var privateBuf, publicBuf bytes.Buffer
	if err := pem.Encode(&privateBuf, &pem.Block{Type: "PRIVATE KEY", Bytes: privateDER}); err != nil {
		return nil, nil, fmt.Errorf("evidence: encode Ed25519 private key PEM: %w", err)
	}
	if err := pem.Encode(&privateBuf, &pem.Block{Type: HybridPrivateKeyBlockType, Bytes: pqPrivate.Bytes()}); err != nil {
		return nil, nil, fmt.Errorf("evidence: encode ML-DSA-65 private key PEM: %w", err)
	}
	if err := pem.Encode(&publicBuf, &pem.Block{Type: "PUBLIC KEY", Bytes: publicDER}); err != nil {
		return nil, nil, fmt.Errorf("evidence: encode Ed25519 public key PEM: %w", err)
	}
	if err := pem.Encode(&publicBuf, &pem.Block{Type: HybridPublicKeyBlockType, Bytes: pqPublic.Bytes()}); err != nil {
		return nil, nil, fmt.Errorf("evidence: encode ML-DSA-65 public key PEM: %w", err)
	}
	return privateBuf.Bytes(), publicBuf.Bytes(), nil
}

// decodeSinglePEM decodes exactly one PEM block, allowing whitespace around
// it but refusing other data before or after it. pem.Decode on its own skips
// arbitrary leading bytes, which would make the parsers accept malformed
// files, so this helper is deliberately stricter.
func decodeSinglePEM(data []byte) (*pem.Block, error) {
	blocks, err := decodePEMBlocks(data)
	if err != nil {
		return nil, err
	}
	if len(blocks) != 1 {
		return nil, fmt.Errorf("got %d PEM blocks, want exactly 1", len(blocks))
	}
	return blocks[0], nil
}

// decodePEMBlocks decodes one or more PEM blocks and rejects data before,
// between or after blocks. Every block must start with a well-formed
// "-----BEGIN <type>-----" line matching the block pem.Decode returned, so a
// malformed first marker cannot be skipped in favour of a later block.
func decodePEMBlocks(data []byte) ([]*pem.Block, error) {
	rest := bytes.TrimSpace(data)
	if len(rest) == 0 {
		return nil, errors.New("PEM data is empty")
	}
	var blocks []*pem.Block
	for len(rest) > 0 {
		if !bytes.HasPrefix(rest, []byte("-----BEGIN ")) {
			if len(blocks) == 0 {
				return nil, errors.New("PEM data does not start with a \"-----BEGIN \" marker")
			}
			return nil, errors.New("unexpected data after the first PEM block")
		}
		block, remainder := pem.Decode(rest)
		if block == nil {
			return nil, errors.New("PEM data is malformed or has no complete block")
		}
		lineEnd := bytes.IndexByte(rest, '\n')
		if lineEnd < 0 {
			lineEnd = len(rest)
		}
		firstLine := strings.TrimRight(string(rest[:lineEnd]), "\r")
		if want := "-----BEGIN " + block.Type + "-----"; firstLine != want {
			return nil, fmt.Errorf("malformed PEM start line (got %q, want %q)", firstLine, want)
		}
		blocks = append(blocks, block)
		rest = bytes.TrimSpace(remainder)
	}
	return blocks, nil
}

func parseEd25519PrivateBlock(block *pem.Block) (ed25519.PrivateKey, error) {
	if block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("got PEM block type %q, want PKCS#8 \"PRIVATE KEY\"", block.Type)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse PKCS#8 private key: %w", err)
	}
	private, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("PKCS#8 private key is %T, want Ed25519", parsed)
	}
	if len(private) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("Ed25519 private key has length %d, want %d", len(private), ed25519.PrivateKeySize)
	}
	return private, nil
}

func parseEd25519PublicBlock(block *pem.Block) (ed25519.PublicKey, error) {
	if block.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf("got PEM block type %q, want PKIX \"PUBLIC KEY\"", block.Type)
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse PKIX public key: %w", err)
	}
	public, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("PKIX public key is %T, want Ed25519", parsed)
	}
	if len(public) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("Ed25519 public key has length %d, want %d", len(public), ed25519.PublicKeySize)
	}
	return public, nil
}

func parseMLDSA65PrivateBlock(block *pem.Block) (*mldsa65.PrivateKey, error) {
	if block.Type != HybridPrivateKeyBlockType {
		return nil, fmt.Errorf("got PEM block type %q, want %q", block.Type, HybridPrivateKeyBlockType)
	}
	if len(block.Bytes) != mldsa65.PrivateKeySize {
		return nil, fmt.Errorf("ML-DSA-65 private key has length %d, want %d", len(block.Bytes), mldsa65.PrivateKeySize)
	}
	private := new(mldsa65.PrivateKey)
	if err := private.UnmarshalBinary(block.Bytes); err != nil {
		return nil, fmt.Errorf("parse ML-DSA-65 private key: %w", err)
	}
	return private, nil
}

func parseMLDSA65PublicBlock(block *pem.Block) (*mldsa65.PublicKey, error) {
	if block.Type != HybridPublicKeyBlockType {
		return nil, fmt.Errorf("got PEM block type %q, want %q", block.Type, HybridPublicKeyBlockType)
	}
	if len(block.Bytes) != mldsa65.PublicKeySize {
		return nil, fmt.Errorf("ML-DSA-65 public key has length %d, want %d", len(block.Bytes), mldsa65.PublicKeySize)
	}
	public := new(mldsa65.PublicKey)
	if err := public.UnmarshalBinary(block.Bytes); err != nil {
		return nil, fmt.Errorf("parse ML-DSA-65 public key: %w", err)
	}
	return public, nil
}

// ParsePrivateKeyPEM parses a PKCS#8 PEM "PRIVATE KEY" block as an Ed25519
// private key. It rejects other PEM block types (including public keys and
// legacy "ED25519 PRIVATE KEY" or encrypted blocks), hybrid key files, keys of
// other algorithms, malformed wrappers and trailing data.
func ParsePrivateKeyPEM(data []byte) (ed25519.PrivateKey, error) {
	block, err := decodeSinglePEM(data)
	if err != nil {
		return nil, fmt.Errorf("evidence: parse private key PEM: %w", err)
	}
	private, err := parseEd25519PrivateBlock(block)
	if err != nil {
		return nil, fmt.Errorf("evidence: parse private key PEM: %w", err)
	}
	return private, nil
}

// ParsePublicKeyPEM parses a PKIX PEM "PUBLIC KEY" block as an Ed25519 public
// key. It rejects other PEM block types (including private keys), hybrid key
// files, keys of other algorithms, malformed wrappers and trailing data.
func ParsePublicKeyPEM(data []byte) (ed25519.PublicKey, error) {
	block, err := decodeSinglePEM(data)
	if err != nil {
		return nil, fmt.Errorf("evidence: parse public key PEM: %w", err)
	}
	public, err := parseEd25519PublicBlock(block)
	if err != nil {
		return nil, fmt.Errorf("evidence: parse public key PEM: %w", err)
	}
	return public, nil
}

// ParseSigningKeyPEM parses either a single-block Ed25519 PKCS#8 private key
// PEM (scheme "ed25519") or a two-block ProofGate hybrid private key PEM
// (scheme "ed25519+ml-dsa-65"). Anything else, including public keys,
// reordered or duplicated blocks and trailing data, is rejected.
func ParseSigningKeyPEM(data []byte) (*SigningKey, error) {
	blocks, err := decodePEMBlocks(data)
	if err != nil {
		return nil, fmt.Errorf("evidence: parse private key PEM: %w", err)
	}
	switch len(blocks) {
	case 1:
		private, err := parseEd25519PrivateBlock(blocks[0])
		if err != nil {
			return nil, fmt.Errorf("evidence: parse private key PEM: %w", err)
		}
		return &SigningKey{Scheme: model.SignatureEd25519, Ed25519: private}, nil
	case 2:
		if blocks[0].Type != "PRIVATE KEY" {
			return nil, fmt.Errorf("evidence: parse private key PEM: first block is %q, want PKCS#8 \"PRIVATE KEY\" followed by %q", blocks[0].Type, HybridPrivateKeyBlockType)
		}
		edPrivate, err := parseEd25519PrivateBlock(blocks[0])
		if err != nil {
			return nil, fmt.Errorf("evidence: parse private key PEM: %w", err)
		}
		pqPrivate, err := parseMLDSA65PrivateBlock(blocks[1])
		if err != nil {
			return nil, fmt.Errorf("evidence: parse private key PEM: %w", err)
		}
		return &SigningKey{Scheme: model.SignatureHybridEd25519MLDSA65, Ed25519: edPrivate, MLDSA65: pqPrivate}, nil
	default:
		return nil, fmt.Errorf("evidence: parse private key PEM: got %d PEM blocks, want 1 (Ed25519) or 2 (hybrid Ed25519 + ML-DSA-65)", len(blocks))
	}
}

// ParseVerificationKeyPEM parses either a single-block Ed25519 PKIX public key
// PEM (scheme "ed25519") or a two-block ProofGate hybrid public key PEM
// (scheme "ed25519+ml-dsa-65"). Anything else, including private keys,
// reordered or duplicated blocks and trailing data, is rejected.
func ParseVerificationKeyPEM(data []byte) (*VerificationKey, error) {
	blocks, err := decodePEMBlocks(data)
	if err != nil {
		return nil, fmt.Errorf("evidence: parse public key PEM: %w", err)
	}
	switch len(blocks) {
	case 1:
		public, err := parseEd25519PublicBlock(blocks[0])
		if err != nil {
			return nil, fmt.Errorf("evidence: parse public key PEM: %w", err)
		}
		return &VerificationKey{Scheme: model.SignatureEd25519, Ed25519: public}, nil
	case 2:
		if blocks[0].Type != "PUBLIC KEY" {
			return nil, fmt.Errorf("evidence: parse public key PEM: first block is %q, want PKIX \"PUBLIC KEY\" followed by %q", blocks[0].Type, HybridPublicKeyBlockType)
		}
		edPublic, err := parseEd25519PublicBlock(blocks[0])
		if err != nil {
			return nil, fmt.Errorf("evidence: parse public key PEM: %w", err)
		}
		pqPublic, err := parseMLDSA65PublicBlock(blocks[1])
		if err != nil {
			return nil, fmt.Errorf("evidence: parse public key PEM: %w", err)
		}
		return &VerificationKey{Scheme: model.SignatureHybridEd25519MLDSA65, Ed25519: edPublic, MLDSA65: pqPublic}, nil
	default:
		return nil, fmt.Errorf("evidence: parse public key PEM: got %d PEM blocks, want 1 (Ed25519) or 2 (hybrid Ed25519 + ML-DSA-65)", len(blocks))
	}
}
