package evidence

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"proofgate/internal/model"
)

// maxBundleJSONDepth bounds JSON nesting while scanning untrusted input.
// Valid evidence bundles nest at most a handful of levels; anything deeper is
// rejected before it can reach the schema validator.
const maxBundleJSONDepth = 100

// VerifyBundleJSON strictly verifies untrusted bundle JSON.
//
// Verification order:
//
//  1. Strict JSON scan: the input must be exactly one JSON value, without
//     duplicate object keys, trailing data or nesting deeper than
//     maxBundleJSONDepth.
//  2. Strict decode into model.Bundle with unknown fields disallowed and
//     trailing data rejected.
//  3. JSON Schema validation of the raw input bytes against the embedded
//     schemas.EvidenceBundleV010 schema with format assertions enabled.
//     Validating raw bytes (not a re-encoding of the decoded struct) rejects
//     non-schema spellings such as "Verdict" that Go's case-insensitive field
//     matching would otherwise accept.
//  4. Recompute [ComputeBundleID] and require it to equal the recorded
//     bundle_id. Schema validation guarantees bundle_id is 64 lowercase hex.
//  5. If pub is non-nil, require a signature block and verify it with
//     [VerifySignature] using pub. If pub is nil, the signature (if any) is
//     not checked; the bundle is only integrity-checked against its id.
//
// A nil pub therefore means "schema and bundle id only". Pass a public key to
// require a valid Ed25519 signature; an unsigned bundle is then rejected.
// A non-nil but malformed key (wrong length) is an error, not a request to
// skip signature verification. The decoded bundle is returned only when all
// requested checks pass.
//
// Unknown fields are rejected at every nesting level. Duplicate keys are
// rejected because different JSON parsers disagree about which occurrence
// wins, which would let a bundle mean one thing to a verifier and another to
// a reader.
func VerifyBundleJSON(data []byte, pub ed25519.PublicKey) (*model.Bundle, error) {
	if pub == nil {
		return VerifyBundleJSONWithKey(data, nil)
	}
	return VerifyBundleJSONWithKey(data, &VerificationKey{Scheme: model.SignatureEd25519, Ed25519: pub})
}

// VerifyBundleJSONWithKey is the scheme-generic form of [VerifyBundleJSON].
//
// If key is nil, only schema, bundle id and strict JSON checks are performed
// (any signature is reported as present but unverified by callers). If key is
// non-nil, it must be a valid verification key for its declared scheme, the
// bundle must be signed with that same scheme, and [VerifyBundleSignature]
// must succeed. A malformed key or a scheme mismatch is an error, never a
// reason to skip signature verification. For the hybrid scheme both the
// Ed25519 and ML-DSA-65 components must verify.
func VerifyBundleJSONWithKey(data []byte, key *VerificationKey) (*model.Bundle, error) {
	if key != nil {
		if err := key.validate(); err != nil {
			return nil, err
		}
	}
	if err := scanJSON(data); err != nil {
		return nil, fmt.Errorf("evidence: rejecting bundle JSON: %w", err)
	}
	b, err := decodeBundleStrict(data)
	if err != nil {
		return nil, err
	}
	// Validate the bytes as received. This also covers format assertions
	// (date-time, uri) and additionalProperties=false on the raw input.
	if err := validateRaw(data); err != nil {
		return nil, err
	}
	id, err := ComputeBundleID(b)
	if err != nil {
		return nil, fmt.Errorf("evidence: compute bundle id: %w", err)
	}
	if b.BundleID != id {
		return nil, fmt.Errorf("evidence: bundle_id does not match the bundle content: recorded %q, computed %q", b.BundleID, id)
	}
	if key != nil {
		if b.Signature == nil {
			return nil, errors.New("evidence: bundle is unsigned but a public key was supplied, so a signature is required")
		}
		if err := VerifyBundleSignature(b, key); err != nil {
			return nil, fmt.Errorf("evidence: signature verification failed: %w", err)
		}
	}
	return b, nil
}

// scanJSON walks data with json.Decoder tokens and rejects duplicate keys in
// any object, excessive nesting and trailing content after the single
// top-level value. Decoder.Token validates JSON syntax as it goes.
func scanJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := scanJSONValue(dec, 0); err != nil {
		return err
	}
	if tok, err := dec.Token(); err != io.EOF {
		if err != nil {
			return fmt.Errorf("trailing data after JSON value: %w", err)
		}
		return fmt.Errorf("trailing data after JSON value (unexpected token %v)", tok)
	}
	return nil
}

// scanJSONValue consumes one JSON value from dec, checking object keys for
// duplicates and bounding nesting depth.
func scanJSONValue(dec *json.Decoder, depth int) error {
	if depth > maxBundleJSONDepth {
		return fmt.Errorf("JSON nesting is deeper than the allowed %d levels", maxBundleJSONDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil // scalar (string, number, bool or nil)
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			keyToken, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return fmt.Errorf("object key is not a string: %v", keyToken)
			}
			if _, duplicate := seen[key]; duplicate {
				return fmt.Errorf("duplicate object key %q", key)
			}
			seen[key] = struct{}{}
			if err := scanJSONValue(dec, depth+1); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil {
			return err
		}
		if end != json.Delim('}') {
			return fmt.Errorf("unexpected token %v closing object", end)
		}
	case '[':
		for dec.More() {
			if err := scanJSONValue(dec, depth+1); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil {
			return err
		}
		if end != json.Delim(']') {
			return fmt.Errorf("unexpected token %v closing array", end)
		}
	default:
		return fmt.Errorf("unexpected delimiter %q", delim)
	}
	return nil
}

// decodeBundleStrict decodes data into a Bundle, rejecting unknown fields at
// any depth and any trailing data. The input must already have passed
// scanJSON.
func decodeBundleStrict(data []byte) (*model.Bundle, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var b model.Bundle
	if err := dec.Decode(&b); err != nil {
		return nil, fmt.Errorf("evidence: strict decode of bundle JSON failed: %w", err)
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, errors.New("evidence: trailing data after bundle JSON")
		}
		return nil, fmt.Errorf("evidence: trailing data after bundle JSON: %w", err)
	}
	return &b, nil
}
