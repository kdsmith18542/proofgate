package evidence

import (
	"errors"
	"fmt"
	"regexp"

	"proofgate/internal/model"
)

var keyIDRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// VerifyBundleJSONWithKeys verifies untrusted bundle JSON against a set of
// trusted public keys and an optional list of revoked key IDs.
//
// With no keys, only schema/bundle_id checks run (same as
// [VerifyBundleJSONWithKey] with a nil key). With one key and no revocations,
// behavior and errors are identical to [VerifyBundleJSONWithKey]. With
// multiple keys, every key is validated first (a malformed key fails closed
// even if another key would verify). The returned key is the trusted key that
// verified the signature, or nil when no key was supplied.
//
// A bundle is unsigned with any key supplied -> error. If the signature block
// has key_id, that ID is checked against the revocation list and the supplied
// keys; matching keys are then verified normally (scheme and key_id checks
// still apply). If key_id is absent, supplied keys of the signature scheme are
// tried; keys whose computed key ID is revoked are skipped and never honored.
// Cross-scheme keys are never tried, and every revoked-key entry must be a
// lowercase 64-hex key ID.
func VerifyBundleJSONWithKeys(data []byte, keys []*VerificationKey, revokedKeyIDs []string) (*model.Bundle, *VerificationKey, error) {
	if len(keys) == 0 {
		if len(revokedKeyIDs) > 0 {
			return nil, nil, errors.New("evidence: revoked key IDs require at least one verification key")
		}
		b, err := VerifyBundleJSONWithKey(data, nil)
		if err != nil {
			return nil, nil, err
		}
		return b, nil, nil
	}
	for i, key := range keys {
		if key == nil {
			return nil, nil, fmt.Errorf("evidence: invalid verification key %d: key is nil", i)
		}
		if err := key.validate(); err != nil {
			return nil, nil, fmt.Errorf("evidence: invalid verification key %d: %w", i, err)
		}
	}
	if len(keys) == 1 && len(revokedKeyIDs) == 0 {
		b, err := VerifyBundleJSONWithKey(data, keys[0])
		if err != nil {
			return nil, nil, err
		}
		return b, keys[0], nil
	}
	revoked, err := normalizeRevokedKeyIDs(revokedKeyIDs)
	if err != nil {
		return nil, nil, err
	}
	b, err := VerifyBundleJSONWithKey(data, nil)
	if err != nil {
		return nil, nil, err
	}
	if b.Signature == nil {
		return nil, nil, errors.New("evidence: bundle is unsigned but a public key was supplied, so a signature is required")
	}
	sig := b.Signature
	if sig.KeyID != "" && revoked[sig.KeyID] {
		return nil, nil, fmt.Errorf("evidence: signature key_id %q is revoked", sig.KeyID)
	}

	var candidates []*VerificationKey
	if sig.KeyID != "" {
		for _, key := range keys {
			if key.KeyID() == sig.KeyID {
				candidates = append(candidates, key)
			}
		}
		if len(candidates) == 0 {
			return nil, nil, fmt.Errorf("evidence: no supplied public key matches signature key_id %q", sig.KeyID)
		}
	} else {
		for _, key := range keys {
			if key.Scheme == sig.Scheme {
				candidates = append(candidates, key)
			}
		}
		if len(candidates) == 0 {
			return nil, nil, fmt.Errorf("evidence: no supplied public key matches signature scheme %q", sig.Scheme)
		}
	}

	var lastErr error
	trusted := 0
	for _, key := range candidates {
		if revoked[key.KeyID()] {
			lastErr = fmt.Errorf("public key %s is revoked", key.KeyID())
			continue
		}
		trusted++
		if err := VerifyBundleSignature(b, key); err == nil {
			return b, key, nil
		} else {
			lastErr = err
		}
	}
	if trusted == 0 {
		return nil, nil, errors.New("evidence: all supplied public keys matching the signature are revoked")
	}
	if len(candidates) == 1 {
		return nil, nil, fmt.Errorf("evidence: signature verification failed: %w", lastErr)
	}
	return nil, nil, fmt.Errorf("evidence: signature verification failed with all %d supplied public key(s): %w", trusted, lastErr)
}

func normalizeRevokedKeyIDs(ids []string) (map[string]bool, error) {
	revoked := make(map[string]bool, len(ids))
	for i, id := range ids {
		if !keyIDRE.MatchString(id) {
			return nil, fmt.Errorf("evidence: revoked key id %d %q must be 64 lowercase hex characters", i, id)
		}
		revoked[id] = true
	}
	return revoked, nil
}
