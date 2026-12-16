package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"proofgate/internal/model"
)

// Bundle identity projection
//
// The bundle id is the lowercase hex SHA-256 of the canonical JSON of the
// bundle with exactly these members removed:
//
//   - top-level "bundle_id", "signature" and "created_at";
//   - each run's "duration_ms" and "started_at".
//
// Everything else is kept, including schema_version, generator, subject,
// claim, verdict, environment, recipe, each run's phase/index/exit_code/
// outcome/signal/log_excerpt/log_sha256, patch_check, artifacts and
// limitations. The projection is derived from the bundle's own JSON encoding,
// so omitempty behaviour (for example an absent patch_check) is exactly what
// appears in bundle.json.
//
// The excluded members are the only volatile ones: wall-clock creation time,
// per-run durations and start times do not affect the id. Two builds with the
// same recorded observations therefore get the same id even when they ran at
// different times or took different amounts of time. Any change to a recorded
// observation, log hash, excerpt, limitation, recipe or environment changes
// the id.

// bundleIdentity returns the canonical identity projection of b, or an error
// if b cannot be represented as a JSON object.
func bundleIdentity(b *model.Bundle) ([]byte, error) {
	generic, err := toGenericJSON(b)
	if err != nil {
		return nil, err
	}
	obj, ok := generic.(map[string]any)
	if !ok {
		return nil, errors.New("bundle did not encode as a JSON object")
	}
	delete(obj, "bundle_id")
	delete(obj, "signature")
	delete(obj, "created_at")
	// Runs is nil (rather than an array) only for an invalid bundle; leave
	// that representation untouched so the id is still a pure function of the
	// bundle. Seal/Validate report the structural problem separately.
	if runs, ok := obj["runs"].([]any); ok {
		for _, entry := range runs {
			if run, ok := entry.(map[string]any); ok {
				delete(run, "duration_ms")
				delete(run, "started_at")
			}
		}
	}
	return canonicalizeGeneric(obj)
}

// ComputeBundleID returns the deterministic bundle id for b: the lowercase
// hex SHA-256 of the canonical identity projection described in seal.go.
//
// It excludes only bundle_id, signature, created_at, each run's duration_ms
// and each run's started_at. ComputeBundleID performs no schema validation;
// [Seal] validates after setting the id and [VerifyBundleJSON] rejects any
// bundle whose recorded bundle_id differs from this value.
func ComputeBundleID(b *model.Bundle) (string, error) {
	if b == nil {
		return "", errors.New("evidence: cannot compute the id of a nil bundle")
	}
	identity, err := bundleIdentity(b)
	if err != nil {
		return "", fmt.Errorf("evidence: compute bundle identity: %w", err)
	}
	sum := sha256.Sum256(identity)
	return hex.EncodeToString(sum[:]), nil
}

// Seal computes and records the deterministic bundle id and checks the
// resulting bundle against the 0.1.0 schema.
//
// Any existing signature block is removed first: a signature covers the
// bundle id, so a stale signature must never survive a reseal. The bundle id
// is then computed over the signature-free bundle, assigned to BundleID, and
// the complete bundle is validated. If validation fails, Seal returns an
// error and leaves the bundle unsigned and unsealed (BundleID is cleared).
//
// Seal does not sign. Callers that want a signature call [Sign] afterwards.
func Seal(b *model.Bundle) error {
	if b == nil {
		return errors.New("evidence: cannot seal a nil bundle")
	}
	// A signature is excluded from the identity projection, but keeping a
	// stale one around would be misleading and would leave a bundle that
	// appears signed with content it no longer covers.
	b.Signature = nil
	b.BundleID = ""
	id, err := ComputeBundleID(b)
	if err != nil {
		return fmt.Errorf("evidence: seal: %w", err)
	}
	b.BundleID = id
	if err := Validate(b); err != nil {
		b.BundleID = ""
		return fmt.Errorf("evidence: cannot seal bundle: %w", err)
	}
	return nil
}

// containsLimitation reports whether limitations already contains text
// (ignoring surrounding whitespace).
func containsLimitation(limitations []string, text string) bool {
	for _, limitation := range limitations {
		if strings.TrimSpace(limitation) == strings.TrimSpace(text) {
			return true
		}
	}
	return false
}
