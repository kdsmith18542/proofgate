package evidence

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"proofgate/internal/model"
)

// Marshal renders b as pretty JSON: two-space indentation, deterministic
// struct field order (the order of model.Bundle), HTML escaping disabled and
// a trailing newline.
//
// Marshal does not validate the bundle; use [Validate], [Seal] or
// [Built.Write] for that. The output is not canonical JSON (it is indented),
// but decoding it and re-computing [ComputeBundleID] yields the same id as the
// original struct, and [VerifyBundleJSON] accepts it.
func Marshal(b *model.Bundle) ([]byte, error) {
	if b == nil {
		return nil, errors.New("evidence: cannot marshal a nil bundle")
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(b); err != nil {
		return nil, fmt.Errorf("evidence: marshal bundle: %w", err)
	}
	// Encoder.Encode terminates the value with a newline, which is exactly the
	// trailing newline Marshal promises.
	return buf.Bytes(), nil
}
