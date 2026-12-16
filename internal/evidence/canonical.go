package evidence

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
)

// Canonicalization
//
// canonicalize converts any JSON-marshalable Go value (typically a
// *model.Bundle) into RFC 8785-style canonical JSON:
//
//   - object members are sorted by key (UTF-8 byte order; all bundle keys are
//     ASCII, where this matches RFC 8785's UTF-16 code-unit order);
//   - no insignificant whitespace, ':' and ',' separators are bare;
//   - strings use Go's JSON string escaping with HTML escaping disabled, so
//     '<', '>' and '&' are literal and do not depend on whether a bundle was
//     decoded from JSON or taken straight from the Go structs;
//   - numbers are carried as json.Number and emitted from their original
//     token, never converted through float64. The evidence schema contains
//     only integers, so this preserves them exactly (including int64 values
//     above 2^53).
//
// The canonical form is used for both the bundle id identity projection and
// the signing payload. Both are computed by taking the generic JSON value of
// the bundle (via encoding/json, so struct tags, omitempty and field order are
// exactly those of Marshal), removing the documented members, and encoding
// the result with writeCanonical. Sign and verify therefore agree before and
// after a JSON round trip: the round trip reconstructs the same generic value.
//
// Note: Go's encoding/json always escapes U+2028 and U+2029 even with
// SetEscapeHTML(false). This is stable across sign/verify and decodes to the
// same characters; it is the one known difference from strict RFC 8785.

// toGenericJSON converts v to the generic JSON data model used by encoding/json:
// map[string]any, []any, string, bool, nil and json.Number. Structs, pointers
// and slices are first marshalled so that their JSON tags govern the result.
func toGenericJSON(v any) (any, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("marshal to JSON: %w", err)
	}
	return decodeGenericJSON(raw)
}

// decodeGenericJSON decodes exactly one JSON value with numbers preserved as
// json.Number. It does not apply the strictness rules used for untrusted
// bundles; VerifyBundleJSON scans and decodes untrusted input itself.
func decodeGenericJSON(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	// The decoder is fed only output of json.Marshal, so there can be no
	// trailing data; still check so the helper is safe to reuse.
	var extra json.RawMessage
	if err := dec.Decode(&extra); err == nil {
		return nil, errors.New("unexpected trailing JSON value")
	}
	return v, nil
}

// canonicalize returns the canonical JSON encoding of v.
func canonicalize(v any) ([]byte, error) {
	generic, err := toGenericJSON(v)
	if err != nil {
		return nil, err
	}
	return canonicalizeGeneric(generic)
}

// canonicalizeGeneric returns the canonical JSON encoding of a value already
// in the generic JSON data model (json.Number for numbers).
func canonicalizeGeneric(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := writeCanonical(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// writeCanonical appends the canonical JSON encoding of a generic JSON value
// to buf. Object keys are sorted; there is no whitespace between tokens.
func writeCanonical(buf *bytes.Buffer, v any) error {
	switch t := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if t {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case string:
		writeCanonicalString(buf, t)
	case json.Number:
		if err := checkNumber(t); err != nil {
			return err
		}
		buf.WriteString(string(t))
	case []any:
		buf.WriteByte('[')
		for i, item := range t {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys) // lexicographic UTF-8 byte order
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeCanonicalString(buf, k)
			buf.WriteByte(':')
			if err := writeCanonical(buf, t[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("cannot canonicalize value of type %T", v)
	}
	return nil
}

// writeCanonicalString appends s as a JSON string with HTML escaping disabled.
// encoding/json cannot fail while encoding a string.
func writeCanonicalString(buf *bytes.Buffer, s string) {
	var tmp bytes.Buffer
	enc := json.NewEncoder(&tmp)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s) // always nil for a string; Encode appends a newline
	b := tmp.Bytes()
	buf.Write(b[:len(b)-1])
}

// checkNumber rejects json.Number values that are not a single JSON number
// token. Values produced by decoding with UseNumber always pass.
func checkNumber(n json.Number) error {
	s := string(n)
	if s == "" || !(s[0] == '-' || (s[0] >= '0' && s[0] <= '9')) || !json.Valid([]byte(s)) {
		return fmt.Errorf("invalid JSON number token %q", s)
	}
	return nil
}
