package ingest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"gopkg.in/yaml.v3"

	"proofgate/internal/recipe"
)

// reportDoc is the strict metadata schema shared by normalized JSON reports
// and by the ```proofgate block embedded in Markdown, issue bodies and
// advisory descriptions. Pointer fields distinguish an omitted value (nil)
// from an explicit empty or zero value. Unknown fields and duplicate keys are
// rejected during decoding.
type reportDoc struct {
	ReportVersion *int          `json:"report_version" yaml:"report_version"`
	Claim         *claimDoc     `json:"claim" yaml:"claim"`
	Subject       *subjectDoc   `json:"subject" yaml:"subject"`
	Recipe        *recipe.Input `json:"recipe" yaml:"recipe"`
}

// claimDoc is the report-side claim. Source and ReportURL are optional here;
// the adapter supplies a fallback for them (manual, a GitHub payload, ...).
type claimDoc struct {
	Summary   *string `json:"summary" yaml:"summary"`
	Source    *string `json:"source" yaml:"source"`
	ReportURL *string `json:"report_url" yaml:"report_url"`
}

// subjectDoc is the report-side subject. BaseImage is an optional
// digest-pinned image reference; the evidence bundle records its digest.
type subjectDoc struct {
	Repo       *string `json:"repo" yaml:"repo"`
	BaseCommit *string `json:"base_commit" yaml:"base_commit"`
	HeadCommit *string `json:"head_commit" yaml:"head_commit"`
	BaseImage  *string `json:"base_image" yaml:"base_image"`
}

// decodeMetadataBlock decodes the contents of one ```proofgate fenced block.
//
// A block whose first non-space character is "{" must be a single valid JSON
// object; anything else is decoded as YAML. Both are strict: unknown fields
// and duplicate keys are errors, and only one document/value is accepted.
func decodeMetadataBlock(content string) (reportDoc, error) {
	trimmed := strings.TrimSpace(content)
	if trimmed == "" {
		return reportDoc{}, errors.New("metadata block is empty")
	}
	if strings.HasPrefix(trimmed, "{") {
		if err := checkJSONDuplicates([]byte(content)); err != nil {
			return reportDoc{}, fmt.Errorf("malformed JSON: %w", err)
		}
		var doc reportDoc
		if err := decodeJSONStrict([]byte(content), &doc, true); err != nil {
			return reportDoc{}, fmt.Errorf("malformed JSON: %w", err)
		}
		return doc, nil
	}
	return decodeYAMLMetadata([]byte(content))
}

// decodeYAMLMetadata decodes exactly one YAML document into a reportDoc.
// yaml.v3 rejects duplicate mapping keys, and KnownFields rejects unknown
// fields at every level of the document.
func decodeYAMLMetadata(data []byte) (reportDoc, error) {
	var doc reportDoc
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return reportDoc{}, errors.New("metadata block is empty")
		}
		return reportDoc{}, fmt.Errorf("malformed YAML: %w", err)
	}
	var extra yaml.Node
	switch err := dec.Decode(&extra); {
	case err == nil:
		return reportDoc{}, errors.New("metadata block must contain a single YAML document")
	case !errors.Is(err, io.EOF):
		return reportDoc{}, fmt.Errorf("malformed YAML: %w", err)
	}
	return doc, nil
}

// decodeJSONStrict decodes exactly one JSON value into v. When rejectUnknown
// is true, fields that do not map to v's struct fields are rejected.
// Duplicate object keys are checked separately by checkJSONDuplicates.
func decodeJSONStrict(data []byte, v any, rejectUnknown bool) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if rejectUnknown {
		dec.DisallowUnknownFields()
	}
	if err := dec.Decode(v); err != nil {
		return err
	}
	return ensureJSONEOF(dec)
}

// ensureJSONEOF reports whether anything other than whitespace follows the
// first JSON value in dec.
func ensureJSONEOF(dec *json.Decoder) error {
	var extra json.RawMessage
	err := dec.Decode(&extra)
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err != nil {
		return err
	}
	return errors.New("unexpected data after the JSON value")
}

// checkJSONDuplicates validates the JSON syntax of data and rejects duplicate
// object keys at any depth. encoding/json otherwise lets the last duplicate
// win, which makes a report ambiguous; refusing it keeps parsing strict.
func checkJSONDuplicates(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := walkJSONValue(dec, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("unexpected data after the JSON value")
		}
		return err
	}
	return nil
}

// maxReportJSONDepth bounds JSON nesting while scanning untrusted report
// input. Reports only need a handful of levels; a pathological deeply nested
// value must not be able to exhaust the parser's stack.
const maxReportJSONDepth = 100

// walkJSONValue consumes one complete JSON value from dec, verifying that no
// object contains the same key twice.
func walkJSONValue(dec *json.Decoder, depth int) error {
	if depth > maxReportJSONDepth {
		return fmt.Errorf("JSON nesting is deeper than the allowed %d levels", maxReportJSONDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		// A scalar (string, number, bool or null; null is a nil token).
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyTok.(string)
			if !ok {
				return errors.New("JSON object key is not a string")
			}
			if _, duplicate := seen[key]; duplicate {
				return fmt.Errorf("duplicate JSON object key %q", key)
			}
			seen[key] = struct{}{}
			if err := walkJSONValue(dec, depth+1); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil {
			return err
		}
		if end != json.Delim('}') {
			return errors.New("malformed JSON object")
		}
		return nil
	case '[':
		for dec.More() {
			if err := walkJSONValue(dec, depth+1); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil {
			return err
		}
		if end != json.Delim(']') {
			return errors.New("malformed JSON array")
		}
		return nil
	default:
		return fmt.Errorf("unexpected JSON delimiter %q", delim)
	}
}
