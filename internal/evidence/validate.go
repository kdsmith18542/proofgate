package evidence

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v5"

	"proofgate/internal/model"
	"proofgate/schemas"
)

// schemaURL is the $id declared by schemas/evidence-bundle.schema.json.
const schemaURL = "urn:proofgate:schema:evidence-bundle:0.1.0"

var (
	bundleSchemaOnce sync.Once
	bundleSchema     *jsonschema.Schema
	bundleSchemaErr  error
)

// evidenceSchema compiles the embedded 0.1.0 evidence-bundle schema once.
// AssertFormat is enabled so that "format": "date-time" and "format": "uri"
// are checked; additionalProperties:false is enforced by the schema itself.
func evidenceSchema() (*jsonschema.Schema, error) {
	bundleSchemaOnce.Do(func() {
		compiler := jsonschema.NewCompiler()
		compiler.AssertFormat = true
		if err := compiler.AddResource(schemaURL, bytes.NewReader(schemas.EvidenceBundleV010)); err != nil {
			bundleSchemaErr = fmt.Errorf("evidence: load embedded evidence-bundle schema: %w", err)
			return
		}
		schema, err := compiler.Compile(schemaURL)
		if err != nil {
			bundleSchemaErr = fmt.Errorf("evidence: compile embedded evidence-bundle schema: %w", err)
			return
		}
		bundleSchema = schema
	})
	return bundleSchema, bundleSchemaErr
}

// Validate checks b against the embedded evidence-bundle 0.1.0 JSON Schema.
//
// Validate is schema validation only. It checks required members, types,
// enums, patterns, minimums, additionalProperties=false and the date-time and
// uri formats. It does NOT check that b.BundleID equals
// [ComputeBundleID] and it does NOT verify b.Signature; use
// [VerifyBundleJSON] for untrusted bundle bytes (which enforces both) or
// [VerifySignature] for a signature check. Validate marshals b and validates
// the resulting JSON with numbers preserved, so large integers are not
// rounded through float64.
func Validate(b *model.Bundle) error {
	if b == nil {
		return errors.New("evidence: cannot validate a nil bundle")
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return fmt.Errorf("evidence: marshal bundle for validation: %w", err)
	}
	return validateRaw(raw)
}

// validateRaw checks raw JSON bytes against the embedded schema. It is used
// directly by VerifyBundleJSON so the bytes that arrived over the wire are
// validated, rather than a re-encoding of a possibly normalised struct.
func validateRaw(raw []byte) error {
	schema, err := evidenceSchema()
	if err != nil {
		return err
	}
	value, err := decodeGenericJSON(raw)
	if err != nil {
		return fmt.Errorf("evidence: bundle is not valid JSON: %w", err)
	}
	if err := schema.Validate(value); err != nil {
		return fmt.Errorf("evidence: bundle does not conform to evidence-bundle schema %s: %w", model.SchemaVersion, err)
	}
	return nil
}
