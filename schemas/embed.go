// Package schemas exposes the versioned JSON Schema contracts as embedded data
// so the binary can validate evidence without reading files from disk.
package schemas

import _ "embed"

// EvidenceBundleV010 is schemas/evidence-bundle.schema.json.
//
//go:embed evidence-bundle.schema.json
var EvidenceBundleV010 []byte
