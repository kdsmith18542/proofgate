package ingest_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"proofgate/internal/ingest"
)

// Shared values for the synthetic report fixtures under examples/reports.
const (
	fixtureSummary  = "Unauthenticated request to /v1/orders/coupon causes a panic when a coupon code contains an oversized multibyte value."
	fixtureRepo     = "example.invalid/example/checkout-api"
	fixtureBase     = "4f3c2b1a9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a"
	fixtureHead     = "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b"
	fixtureImage    = "ghcr.io/example/checkout-api@sha256:246002ea8ce703c3ff5761e64b4483c5cf4b2a012e300dfef7576b01165cbaa6"
	fixtureDigest   = "sha256:246002ea8ce703c3ff5761e64b4483c5cf4b2a012e300dfef7576b01165cbaa6"
	fixtureImageRep = "ghcr.io/example/checkout-api"
	fixtureURL      = "https://example.invalid/example/checkout-api/security/advisories/GHSA-example-0001"
	fixtureSource   = "github_advisory"
)

func intPtr(v int) *int { return &v }

// writeReportFile writes content to a new file in a temporary directory. The
// file name deliberately has no extension: ingest must detect the format from
// content, not from the path.
func writeReportFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "report")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write temp report: %v", err)
	}
	return path
}

// writeReportBytes is writeReportFile for raw, possibly non-UTF-8 bytes.
func writeReportBytes(t *testing.T, content []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "report")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatalf("write temp report: %v", err)
	}
	return path
}

// parseString writes content to a temporary file and parses it.
func parseString(t *testing.T, content string) *ingest.Report {
	t.Helper()
	report, err := ingest.ParseFile(writeReportFile(t, content))
	if err != nil {
		t.Fatalf("ParseFile() error = %v", err)
	}
	return report
}

// parseStringErr writes content to a temporary file and returns the parse
// error, asserting that it wrapped ErrIncomplete.
func parseStringErr(t *testing.T, content string) error {
	t.Helper()
	_, err := ingest.ParseFile(writeReportFile(t, content))
	if err == nil {
		t.Fatalf("ParseFile() = nil error, want an ErrIncomplete error")
	}
	return err
}

// sha256Hex returns the lowercase hex SHA-256 of data.
func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// marshalJSON encodes v as indented JSON for a test payload.
func marshalJSON(t *testing.T, v any) string {
	t.Helper()
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatalf("marshal test payload: %v", err)
	}
	return string(data)
}
