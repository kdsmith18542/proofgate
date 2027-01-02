package ingest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// FuzzParseReport checks that hostile report bytes never panic, every content
// error wraps ErrIncomplete, and accepted reports preserve the raw-byte hash
// and copy. Seed corpora also run as part of go test.
func FuzzParseReport(f *testing.F) {
	for _, name := range []string{"report.json", "report.md", "github-issue.json", "github-advisory.json"} {
		if data, err := os.ReadFile(filepath.Join("..", "..", "examples", "reports", name)); err == nil {
			f.Add(data)
		}
	}
	seeds := []string{
		"",
		" ",
		"{}",
		"[]",
		"not a report",
		"{\"claim\":{\"summary\":\"x\"},\"subject\":{\"repo\":\"example.invalid/r\",\"base_commit\":\"abcdef0\"},\"recipe\":{\"type\":\"shell\",\"command\":[\"sh\"]}}",
		"{\"report_version\":1,\"claim\":{\"summary\":\"x\"},\"subject\":{\"repo\":\"example.invalid/r\",\"base_commit\":\"abcdef0\"},\"recipe\":{\"type\":\"shell\",\"command\":[\"sh\"]}}",
		"# Report\n\n```proofgate\nclaim:\n  summary: x\nsubject:\n  repo: example.invalid/r\n  base_commit: abcdef0\nrecipe:\n  type: shell\n  command: [sh]\n```\n",
	}
	for _, seed := range seeds {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		report, err := parseReport(raw)
		if err != nil {
			if !errors.Is(err, ErrIncomplete) {
				t.Fatalf("parseReport error does not wrap ErrIncomplete: %v", err)
			}
			return
		}
		if report == nil {
			t.Fatal("parseReport returned nil report with nil error")
		}
		sum := sha256.Sum256(raw)
		want := hex.EncodeToString(sum[:])
		if report.RawSHA256 != want {
			t.Fatalf("RawSHA256 = %q, want %q", report.RawSHA256, want)
		}
		if report.Claim.ReportSHA256 != want {
			t.Fatalf("Claim.ReportSHA256 = %q, want %q", report.Claim.ReportSHA256, want)
		}
		if !bytes.Equal(report.RawText, raw) {
			t.Fatal("accepted report does not preserve the raw bytes")
		}
		if !report.RecipePresent {
			t.Fatal("default parse accepted a report without a recipe")
		}
	})
}
