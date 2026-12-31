package ingest_test

import (
	"errors"
	"os"
	"testing"

	"proofgate/internal/ingest"
)

func TestParseFileWithOptionsAllowsMissingRecipeForAssist(t *testing.T) {
	jsonReport := `{
  "report_version": 1,
  "claim": {"summary": "A claim without a recipe.", "source": "manual"},
  "subject": {
    "repo": "example.invalid/demo",
    "base_commit": "` + fixtureBase + `"
  }
}`
	mdReport := "# A markdown claim\n\n```proofgate\nclaim:\n  source: manual\nsubject:\n  repo: example.invalid/demo\n  base_commit: " + fixtureBase + "\n```\n"
	for name, content := range map[string]string{"json": jsonReport, "markdown": mdReport} {
		t.Run(name, func(t *testing.T) {
			path := writeReportFile(t, content)
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ingest.ParseFile(path); err == nil || !errors.Is(err, ingest.ErrIncomplete) {
				t.Fatalf("strict ParseFile error = %v, want ErrIncomplete", err)
			}
			report, err := ingest.ParseFileWithOptions(path, ingest.ParseOptions{AllowMissingRecipe: true})
			if err != nil {
				t.Fatalf("ParseFileWithOptions: %v", err)
			}
			if report.RecipePresent {
				t.Fatalf("RecipePresent = true for missing recipe")
			}
			if report.Recipe.Type != "" || report.Recipe.Command != nil {
				t.Fatalf("Recipe should be zero value: %+v", report.Recipe)
			}
			if report.Subject.Repo != "example.invalid/demo" || report.Subject.BaseCommit != fixtureBase {
				t.Fatalf("subject = %+v", report.Subject)
			}
			if report.Claim.Summary == "" || report.Claim.Source != "manual" {
				t.Fatalf("claim = %+v", report.Claim)
			}
			if report.RawSHA256 != sha256Hex(raw) || report.Claim.ReportSHA256 != report.RawSHA256 {
				t.Fatalf("hash mismatch: report=%s claim=%s want=%s", report.RawSHA256, report.Claim.ReportSHA256, sha256Hex(raw))
			}
			if string(report.RawText) != content {
				t.Fatalf("RawText = %q, want original content", report.RawText)
			}
		})
	}
}

func TestParseFileWithOptionsStillRejectsInvalidRecipeAndMissingFields(t *testing.T) {
	invalidRecipe := `{
  "claim": {"summary": "Invalid recipe test"},
  "subject": {"repo": "example.invalid/demo", "base_commit": "` + fixtureBase + `"},
  "recipe": {"type": "shell", "command": []}
}`
	if _, err := ingest.ParseFileWithOptions(writeReportFile(t, invalidRecipe), ingest.ParseOptions{AllowMissingRecipe: true}); err == nil || !errors.Is(err, ingest.ErrIncomplete) {
		t.Fatalf("invalid recipe error = %v, want ErrIncomplete", err)
	}
	missingSubject := `{
  "claim": {"summary": "No subject"},
  "subject": {"repo": "example.invalid/demo"}
}`
	if _, err := ingest.ParseFileWithOptions(writeReportFile(t, missingSubject), ingest.ParseOptions{AllowMissingRecipe: true}); err == nil || !errors.Is(err, ingest.ErrIncomplete) {
		t.Fatalf("missing base_commit error = %v, want ErrIncomplete", err)
	}
	complete := `{
  "claim": {"summary": "Complete report"},
  "subject": {"repo": "example.invalid/demo", "base_commit": "` + fixtureBase + `"},
  "recipe": {"type": "shell", "command": ["sh", "-c", "exit 1"]}
}`
	report, err := ingest.ParseFileWithOptions(writeReportFile(t, complete), ingest.ParseOptions{AllowMissingRecipe: true})
	if err != nil {
		t.Fatalf("ParseFileWithOptions complete: %v", err)
	}
	if !report.RecipePresent || report.Recipe.Command[0] != "sh" || len(report.RawText) == 0 {
		t.Fatalf("complete report = %+v", report)
	}
}
