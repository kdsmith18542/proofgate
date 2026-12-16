package ingest_test

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"proofgate/internal/ingest"
	"proofgate/internal/model"
	"proofgate/internal/recipe"
)

// fixtureFiles maps each synthetic report fixture to the format ParseFile must
// detect for it.
var fixtureFiles = []struct {
	file   string
	format string
}{
	{file: "report.json", format: ingest.FormatJSON},
	{file: "report.md", format: ingest.FormatMarkdown},
	{file: "github-issue.json", format: ingest.FormatGitHubIssue},
	{file: "github-advisory.json", format: ingest.FormatGitHubAdvisory},
}

func readFixture(t *testing.T, file string) []byte {
	t.Helper()
	path := filepath.Join("..", "..", "examples", "reports", file)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fixture %s: %v", file, err)
	}
	return data
}

// TestReportFixturesNormalizeToSameSemantics is the PG-102 acceptance test:
// the normalized JSON, Markdown, GitHub issue and GitHub advisory fixtures all
// describe the same claim, subject and (after defaults) recipe. Only the
// format label and the hash of the raw file bytes differ.
func TestReportFixturesNormalizeToSameSemantics(t *testing.T) {
	wantSubject := model.Subject{
		Repo:            fixtureRepo,
		BaseCommit:      fixtureBase,
		HeadCommit:      fixtureHead,
		BaseImageDigest: fixtureDigest,
	}
	wantClaim := model.Claim{
		Summary:   fixtureSummary,
		Source:    fixtureSource,
		ReportURL: fixtureURL,
	}
	wantRecipe := model.Recipe{
		Type:                   model.RecipeShell,
		Command:                []string{"sh", "./repro/run.sh"},
		RunsPerPhase:           3,
		WorkingDir:             "/workspace",
		ExpectedBeforeExitCode: 1,
		ExpectedAfterExitCode:  0,
	}

	reports := make([]*ingest.Report, 0, len(fixtureFiles))
	hashes := make(map[string]string, len(fixtureFiles))

	for _, fixture := range fixtureFiles {
		t.Run(fixture.file, func(t *testing.T) {
			raw := readFixture(t, fixture.file)
			path := filepath.Join("..", "..", "examples", "reports", fixture.file)

			report, err := ingest.ParseFile(path)
			if err != nil {
				t.Fatalf("ParseFile(%s) error = %v", fixture.file, err)
			}
			reports = append(reports, report)

			if report.Format != fixture.format {
				t.Errorf("Format = %q, want %q", report.Format, fixture.format)
			}

			// Claim: identical except for the hash, which must cover the exact
			// bytes of this particular file.
			wantClaimForFile := wantClaim
			wantClaimForFile.ReportSHA256 = sha256Hex(raw)
			if !reflect.DeepEqual(report.Claim, wantClaimForFile) {
				t.Errorf("Claim = %+v, want %+v", report.Claim, wantClaimForFile)
			}
			if report.RawSHA256 != wantClaimForFile.ReportSHA256 {
				t.Errorf("RawSHA256 = %q, want %q", report.RawSHA256, wantClaimForFile.ReportSHA256)
			}
			if report.RawSHA256 != report.Claim.ReportSHA256 {
				t.Errorf("RawSHA256 %q differs from Claim.ReportSHA256 %q", report.RawSHA256, report.Claim.ReportSHA256)
			}
			if hashes[report.RawSHA256] != "" {
				t.Errorf("SHA-256 %q collides with fixture %q", report.RawSHA256, hashes[report.RawSHA256])
			}
			hashes[report.RawSHA256] = fixture.file

			// Subject and image pin.
			if !reflect.DeepEqual(report.Subject, wantSubject) {
				t.Errorf("Subject = %+v, want %+v", report.Subject, wantSubject)
			}
			if report.BaseImage.Pinned != fixtureImage {
				t.Errorf("BaseImage.Pinned = %q, want %q", report.BaseImage.Pinned, fixtureImage)
			}
			if report.BaseImage.Original != fixtureImage || report.BaseImage.Digest != fixtureDigest || report.BaseImage.Repository != fixtureImageRep {
				t.Errorf("BaseImage = %+v, want original/repository/digest matching the fixture image", report.BaseImage)
			}

			// The raw recipe is not normalized at ingest; Normalize must produce
			// the same model.Recipe for every fixture.
			normalized, err := recipe.Normalize(report.Recipe)
			if err != nil {
				t.Fatalf("recipe.Normalize(report.Recipe) error = %v", err)
			}
			if !reflect.DeepEqual(normalized, wantRecipe) {
				t.Errorf("normalized recipe = %+v, want %+v", normalized, wantRecipe)
			}
		})
	}

	if len(reports) != len(fixtureFiles) {
		t.Fatalf("parsed %d reports, want %d", len(reports), len(fixtureFiles))
	}

	// Cross-fixture equivalence: every claim except the raw-byte hash, every
	// subject, and every normalized recipe are identical.
	first := reports[0]
	firstRecipe, err := recipe.Normalize(first.Recipe)
	if err != nil {
		t.Fatalf("recipe.Normalize(first) error = %v", err)
	}
	for i, report := range reports[1:] {
		gotClaim := report.Claim
		gotClaim.ReportSHA256 = ""
		wantClaim := first.Claim
		wantClaim.ReportSHA256 = ""
		if !reflect.DeepEqual(gotClaim, wantClaim) {
			t.Errorf("fixture %d Claim semantics = %+v, want %+v", i+1, gotClaim, wantClaim)
		}
		if !reflect.DeepEqual(report.Subject, first.Subject) {
			t.Errorf("fixture %d Subject = %+v, want %+v", i+1, report.Subject, first.Subject)
		}
		if !reflect.DeepEqual(report.BaseImage, first.BaseImage) {
			t.Errorf("fixture %d BaseImage = %+v, want %+v", i+1, report.BaseImage, first.BaseImage)
		}
		normalized, err := recipe.Normalize(report.Recipe)
		if err != nil {
			t.Fatalf("fixture %d recipe.Normalize() error = %v", i+1, err)
		}
		if !reflect.DeepEqual(normalized, firstRecipe) {
			t.Errorf("fixture %d normalized recipe = %+v, want %+v", i+1, normalized, firstRecipe)
		}
	}
}

// TestReportFixturesUseSyntheticData guards the AGENTS.md privacy rule: the
// fixtures must not point at real hosts, people or repositories.
func TestReportFixturesUseSyntheticData(t *testing.T) {
	urlRE := regexp.MustCompile(`https?://[^\s"'<>]+`)
	for _, fixture := range fixtureFiles {
		raw := readFixture(t, fixture.file)
		text := string(raw)
		if strings.Contains(text, "github.com") || strings.Contains(text, "githubusercontent.com") {
			t.Errorf("%s mentions a real GitHub host; fixtures must use example.invalid", fixture.file)
		}
		matches := urlRE.FindAllString(text, -1)
		if len(matches) == 0 {
			t.Errorf("%s contains no example.invalid URL at all", fixture.file)
		}
		for _, match := range matches {
			if !strings.Contains(match, "example.invalid/") {
				t.Errorf("%s contains URL %q outside example.invalid", fixture.file, match)
			}
		}
	}
}

// TestFixtureRawRecipesExerciseDefaults documents which fixture relies on
// defaults: only the normalized JSON spells out the run count, working
// directory and exit codes; the other three leave them out and Normalize fills
// them in. This is what makes the equivalence test meaningful.
func TestFixtureRawRecipesExerciseDefaults(t *testing.T) {
	jsonReport, err := ingest.ParseFile(filepath.Join("..", "..", "examples", "reports", "report.json"))
	if err != nil {
		t.Fatalf("ParseFile(report.json) error = %v", err)
	}
	if jsonReport.Recipe.RunsPerPhase != 3 || jsonReport.Recipe.WorkingDir != "/workspace" ||
		jsonReport.Recipe.ExpectedBeforeExitCode == nil || *jsonReport.Recipe.ExpectedBeforeExitCode != 1 ||
		jsonReport.Recipe.ExpectedAfterExitCode == nil || *jsonReport.Recipe.ExpectedAfterExitCode != 0 {
		t.Errorf("report.json raw recipe = %+v, want explicit runs/working_dir/exit codes", jsonReport.Recipe)
	}

	for _, file := range []string{"report.md", "github-issue.json", "github-advisory.json"} {
		report, err := ingest.ParseFile(filepath.Join("..", "..", "examples", "reports", file))
		if err != nil {
			t.Fatalf("ParseFile(%s) error = %v", file, err)
		}
		got := report.Recipe
		if got.Type != model.RecipeShell || !reflect.DeepEqual(got.Command, []string{"sh", "./repro/run.sh"}) {
			t.Errorf("%s recipe = %+v, want shell command [sh ./repro/run.sh]", file, got)
		}
		if got.RunsPerPhase != 0 || got.WorkingDir != "" || got.ExpectedBeforeExitCode != nil || got.ExpectedAfterExitCode != nil {
			t.Errorf("%s raw recipe = %+v, want omitted optional fields left zero/nil for recipe.Normalize", file, got)
		}
	}
}
