package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"proofgate/internal/history"
	"proofgate/internal/model"
	"proofgate/internal/sandbox"
)

func histHex(ch string) string    { return strings.Repeat(ch, 64) }
func histCommit(ch string) string { return strings.Repeat(ch, 40) }

func historyRecord(verdict, repo, reportChar, bundleChar string, recorded time.Time, bundlePath string) history.Record {
	return history.Record{
		RecordedAt:   recorded,
		CreatedAt:    recorded.Add(-time.Second),
		Repo:         repo,
		BaseCommit:   histCommit("a"),
		HeadCommit:   histCommit("b"),
		ReportSHA256: histHex(reportChar),
		BundleID:     histHex(bundleChar),
		Verdict:      verdict,
		BundlePath:   bundlePath,
	}
}

func seedHistory(t *testing.T, dbPath string, records ...history.Record) []int64 {
	t.Helper()
	store, err := history.Open(dbPath)
	if err != nil {
		t.Fatalf("history.Open: %v", err)
	}
	defer store.Close()
	ids := make([]int64, 0, len(records))
	for _, rec := range records {
		id, err := store.Add(t.Context(), rec)
		if err != nil {
			t.Fatalf("history.Add: %v", err)
		}
		ids = append(ids, id)
	}
	return ids
}

func decodeHistoryJSON(t *testing.T, s string) []history.Record {
	t.Helper()
	var rows []history.Record
	if err := json.Unmarshal([]byte(s), &rows); err != nil {
		t.Fatalf("decode history JSON %q: %v", s, err)
	}
	return rows
}

func TestHistoryListFiltersAndFormats(t *testing.T) {
	chdirTemp(t)
	db := filepath.Join(t.TempDir(), "history.db")
	seedHistory(t, db,
		historyRecord(model.VerdictReproduced, "github.com/example/a", "1", "1", time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC), "/tmp/1/bundle.json"),
		historyRecord(model.VerdictNotReproduced, "github.com/example/a", "2", "2", time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC), "/tmp/2/bundle.json"),
		historyRecord(model.VerdictInconclusive, "github.com/example/b", "3", "3", time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC), "/tmp/3/bundle.json"),
	)
	code, stdout, stderr := runCLI(t, Deps{}, "history", "list", "--db", db, "--json")
	if code != ExitOK {
		t.Fatalf("list json: code=%d stderr=%s", code, stderr)
	}
	rows := decodeHistoryJSON(t, stdout)
	if len(rows) != 3 || rows[0].ID != 3 || rows[2].ID != 1 {
		t.Fatalf("unfiltered rows = %+v", rows)
	}

	cases := []struct {
		name string
		args []string
		want []int64
	}{
		{"repo", []string{"--repo", "github.com/example/a"}, []int64{2, 1}},
		{"repo b", []string{"--repo", "github.com/example/b"}, []int64{3}},
		{"verdict", []string{"--verdict", model.VerdictNotReproduced}, []int64{2}},
		{"report", []string{"--report-sha256", histHex("3")}, []int64{3}},
		{"since date", []string{"--since", "2026-12-02"}, []int64{3, 2}},
		{"until date", []string{"--until", "2026-12-02"}, []int64{2, 1}},
		{"limit", []string{"--limit", "1"}, []int64{3}},
		{"combined", []string{"--repo", "github.com/example/a", "--verdict", model.VerdictReproduced}, []int64{1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"history", "list", "--db", db, "--json"}, tc.args...)
			code, stdout, stderr := runCLI(t, Deps{}, args...)
			if code != ExitOK {
				t.Fatalf("code=%d stderr=%s", code, stderr)
			}
			rows := decodeHistoryJSON(t, stdout)
			if len(rows) != len(tc.want) {
				t.Fatalf("rows=%+v, want IDs %v", rows, tc.want)
			}
			for i, want := range tc.want {
				if rows[i].ID != want {
					t.Errorf("row %d ID=%d, want %d", i, rows[i].ID, want)
				}
			}
		})
	}

	// Text output is a readable table, and empty results say so.
	code, stdout, _ = runCLI(t, Deps{}, "history", "list", "--db", db)
	if code != ExitOK || !strings.Contains(stdout, "RECORDED (UTC)") || !strings.Contains(stdout, "not_reproduced") || !strings.Contains(stdout, "3 record(s)") {
		t.Fatalf("table output: code=%d stdout=%s", code, stdout)
	}
	code, stdout, _ = runCLI(t, Deps{}, "history", "list", "--db", db, "--repo", "no/such")
	if code != ExitOK || !strings.Contains(stdout, "No history records found.") {
		t.Fatalf("empty list: code=%d stdout=%q", code, stdout)
	}
	code, stdout, _ = runCLI(t, Deps{}, "history", "list", "--db", db, "--json", "--repo", "no/such")
	if code != ExitOK || strings.TrimSpace(stdout) != "[]" {
		t.Fatalf("empty JSON list: code=%d stdout=%q", code, stdout)
	}

	// Show returns the complete metadata record.
	code, stdout, stderr = runCLI(t, Deps{}, "history", "show", "2", "--db", db, "--json")
	if code != ExitOK {
		t.Fatalf("show json: code=%d stderr=%s", code, stderr)
	}
	var one history.Record
	if err := json.Unmarshal([]byte(stdout), &one); err != nil {
		t.Fatal(err)
	}
	if one.ID != 2 || one.Verdict != model.VerdictNotReproduced || one.BundlePath != "/tmp/2/bundle.json" {
		t.Fatalf("shown record = %+v", one)
	}
	code, stdout, _ = runCLI(t, Deps{}, "history", "show", "2", "--db", db)
	if code != ExitOK || !strings.Contains(stdout, "ID: 2") || !strings.Contains(stdout, "Bundle: /tmp/2/bundle.json") {
		t.Fatalf("show text: code=%d stdout=%s", code, stdout)
	}
}

func TestHistoryInvalidUsageAndFilters(t *testing.T) {
	chdirTemp(t)
	db := filepath.Join(t.TempDir(), "history.db")
	seedHistory(t, db, historyRecord(model.VerdictReproduced, "github.com/example/a", "1", "1", time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), "/tmp/1/bundle.json"))
	cases := [][]string{
		{"history", "nope"},
		{"history", "list", "--db", db, "--verdict", "bogus"},
		{"history", "list", "--db", db, "--report-sha256", "short"},
		{"history", "list", "--db", db, "--since", "not-a-date"},
		{"history", "list", "--db", db, "--limit", "0"},
		{"history", "list", "--db", db, "--limit", "501"},
		{"history", "list", "--db", db, "--since", "2026-12-03", "--until", "2026-12-01"},
		{"history", "list", "--db", db, "extra"},
		{"history", "show", "--db", db},
		{"history", "show", "0", "--db", db},
		{"history", "show", "abc", "--db", db},
		{"history", "show", "999", "--db", db},
		{"history", "show", "1", "2", "--db", db},
		{"history", "prune", "--db", db},
		{"history", "prune", "--db", db, "--older-than-days", "0"},
		{"history", "prune", "--db", db, "--older-than-days", "30", "extra"},
	}
	for _, args := range cases {
		code, _, _ := runCLI(t, Deps{}, args...)
		if code != ExitError {
			t.Errorf("%v: code=%d, want %d", args, code, ExitError)
		}
	}
	for _, args := range [][]string{{"history", "--help"}, {"history", "list", "--help"}, {"help", "history"}} {
		code, stdout, _ := runCLI(t, Deps{}, args...)
		if code != ExitOK || !strings.Contains(stdout, "Usage:") || !strings.Contains(stdout, "history prune") {
			t.Errorf("%v: code=%d stdout=%q", args, code, stdout)
		}
	}
}

func TestHistoryPruneKeepsBundleFiles(t *testing.T) {
	chdirTemp(t)
	dir := t.TempDir()
	db := filepath.Join(dir, "history.db")
	oldBundle := filepath.Join(dir, "old", "bundle.json")
	newBundle := filepath.Join(dir, "new", "bundle.json")
	for _, p := range []string{oldBundle, newBundle} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(`{"keep":"me"}`), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC()
	seedHistory(t, db,
		historyRecord(model.VerdictReproduced, "example.invalid/a", "1", "1", now.AddDate(0, 0, -40), oldBundle),
		historyRecord(model.VerdictReproduced, "example.invalid/a", "2", "2", now.AddDate(0, 0, -1), newBundle),
	)
	code, stdout, stderr := runCLI(t, Deps{}, "history", "prune", "--db", db, "--older-than-days", "30", "--json")
	if code != ExitOK {
		t.Fatalf("prune: code=%d stderr=%s", code, stderr)
	}
	var result struct {
		Deleted int64 `json:"deleted"`
	}
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("prune JSON %q: %v", stdout, err)
	}
	if result.Deleted != 1 {
		t.Fatalf("deleted=%d, want 1", result.Deleted)
	}
	for _, p := range []string{oldBundle, newBundle} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("prune removed bundle file %s: %v", p, err)
		}
	}
	code, stdout, _ = runCLI(t, Deps{}, "history", "list", "--db", db, "--json")
	if code != ExitOK {
		t.Fatal("list after prune failed")
	}
	rows := decodeHistoryJSON(t, stdout)
	if len(rows) != 1 || rows[0].BundlePath != newBundle {
		t.Fatalf("remaining rows = %+v", rows)
	}
	code, stdout, _ = runCLI(t, Deps{}, "history", "prune", "--db", db, "--older-than-days", "30")
	if code != ExitOK || !strings.Contains(stdout, "Deleted 0 history record(s)") || !strings.Contains(stdout, "Bundle files and logs were not deleted") {
		t.Fatalf("prune text: code=%d stdout=%q", code, stdout)
	}
}

func TestVerifyRecordsHistoryWithoutSecretsAndNoHistoryFlag(t *testing.T) {
	t.Run("records metadata and prunes expired rows", func(t *testing.T) {
		cwd := chdirTemp(t)
		repo, base, _ := newTestRepo(t)
		report := writeTestReport(t, t.TempDir(), reportOptions{base: base, image: testImageDigest, runsSet: true, runs: 3})
		outDir := filepath.Join(t.TempDir(), "bundle")
		canary := "ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		histPath := filepath.Join(cwd, ".proofgate", "history.db")
		// Seed an expired row to prove the default 90-day retention prunes old
		// history rows while keeping the just-recorded verification.
		seedHistory(t, histPath, historyRecord(
			model.VerdictNotReproduced, "old/example", "9", "9",
			time.Now().UTC().AddDate(0, 0, -100), filepath.Join(cwd, "old-bundle.json"),
		))
		runner := newFakeRunner(func(call int, spec sandbox.Spec) (sandbox.Result, error) {
			return fakeResult(1, "password=hunter2\n"+canary+"\n"), nil
		})
		code, stdout, stderr := runCLI(t, Deps{Runner: runner}, "verify", "--use-report-image", "--report", report, "--repo", repo, "--out", outDir)
		if code != ExitOK {
			t.Fatalf("verify exit=%d\nstderr:\n%s\nstdout:\n%s", code, stderr, stdout)
		}
		if !strings.Contains(stdout, "History: #") {
			t.Fatalf("verify stdout did not mention history:\n%s", lastLines(stdout, 10))
		}
		if strings.Contains(stdout, canary) || strings.Contains(stdout, "hunter2") {
			t.Fatal("canary leaked into verify stdout")
		}

		code, listOut, listErr := runCLI(t, Deps{}, "history", "list", "--json")
		if code != ExitOK {
			t.Fatalf("history list: code=%d stderr=%s", code, listErr)
		}
		rows := decodeHistoryJSON(t, listOut)
		if len(rows) != 1 {
			t.Fatalf("history rows=%d, want 1 (expired row pruned): %s", len(rows), listOut)
		}
		got := rows[0]
		b := readBundle(t, outDir)
		reportBytes, err := os.ReadFile(report)
		if err != nil {
			t.Fatal(err)
		}
		reportSum := sha256.Sum256(reportBytes)
		if got.Verdict != model.VerdictReproduced || got.Repo != "github.com/example/proofgate-test" ||
			got.BaseCommit != base || got.ReportSHA256 != hex.EncodeToString(reportSum[:]) ||
			got.BundleID != b.BundleID || got.BundlePath != filepath.Join(outDir, "bundle.json") ||
			got.PatchEvaluated || got.PatchPassed {
			t.Fatalf("history record = %+v\nbundle id=%s", got, b.BundleID)
		}
		if strings.Contains(listOut, canary) || strings.Contains(listOut, "hunter2") || strings.Contains(listOut, "password=") {
			t.Fatal("secret/log content leaked into history list output")
		}
		dbBytes, err := os.ReadFile(histPath)
		if err != nil {
			t.Fatalf("history DB not found at %s: %v", histPath, err)
		}
		for _, secret := range []string{canary, "hunter2"} {
			if strings.Contains(string(dbBytes), secret) {
				t.Fatalf("secret %q leaked into history database", secret)
			}
		}
		// A text list remains readable.
		code, tableOut, _ := runCLI(t, Deps{}, "history", "list")
		if code != ExitOK || !strings.Contains(tableOut, "reproduced") || !strings.Contains(tableOut, "github.com/example/proofgate-test") {
			t.Fatalf("history text output: code=%d stdout=%s", code, tableOut)
		}
	})

	t.Run("--no-history skips the database", func(t *testing.T) {
		cwd := chdirTemp(t)
		repo, base, _ := newTestRepo(t)
		report := writeTestReport(t, t.TempDir(), reportOptions{base: base, image: testImageDigest, runsSet: true, runs: 1})
		runner := newFakeRunner(func(call int, spec sandbox.Spec) (sandbox.Result, error) {
			return fakeResult(1, "signal"), nil
		})
		code, stdout, stderr := runCLI(t, Deps{Runner: runner}, "verify", "--use-report-image", "--report", report, "--repo", repo, "--out", filepath.Join(t.TempDir(), "bundle"), "--no-history")
		if code != ExitOK {
			t.Fatalf("verify --no-history: code=%d stderr=%s", code, stderr)
		}
		if strings.Contains(stdout, "History:") {
			t.Fatalf("--no-history still printed history:\n%s", lastLines(stdout, 5))
		}
		if _, err := os.Stat(filepath.Join(cwd, ".proofgate", "history.db")); !os.IsNotExist(err) {
			t.Fatalf("--no-history created history DB (stat err=%v)", err)
		}
	})
}
