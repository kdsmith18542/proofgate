package history

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"proofgate/internal/model"
)

func hexOf(ch string) string    { return strings.Repeat(ch, 64) }
func commitOf(ch string) string { return strings.Repeat(ch, 40) }

func rec(verdict, repo, report, bundleChar string, recorded time.Time) Record {
	return Record{
		RecordedAt:   recorded,
		CreatedAt:    recorded.Add(-time.Second),
		Repo:         repo,
		BaseCommit:   commitOf("a"),
		HeadCommit:   commitOf("b"),
		ReportSHA256: hexOf(report),
		BundleID:     hexOf(bundleChar),
		Verdict:      verdict,
		BundlePath:   "/tmp/bundles/" + bundleChar + "/bundle.json",
	}
}

func TestAddListGetFiltersAndPersistence(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "state", "history.db")
	store, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	ctx := context.Background()
	records := []Record{
		rec(model.VerdictReproduced, "github.com/example/a", "1", "1", time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)),
		rec(model.VerdictNotReproduced, "github.com/example/a", "2", "2", time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)),
		rec(model.VerdictNeedsInformation, "github.com/example/b", "1", "3", time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)),
		rec(model.VerdictInconclusive, "github.com/example/a", "4", "4", time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)),
	}
	records[0].PatchEvaluated = true
	records[0].PatchPassed = true
	records[1].PatchEvaluated = true
	records[1].PatchPassed = false
	for i := range records {
		id, err := store.Add(ctx, records[i])
		if err != nil {
			t.Fatalf("Add(%d): %v", i, err)
		}
		if id != int64(i+1) {
			t.Fatalf("Add(%d) id=%d, want %d", i, id, i+1)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Reopen: records persist on disk.
	store, err = Open(dbPath)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer store.Close()
	if store.Path() != dbPath {
		t.Fatalf("Path() = %q, want %q", store.Path(), dbPath)
	}

	all, err := store.List(ctx, Filter{})
	if err != nil {
		t.Fatalf("List all: %v", err)
	}
	if len(all) != 4 {
		t.Fatalf("List all len=%d", len(all))
	}
	for i, wantID := range []int64{4, 3, 2, 1} {
		if all[i].ID != wantID {
			t.Errorf("all[%d].ID=%d, want %d (newest first)", i, all[i].ID, wantID)
		}
	}
	if all[3].PatchEvaluated != true || all[3].PatchPassed != true || all[3].Repo != "github.com/example/a" {
		t.Errorf("record round trip wrong: %+v", all[3])
	}
	if all[3].CreatedAt.Location() != time.UTC || all[3].RecordedAt.Location() != time.UTC {
		t.Errorf("timestamps not UTC: %+v", all[3])
	}

	got, err := store.Get(ctx, 2)
	if err != nil || got.ID != 2 || got.Verdict != model.VerdictNotReproduced || got.PatchPassed {
		t.Fatalf("Get(2) = %+v, %v", got, err)
	}
	if _, err := store.Get(ctx, 999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get(missing) err=%v, want ErrNotFound", err)
	}
	if _, err := store.Get(ctx, 0); err == nil {
		t.Fatal("Get(0) succeeded")
	}

	check := func(name string, f Filter, wantIDs ...int64) {
		t.Helper()
		rows, err := store.List(ctx, f)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(rows) != len(wantIDs) {
			t.Fatalf("%s: got %d rows, want %d: %+v", name, len(rows), len(wantIDs), rows)
		}
		for i, want := range wantIDs {
			if rows[i].ID != want {
				t.Errorf("%s: row %d id=%d, want %d", name, i, rows[i].ID, want)
			}
		}
	}
	check("repo a", Filter{Repo: "github.com/example/a"}, 4, 2, 1)
	check("repo b", Filter{Repo: "github.com/example/b"}, 3)
	check("unknown repo", Filter{Repo: "nope"})
	check("report 1", Filter{ReportSHA256: hexOf("1")}, 3, 1)
	check("verdict needs_information", Filter{Verdict: model.VerdictNeedsInformation}, 3)
	check("limit 2", Filter{Limit: 2}, 4, 3)
	since := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	until := time.Date(2026, 12, 2, 23, 59, 59, 0, time.UTC)
	check("since", Filter{Since: &since}, 4, 3, 2)
	check("until", Filter{Until: &until}, 2, 1)
	check("range", Filter{Since: &since, Until: &until}, 2)
	check("combined", Filter{Repo: "github.com/example/a", Verdict: model.VerdictReproduced}, 1)
	check("combined no match", Filter{Repo: "github.com/example/a", Verdict: model.VerdictNeedsInformation})

	if _, err := store.List(ctx, Filter{Verdict: "bogus"}); err == nil {
		t.Error("List accepted an unknown verdict filter")
	}
	if _, err := store.List(ctx, Filter{ReportSHA256: "short"}); err == nil {
		t.Error("List accepted an invalid report filter")
	}
	if _, err := store.List(ctx, Filter{Limit: -1}); err == nil {
		t.Error("List accepted a negative limit")
	}
	if _, err := store.List(ctx, Filter{Limit: MaxListLimit + 1}); err == nil {
		t.Error("List accepted an over-large limit")
	}
	late := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	if _, err := store.List(ctx, Filter{Since: &late, Until: &since}); err == nil {
		t.Error("List accepted since after until")
	}
}

func TestDeleteOlderThan(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "history.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	old1 := rec(model.VerdictReproduced, "example.invalid/a", "1", "1", time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC))
	old2 := rec(model.VerdictNotReproduced, "example.invalid/a", "2", "2", time.Date(2026, 11, 15, 0, 0, 0, 0, time.UTC))
	boundary := rec(model.VerdictInconclusive, "example.invalid/a", "3", "3", time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	recent := rec(model.VerdictReproduced, "example.invalid/a", "4", "4", time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC))
	for _, r := range []Record{old1, old2, boundary, recent} {
		if _, err := store.Add(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	cutoff := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	n, err := store.DeleteOlderThan(ctx, cutoff)
	if err != nil {
		t.Fatalf("DeleteOlderThan: %v", err)
	}
	if n != 2 {
		t.Fatalf("deleted=%d, want 2 (strictly before cutoff)", n)
	}
	rows, err := store.List(ctx, Filter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("remaining=%d, want 2", len(rows))
	}
	for _, r := range rows {
		if r.RecordedAt.Before(cutoff) {
			t.Errorf("old record survived: %+v", r)
		}
	}
	if _, err := store.DeleteOlderThan(ctx, time.Time{}); err == nil {
		t.Error("DeleteOlderThan accepted a zero cutoff")
	}
}

func TestAddValidation(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "history.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	base := rec(model.VerdictReproduced, "example.invalid/a", "1", "1", time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	cases := map[string]func(*Record){
		"empty repo":          func(r *Record) { r.Repo = " " },
		"bad base commit":     func(r *Record) { r.BaseCommit = "xyz" },
		"bad head commit":     func(r *Record) { r.HeadCommit = "HEAD" },
		"bad report hash":     func(r *Record) { r.ReportSHA256 = "short" },
		"bad bundle id":       func(r *Record) { r.BundleID = strings.ToUpper(hexOf("a")) },
		"unknown verdict":     func(r *Record) { r.Verdict = "maybe" },
		"passed without eval": func(r *Record) { r.PatchEvaluated = false; r.PatchPassed = true },
		"empty bundle path":   func(r *Record) { r.BundlePath = " " },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			r := base
			mutate(&r)
			if _, err := store.Add(ctx, r); err == nil {
				t.Fatalf("Add accepted %s", name)
			}
		})
	}
	// Zero timestamps are filled; non-UTC timestamps are normalized.
	zone := time.FixedZone("test", 5*3600)
	r := base
	r.RecordedAt = time.Date(2026, 12, 1, 14, 0, 0, 0, zone)
	r.CreatedAt = time.Time{}
	id, err := store.Add(ctx, r)
	if err != nil {
		t.Fatalf("Add with timezone: %v", err)
	}
	got, err := store.Get(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if got.RecordedAt.UTC().Hour() != 9 || got.CreatedAt.UTC() != got.RecordedAt {
		t.Errorf("timestamp normalization: recorded=%s created=%s", got.RecordedAt, got.CreatedAt)
	}
	zero := base
	zero.RecordedAt = time.Time{}
	id, err = store.Add(ctx, zero)
	if err != nil {
		t.Fatalf("Add zero recorded_at: %v", err)
	}
	got, _ = store.Get(ctx, id)
	if got.RecordedAt.IsZero() || time.Since(got.RecordedAt) > time.Minute {
		t.Errorf("zero recorded_at not defaulted: %s", got.RecordedAt)
	}
}

func TestOpenRejectsNewerSchemaAndBadPaths(t *testing.T) {
	dir := t.TempDir()
	if _, err := Open(""); err == nil {
		t.Error("Open accepted an empty path")
	}
	if _, err := Open(dir); err == nil {
		t.Error("Open accepted a directory path")
	}
	path := filepath.Join(dir, "newer.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("PRAGMA user_version = 99"); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	if _, err := Open(path); err == nil || !strings.Contains(err.Error(), "newer") {
		t.Fatalf("Open newer schema error = %v", err)
	}
}

func TestCloseNilAndMemoryStore(t *testing.T) {
	var nilStore *Store
	if nilStore.Close() != nil || nilStore.Path() != "" {
		t.Error("nil store methods misbehaved")
	}
	if _, err := nilStore.List(context.Background(), Filter{}); err == nil {
		t.Error("nil store List succeeded")
	}
	if _, err := nilStore.Add(context.Background(), Record{}); err == nil {
		t.Error("nil store Add succeeded")
	}
	if _, err := nilStore.Get(context.Background(), 1); err == nil {
		t.Error("nil store Get succeeded")
	}
	if _, err := nilStore.DeleteOlderThan(context.Background(), time.Now()); err == nil {
		t.Error("nil store DeleteOlderThan succeeded")
	}
	store, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open(:memory:): %v", err)
	}
	if store.Path() != ":memory:" {
		t.Errorf("memory path = %q", store.Path())
	}
	defer store.Close()
	rec1 := rec(model.VerdictReproduced, "example.invalid/a", "1", "1", time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	if _, err := store.Add(context.Background(), rec1); err != nil {
		t.Fatalf("Add memory: %v", err)
	}
	if rows, err := store.List(context.Background(), Filter{}); err != nil || len(rows) != 1 {
		t.Fatalf("List memory = %v, %v", rows, err)
	}
}

func TestDatabaseDoesNotContainLogOrSecretFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.db")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	rec := rec(model.VerdictReproduced, "example.invalid/a", "1", "1", time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	rec.BundlePath = "/tmp/safe/bundle.json"
	if _, err := store.Add(context.Background(), rec); err != nil {
		t.Fatal(err)
	}
	_ = store.Close()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// The Record API has no log/summary fields at all. These strings assert
	// that nothing resembling a report body/secret was introduced into the DB
	// by this metadata-only store.
	for _, unexpected := range []string{"log_excerpt", "claim_summary", "password", "token="} {
		if strings.Contains(strings.ToLower(string(data)), unexpected) {
			t.Errorf("history database unexpectedly contains %q", unexpected)
		}
	}
}
