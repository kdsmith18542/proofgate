// Package history stores local verification history in SQLite (PG-203/FR-10).
//
// The store is intentionally local-only and contains only verification
// metadata needed to find prior runs and spot repeated reports: repository,
// commits, report fingerprint, bundle id, verdict, patch outcome, timestamps
// and the bundle path. It never stores report text, log excerpts, secrets or
// host environment values. Bundle files and logs are not deleted by retention;
// retention removes only old history rows (the GitHub Action's own
// retention-days input controls artifact expiry).
package history

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"proofgate/internal/model"
)

// SchemaVersion is the SQLite schema version written to PRAGMA user_version.
const SchemaVersion = 1

const (
	// DefaultListLimit is used when Filter.Limit is zero.
	DefaultListLimit = 50
	// MaxListLimit bounds a history query.
	MaxListLimit = 500
)

var (
	// ErrNotFound is returned by Get when the record does not exist.
	ErrNotFound = errors.New("history record not found")

	hex64RE = regexp.MustCompile(`^[a-f0-9]{64}$`)
	hex7RE  = regexp.MustCompile(`^[a-f0-9]{7,64}$`)
)

// Record is one completed verification recorded locally.
type Record struct {
	ID             int64     `json:"id"`
	RecordedAt     time.Time `json:"recorded_at"`
	CreatedAt      time.Time `json:"created_at"`
	Repo           string    `json:"repo"`
	BaseCommit     string    `json:"base_commit"`
	HeadCommit     string    `json:"head_commit,omitempty"`
	ReportSHA256   string    `json:"report_sha256"`
	BundleID       string    `json:"bundle_id"`
	Verdict        string    `json:"verdict"`
	PatchEvaluated bool      `json:"patch_evaluated"`
	PatchPassed    bool      `json:"patch_passed"`
	BundlePath     string    `json:"bundle_path"`
}

// Filter selects history rows. Empty strings mean no filter. Since and Until
// are inclusive and compare against RecordedAt (the local verification time).
type Filter struct {
	Repo         string
	ReportSHA256 string
	Verdict      string
	Since        *time.Time
	Until        *time.Time
	Limit        int
}

// Store is a local SQLite history database.
type Store struct {
	db   *sql.DB
	path string
}

// Open opens or creates the SQLite history database at path and applies the
// current schema. Parent directories are created with mode 0700. ":memory:" is
// accepted for tests. A database written by a newer schema version is refused.
func Open(path string) (*Store, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("history: database path is empty")
	}
	dsn := path
	if path != ":memory:" && !strings.HasPrefix(path, "file:") {
		abs, err := filepath.Abs(path)
		if err != nil {
			return nil, fmt.Errorf("history: resolve database path: %w", err)
		}
		if dir := filepath.Dir(abs); dir != "." && dir != "" {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return nil, fmt.Errorf("history: create database directory: %w", err)
			}
		}
		dsn = abs
		path = abs
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("history: open database: %w", err)
	}
	// A single local connection avoids SQLite writer contention and keeps
	// in-memory databases consistent. All operations use short-lived
	// contexts from the caller.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	if _, err := db.Exec("PRAGMA busy_timeout = 5000"); err != nil {
		db.Close()
		return nil, fmt.Errorf("history: set busy timeout: %w", err)
	}
	if _, err := db.Exec("PRAGMA foreign_keys = ON"); err != nil {
		db.Close()
		return nil, fmt.Errorf("history: enable foreign keys: %w", err)
	}
	store := &Store{db: db, path: path}
	if err := store.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return store, nil
}

// Path returns the resolved database path (or ":memory:").
func (s *Store) Path() string {
	if s == nil {
		return ""
	}
	return s.path
}

// Close closes the database.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Store) migrate() error {
	var version int
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return fmt.Errorf("history: read schema version: %w", err)
	}
	switch version {
	case 0:
		tx, err := s.db.Begin()
		if err != nil {
			return fmt.Errorf("history: begin migration: %w", err)
		}
		defer tx.Rollback()
		for _, stmt := range []string{
			`CREATE TABLE IF NOT EXISTS verifications (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				recorded_at TEXT NOT NULL,
				created_at TEXT NOT NULL,
				recorded_unix INTEGER NOT NULL,
				created_unix INTEGER NOT NULL,
				repo TEXT NOT NULL,
				base_commit TEXT NOT NULL,
				head_commit TEXT NOT NULL DEFAULT '',
				report_sha256 TEXT NOT NULL,
				bundle_id TEXT NOT NULL,
				verdict TEXT NOT NULL,
				patch_evaluated INTEGER NOT NULL CHECK (patch_evaluated IN (0, 1)),
				patch_passed INTEGER NOT NULL CHECK (patch_passed IN (0, 1)),
				bundle_path TEXT NOT NULL
			)`,
			`CREATE INDEX IF NOT EXISTS idx_verifications_recorded ON verifications(recorded_unix)`,
			`CREATE INDEX IF NOT EXISTS idx_verifications_repo ON verifications(repo)`,
			`CREATE INDEX IF NOT EXISTS idx_verifications_report ON verifications(report_sha256)`,
			`CREATE INDEX IF NOT EXISTS idx_verifications_verdict ON verifications(verdict)`,
			`CREATE INDEX IF NOT EXISTS idx_verifications_bundle ON verifications(bundle_id)`,
			fmt.Sprintf("PRAGMA user_version = %d", SchemaVersion),
		} {
			if _, err := tx.Exec(stmt); err != nil {
				return fmt.Errorf("history: migrate schema: %w", err)
			}
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("history: commit migration: %w", err)
		}
		return nil
	case SchemaVersion:
		return nil
	default:
		return fmt.Errorf("history: database schema version %d is newer than supported version %d", version, SchemaVersion)
	}
}

// KnownVerdict reports whether v is one of the four known verdicts.
func KnownVerdict(v string) bool {
	switch v {
	case model.VerdictReproduced, model.VerdictNeedsInformation, model.VerdictNotReproduced, model.VerdictInconclusive:
		return true
	default:
		return false
	}
}

// Add inserts one completed-verification record and returns its row id. The
// caller may leave RecordedAt zero (defaults to now) and CreatedAt zero
// (defaults to RecordedAt). Fields are validated before insertion; report
// logs, text and environment values are never accepted by this API.
func (s *Store) Add(ctx context.Context, rec Record) (int64, error) {
	if s == nil || s.db == nil {
		return 0, errors.New("history: store is nil")
	}
	if err := validateRecord(&rec); err != nil {
		return 0, err
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO verifications
		(recorded_at, created_at, recorded_unix, created_unix, repo, base_commit, head_commit,
		 report_sha256, bundle_id, verdict, patch_evaluated, patch_passed, bundle_path)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.RecordedAt.UTC().Format(time.RFC3339),
		rec.CreatedAt.UTC().Format(time.RFC3339),
		rec.RecordedAt.UTC().Unix(),
		rec.CreatedAt.UTC().Unix(),
		rec.Repo, rec.BaseCommit, rec.HeadCommit, rec.ReportSHA256, rec.BundleID,
		rec.Verdict, boolInt(rec.PatchEvaluated), boolInt(rec.PatchPassed), rec.BundlePath,
	)
	if err != nil {
		return 0, fmt.Errorf("history: add verification: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("history: read inserted id: %w", err)
	}
	rec.ID = id
	return id, nil
}

func validateRecord(rec *Record) error {
	if strings.TrimSpace(rec.Repo) == "" {
		return errors.New("history: repo is required")
	}
	if !hex7RE.MatchString(rec.BaseCommit) {
		return fmt.Errorf("history: base_commit %q must be 7-64 lowercase hex characters", rec.BaseCommit)
	}
	if rec.HeadCommit != "" && !hex7RE.MatchString(rec.HeadCommit) {
		return fmt.Errorf("history: head_commit %q must be 7-64 lowercase hex characters", rec.HeadCommit)
	}
	if !hex64RE.MatchString(rec.ReportSHA256) {
		return fmt.Errorf("history: report_sha256 %q must be 64 lowercase hex characters", rec.ReportSHA256)
	}
	if !hex64RE.MatchString(rec.BundleID) {
		return fmt.Errorf("history: bundle_id %q must be 64 lowercase hex characters", rec.BundleID)
	}
	if !KnownVerdict(rec.Verdict) {
		return fmt.Errorf("history: unknown verdict %q", rec.Verdict)
	}
	if rec.PatchPassed && !rec.PatchEvaluated {
		return errors.New("history: patch_passed cannot be true unless patch_evaluated is true")
	}
	if strings.TrimSpace(rec.BundlePath) == "" {
		return errors.New("history: bundle_path is required")
	}
	if rec.RecordedAt.IsZero() {
		rec.RecordedAt = time.Now().UTC()
	}
	rec.RecordedAt = rec.RecordedAt.UTC().Truncate(time.Second)
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = rec.RecordedAt
	}
	rec.CreatedAt = rec.CreatedAt.UTC().Truncate(time.Second)
	return nil
}

const selectColumns = `id, recorded_at, created_at, repo, base_commit, head_commit,
	report_sha256, bundle_id, verdict, patch_evaluated, patch_passed, bundle_path`

type rowScanner interface {
	Scan(dest ...any) error
}

func scanRecord(row rowScanner) (Record, error) {
	var (
		rec                       Record
		recordedText, createdText string
		patchEvaluated, patchPass int
	)
	if err := row.Scan(&rec.ID, &recordedText, &createdText, &rec.Repo, &rec.BaseCommit,
		&rec.HeadCommit, &rec.ReportSHA256, &rec.BundleID, &rec.Verdict,
		&patchEvaluated, &patchPass, &rec.BundlePath); err != nil {
		return Record{}, err
	}
	var err error
	if rec.RecordedAt, err = time.Parse(time.RFC3339, recordedText); err != nil {
		return Record{}, fmt.Errorf("history: parse recorded_at %q: %w", recordedText, err)
	}
	if rec.CreatedAt, err = time.Parse(time.RFC3339, createdText); err != nil {
		return Record{}, fmt.Errorf("history: parse created_at %q: %w", createdText, err)
	}
	rec.PatchEvaluated = patchEvaluated != 0
	rec.PatchPassed = patchPass != 0
	return rec, nil
}

// Get returns one record by id, or ErrNotFound.
func (s *Store) Get(ctx context.Context, id int64) (*Record, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("history: store is nil")
	}
	if id <= 0 {
		return nil, errors.New("history: id must be positive")
	}
	row := s.db.QueryRowContext(ctx, "SELECT "+selectColumns+" FROM verifications WHERE id = ?", id)
	rec, err := scanRecord(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("history: get %d: %w", id, err)
	}
	return &rec, nil
}

// List returns records matching f, newest recorded first (then newest id).
// Limit defaults to DefaultListLimit and is bounded by MaxListLimit.
func (s *Store) List(ctx context.Context, f Filter) ([]Record, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("history: store is nil")
	}
	if f.Verdict != "" && !KnownVerdict(f.Verdict) {
		return nil, fmt.Errorf("history: unknown verdict filter %q", f.Verdict)
	}
	if f.ReportSHA256 != "" && !hex64RE.MatchString(f.ReportSHA256) {
		return nil, fmt.Errorf("history: report_sha256 filter %q must be 64 lowercase hex characters", f.ReportSHA256)
	}
	if f.Since != nil && f.Until != nil && f.Since.After(*f.Until) {
		return nil, errors.New("history: since must not be after until")
	}
	limit := f.Limit
	if limit == 0 {
		limit = DefaultListLimit
	}
	if limit < 1 || limit > MaxListLimit {
		return nil, fmt.Errorf("history: limit must be between 1 and %d, got %d", MaxListLimit, limit)
	}
	var (
		where []string
		args  []any
	)
	if f.Repo != "" {
		where = append(where, "repo = ?")
		args = append(args, f.Repo)
	}
	if f.ReportSHA256 != "" {
		where = append(where, "report_sha256 = ?")
		args = append(args, f.ReportSHA256)
	}
	if f.Verdict != "" {
		where = append(where, "verdict = ?")
		args = append(args, f.Verdict)
	}
	if f.Since != nil {
		where = append(where, "recorded_unix >= ?")
		args = append(args, f.Since.UTC().Unix())
	}
	if f.Until != nil {
		where = append(where, "recorded_unix <= ?")
		args = append(args, f.Until.UTC().Unix())
	}
	query := "SELECT " + selectColumns + " FROM verifications"
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	query += " ORDER BY recorded_unix DESC, id DESC LIMIT ?"
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("history: list: %w", err)
	}
	defer rows.Close()
	records := make([]Record, 0)
	for rows.Next() {
		rec, scanErr := scanRecord(rows)
		if scanErr != nil {
			return nil, fmt.Errorf("history: scan record: %w", scanErr)
		}
		records = append(records, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("history: iterate records: %w", err)
	}
	return records, nil
}

// DeleteOlderThan removes records recorded strictly before cutoff and returns
// the number removed. It never deletes bundle files or logs.
func (s *Store) DeleteOlderThan(ctx context.Context, cutoff time.Time) (int64, error) {
	if s == nil || s.db == nil {
		return 0, errors.New("history: store is nil")
	}
	if cutoff.IsZero() {
		return 0, errors.New("history: cutoff must not be zero")
	}
	res, err := s.db.ExecContext(ctx, "DELETE FROM verifications WHERE recorded_unix < ?", cutoff.UTC().Unix())
	if err != nil {
		return 0, fmt.Errorf("history: prune: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("history: prune row count: %w", err)
	}
	return n, nil
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}
