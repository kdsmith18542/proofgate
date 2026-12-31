package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"proofgate/internal/config"
	"proofgate/internal/history"
	"proofgate/internal/model"
)

func runHistory(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return runHistoryList(ctx, nil, stdout, stderr)
	}
	if args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		printHistoryUsage(stdout)
		return ExitOK
	}
	switch args[0] {
	case "list":
		return runHistoryList(ctx, args[1:], stdout, stderr)
	case "show":
		return runHistoryShow(ctx, args[1:], stdout, stderr)
	case "prune":
		return runHistoryPrune(ctx, args[1:], stdout, stderr)
	default:
		return usageError(stderr, "history: unknown subcommand %q (want \"list\", \"show\" or \"prune\")", args[0])
	}
}

func resolveHistoryDB(dbFlag, configPath string) (string, error) {
	if dbFlag != "" {
		return dbFlag, nil
	}
	cfg, _, _, err := config.Lookup(".", configPath)
	if err != nil {
		return "", err
	}
	if cfg.HistoryPath == "" {
		return "", errors.New("history is disabled (history_path is empty); pass --db PATH")
	}
	return cfg.HistoryPath, nil
}

func runHistoryList(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if hasHelpFlag(args) {
		printHistoryUsage(stdout)
		return ExitOK
	}
	fs := flag.NewFlagSet("proofgate history list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { printHistoryUsage(fs.Output()) }
	var (
		dbPath, configPath string
		repo, reportSHA    string
		verdict            string
		sinceRaw, untilRaw string
		limit              int
		jsonOut            bool
	)
	fs.StringVar(&dbPath, "db", "", "SQLite history database path (default: config history_path)")
	fs.StringVar(&configPath, "config", "", "YAML config path for the default history_path")
	fs.StringVar(&repo, "repo", "", "filter by exact subject repository")
	fs.StringVar(&reportSHA, "report-sha256", "", "filter by report SHA-256 fingerprint")
	fs.StringVar(&verdict, "verdict", "", "filter by verdict")
	fs.StringVar(&sinceRaw, "since", "", "include records recorded at/after this UTC time (RFC3339 or YYYY-MM-DD)")
	fs.StringVar(&untilRaw, "until", "", "include records recorded at/before this UTC time (RFC3339 or YYYY-MM-DD)")
	fs.IntVar(&limit, "limit", 20, "maximum rows to return (1-500)")
	fs.BoolVar(&jsonOut, "json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitError
	}
	if fs.NArg() > 0 {
		return usageError(stderr, "history list: unexpected positional argument %q", fs.Arg(0))
	}
	if limit < 1 || limit > history.MaxListLimit {
		return usageError(stderr, "history list: --limit must be between 1 and %d, got %d", history.MaxListLimit, limit)
	}
	filter := history.Filter{
		Repo:         repo,
		ReportSHA256: reportSHA,
		Verdict:      verdict,
		Limit:        limit,
	}
	if sinceRaw != "" {
		t, err := parseHistoryBound(sinceRaw, false)
		if err != nil {
			return usageError(stderr, "history list: --since: %v", err)
		}
		filter.Since = &t
	}
	if untilRaw != "" {
		t, err := parseHistoryBound(untilRaw, true)
		if err != nil {
			return usageError(stderr, "history list: --until: %v", err)
		}
		filter.Until = &t
	}
	resolved, err := resolveHistoryDB(dbPath, configPath)
	if err != nil {
		return usageError(stderr, "history list: %v", err)
	}
	store, err := history.Open(resolved)
	if err != nil {
		return usageError(stderr, "history list: %v", err)
	}
	defer store.Close()
	rows, err := store.List(ctx, filter)
	if err != nil {
		return usageError(stderr, "history list: %v", err)
	}
	if jsonOut {
		if err := writeJSON(stdout, rows); err != nil {
			return usageError(stderr, "history list: write JSON: %v", err)
		}
		return ExitOK
	}
	if len(rows) == 0 {
		fmt.Fprintln(stdout, "No history records found.")
		return ExitOK
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tRECORDED (UTC)\tVERDICT\tREPO\tREPORT\tBUNDLE\tPATCH")
	for _, r := range rows {
		patch := "-"
		if r.PatchEvaluated {
			if r.PatchPassed {
				patch = "passed"
			} else {
				patch = "not passed"
			}
		}
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%s\n",
			r.ID, r.RecordedAt.UTC().Format(time.RFC3339), r.Verdict, r.Repo,
			shortHistoryHash(r.ReportSHA256), shortHistoryHash(r.BundleID), patch)
	}
	_ = tw.Flush()
	fmt.Fprintf(stdout, "\n%d record(s). Use \"proofgate history show ID\" for details.\n", len(rows))
	return ExitOK
}

func runHistoryShow(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var dbPath, configPath string
	jsonOut := false
	idArg := ""
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-h" || arg == "--help":
			printHistoryUsage(stdout)
			return ExitOK
		case arg == "--json":
			jsonOut = true
		case arg == "--db" || arg == "--config":
			if i+1 >= len(args) {
				return usageError(stderr, "history show: %s requires a value", arg)
			}
			i++
			if arg == "--db" {
				dbPath = args[i]
			} else {
				configPath = args[i]
			}
		case strings.HasPrefix(arg, "--db="):
			dbPath = strings.TrimPrefix(arg, "--db=")
		case strings.HasPrefix(arg, "--config="):
			configPath = strings.TrimPrefix(arg, "--config=")
		case strings.HasPrefix(arg, "-") && arg != "-":
			return usageError(stderr, "history show: unknown flag %q", arg)
		default:
			if idArg != "" {
				return usageError(stderr, "history show requires exactly one numeric ID")
			}
			idArg = arg
		}
	}
	if idArg == "" {
		return usageError(stderr, "history show requires exactly one numeric ID")
	}
	id, err := strconv.ParseInt(idArg, 10, 64)
	if err != nil || id <= 0 {
		return usageError(stderr, "history show: invalid ID %q", idArg)
	}
	resolved, err := resolveHistoryDB(dbPath, configPath)
	if err != nil {
		return usageError(stderr, "history show: %v", err)
	}
	store, err := history.Open(resolved)
	if err != nil {
		return usageError(stderr, "history show: %v", err)
	}
	defer store.Close()
	rec, err := store.Get(ctx, id)
	if errors.Is(err, history.ErrNotFound) {
		return usageError(stderr, "history show: record #%d was not found in %s", id, resolved)
	}
	if err != nil {
		return usageError(stderr, "history show: %v", err)
	}
	if jsonOut {
		if err := writeJSON(stdout, rec); err != nil {
			return usageError(stderr, "history show: write JSON: %v", err)
		}
		return ExitOK
	}
	fmt.Fprintf(stdout, "ID: %d\n", rec.ID)
	fmt.Fprintf(stdout, "Recorded at: %s\n", rec.RecordedAt.UTC().Format(time.RFC3339))
	fmt.Fprintf(stdout, "Created at: %s\n", rec.CreatedAt.UTC().Format(time.RFC3339))
	fmt.Fprintf(stdout, "Verdict: %s\n", rec.Verdict)
	fmt.Fprintf(stdout, "Repository: %s\n", rec.Repo)
	fmt.Fprintf(stdout, "Base commit: %s\n", rec.BaseCommit)
	if rec.HeadCommit != "" {
		fmt.Fprintf(stdout, "Patched commit: %s\n", rec.HeadCommit)
	}
	fmt.Fprintf(stdout, "Report SHA-256: %s\n", rec.ReportSHA256)
	fmt.Fprintf(stdout, "Bundle ID: %s\n", rec.BundleID)
	fmt.Fprintf(stdout, "Patch evaluated: %t\n", rec.PatchEvaluated)
	fmt.Fprintf(stdout, "Patch passed: %t\n", rec.PatchPassed)
	fmt.Fprintf(stdout, "Bundle: %s\n", rec.BundlePath)
	return ExitOK
}

func runHistoryPrune(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if hasHelpFlag(args) {
		printHistoryUsage(stdout)
		return ExitOK
	}
	fs := flag.NewFlagSet("proofgate history prune", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { printHistoryUsage(fs.Output()) }
	var dbPath, configPath string
	olderThanDays := 0
	jsonOut := false
	fs.StringVar(&dbPath, "db", "", "SQLite history database path (default: config history_path)")
	fs.StringVar(&configPath, "config", "", "YAML config path for the default history_path")
	fs.IntVar(&olderThanDays, "older-than-days", 0, "delete history records recorded more than this many days ago (required, >= 1)")
	fs.BoolVar(&jsonOut, "json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitError
	}
	if fs.NArg() > 0 {
		return usageError(stderr, "history prune: unexpected positional argument %q", fs.Arg(0))
	}
	if olderThanDays < 1 {
		return usageError(stderr, "history prune requires --older-than-days N with N >= 1")
	}
	resolved, err := resolveHistoryDB(dbPath, configPath)
	if err != nil {
		return usageError(stderr, "history prune: %v", err)
	}
	store, err := history.Open(resolved)
	if err != nil {
		return usageError(stderr, "history prune: %v", err)
	}
	defer store.Close()
	cutoff := time.Now().UTC().AddDate(0, 0, -olderThanDays)
	deleted, err := store.DeleteOlderThan(ctx, cutoff)
	if err != nil {
		return usageError(stderr, "history prune: %v", err)
	}
	if jsonOut {
		if err := writeJSON(stdout, map[string]any{
			"deleted":    deleted,
			"cutoff":     cutoff.Format(time.RFC3339),
			"older_days": olderThanDays,
			"database":   store.Path(),
		}); err != nil {
			return usageError(stderr, "history prune: write JSON: %v", err)
		}
		return ExitOK
	}
	fmt.Fprintf(stdout, "Deleted %d history record(s) recorded before %s.\n", deleted, cutoff.Format(time.RFC3339))
	fmt.Fprintln(stdout, "Bundle files and logs were not deleted; manage those separately or use the action's retention-days input.")
	return ExitOK
}

// parseHistoryBound accepts RFC3339 timestamps or YYYY-MM-DD dates in UTC. A
// date-only --until covers the whole UTC day (23:59:59).
func parseHistoryBound(value string, endOfDay bool) (time.Time, error) {
	s := strings.TrimSpace(value)
	if s == "" {
		return time.Time{}, errors.New("value is empty")
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC(), nil
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		t = t.UTC()
		if endOfDay {
			t = t.Add(24*time.Hour - time.Second)
		}
		return t, nil
	}
	return time.Time{}, fmt.Errorf("invalid date/time %q; use RFC3339 (for example 2026-12-16T05:00:00Z) or YYYY-MM-DD", value)
}

func shortHistoryHash(hash string) string {
	if len(hash) > 12 {
		return hash[:12]
	}
	return hash
}

// recordVerification stores completed-verification metadata in local history.
// A history failure is a visible warning, not a lost verification: the
// evidence bundle has already been written and remains authoritative.
func recordVerification(ctx context.Context, cfg config.Config, disabled bool, bundle *model.Bundle, bundlePath string, now time.Time, stderr io.Writer) (int64, string) {
	if disabled {
		return 0, ""
	}
	if cfg.HistoryPath == "" {
		return 0, ""
	}
	store, err := history.Open(cfg.HistoryPath)
	if err != nil {
		fmt.Fprintf(stderr, "proofgate: warning: local history was not recorded: %v\n", err)
		return 0, ""
	}
	defer store.Close()
	created, err := time.Parse(time.RFC3339, bundle.CreatedAt)
	if err != nil {
		created = now
	}
	rec := history.Record{
		RecordedAt:   now.UTC(),
		CreatedAt:    created.UTC(),
		Repo:         bundle.Subject.Repo,
		BaseCommit:   bundle.Subject.BaseCommit,
		HeadCommit:   bundle.Subject.HeadCommit,
		ReportSHA256: bundle.Claim.ReportSHA256,
		BundleID:     bundle.BundleID,
		Verdict:      bundle.Verdict,
		BundlePath:   bundlePath,
	}
	if bundle.PatchCheck != nil {
		rec.PatchEvaluated = bundle.PatchCheck.Evaluated
		rec.PatchPassed = bundle.PatchCheck.Passed
	}
	id, err := store.Add(ctx, rec)
	if err != nil {
		fmt.Fprintf(stderr, "proofgate: warning: local history was not recorded: %v\n", err)
		return 0, ""
	}
	if cfg.RetentionDays > 0 {
		if n, pruneErr := store.DeleteOlderThan(ctx, now.UTC().AddDate(0, 0, -cfg.RetentionDays)); pruneErr != nil {
			fmt.Fprintf(stderr, "proofgate: warning: history retention cleanup failed: %v\n", pruneErr)
		} else if n > 0 {
			fmt.Fprintf(stderr, "proofgate: pruned %d history record(s) older than %d days\n", n, cfg.RetentionDays)
		}
	}
	return id, cfg.HistoryPath
}
