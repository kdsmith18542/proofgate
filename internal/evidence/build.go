package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"proofgate/internal/model"
)

// Build turns observed run results into an unsigned, unsealed evidence bundle
// and the log files that belong with it.
//
// Build never executes anything and never writes to disk. It:
//
//   - validates the structural inputs it needs: at least one run, a known
//     verdict, phases before/after, positive indexes, no duplicate
//     (phase, index) pairs, non-negative LogExcerptBytes, and non-empty
//     limitation entries;
//   - redacts secrets from each run log (best-effort; see redact.go), appends
//     a truncation marker when the runner reported truncation, stores the
//     resulting bytes in Built.Files under "logs/<phase>-<index>.log", and
//     records SHA-256, size, media type "text/plain", Redacted and a
//     description in a matching model.Artifact;
//   - copies run data in input order and sets each run's log_sha256 from the
//     stored bytes, started_at in UTC RFC 3339 (omitted for a zero time) and
//     log_excerpt to the first LogExcerptBytes bytes (default 4096) of the
//     stored log, decoded safely as valid UTF-8;
//   - normalises CreatedAt to UTC RFC 3339 (defaulting to now when zero);
//   - ensures limitations is non-empty: caller entries are kept verbatim, a
//     truncation limitation is added once when any run was truncated, and a
//     general default is added if nothing would otherwise be present.
//
// BundleID and Signature are intentionally left empty: Bundle is not valid
// against the schema until the caller runs Seal, then optionally Sign, then
// Write. Build errors are returned for the structural problems it checks;
// remaining schema problems (empty generator name, bad commit hash, unknown
// outcome and so on) are reported by Seal.
//
// Logs are hostile data. The redactor is best-effort and is not a substitute
// for not giving secrets to untrusted code.
func Build(in BuildInput) (*Built, error) {
	if len(in.Runs) == 0 {
		return nil, errors.New("evidence: build requires at least one run")
	}
	if in.LogExcerptBytes < 0 {
		return nil, fmt.Errorf("evidence: LogExcerptBytes must not be negative (got %d)", in.LogExcerptBytes)
	}
	excerptBytes := in.LogExcerptBytes
	if excerptBytes == 0 {
		excerptBytes = DefaultLogExcerptBytes
	}
	switch in.Verdict {
	case model.VerdictReproduced, model.VerdictNotReproduced, model.VerdictNeedsInformation, model.VerdictInconclusive:
	case "":
		return nil, errors.New("evidence: verdict is required")
	default:
		return nil, fmt.Errorf("evidence: invalid verdict %q", in.Verdict)
	}

	createdAt := in.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}

	// Deep-copy slices and pointers owned by the caller so later mutation of
	// the input cannot silently change an already-built bundle.
	environment := in.Environment
	if in.Environment.Limits != nil {
		limits := *in.Environment.Limits
		environment.Limits = &limits
	}
	recipe := in.Recipe
	if in.Recipe.Command != nil {
		recipe.Command = append([]string(nil), in.Recipe.Command...)
	}
	var patchCheck *model.PatchCheck
	if in.PatchCheck != nil {
		pc := *in.PatchCheck
		patchCheck = &pc
	}

	runs := make([]model.Run, 0, len(in.Runs))
	artifacts := make([]model.Artifact, 0, len(in.Runs)+2)
	files := make(map[string][]byte, len(in.Runs)+2)
	seen := make(map[string]struct{}, len(in.Runs))
	anyTruncated := false

	for i, run := range in.Runs {
		if run.Phase != model.PhaseBefore && run.Phase != model.PhaseAfter {
			return nil, fmt.Errorf("evidence: run %d has invalid phase %q (want %q or %q)", i, run.Phase, model.PhaseBefore, model.PhaseAfter)
		}
		if run.Index <= 0 {
			return nil, fmt.Errorf("evidence: run %d has invalid index %d (indexes start at 1)", i, run.Index)
		}
		runKey := run.Phase + "-" + strconv.Itoa(run.Index)
		if _, duplicate := seen[runKey]; duplicate {
			return nil, fmt.Errorf("evidence: duplicate run for phase %q, index %d", run.Phase, run.Index)
		}
		seen[runKey] = struct{}{}

		// Redact a private copy, then append the truncation marker (if any).
		// Everything downstream -- hash, size, excerpt, stored file -- is
		// computed from these final stored bytes.
		stored, redacted := redactLog(run.Log)
		if run.LogTruncated {
			anyTruncated = true
			stored = appendTruncationMarker(stored)
		}
		logPath := logsDir + "/" + runKey + ".log"
		sum := sha256.Sum256(stored)
		logSHA := hex.EncodeToString(sum[:])

		startedAt := ""
		if !run.StartedAt.IsZero() {
			startedAt = run.StartedAt.UTC().Format(time.RFC3339)
		}

		runs = append(runs, model.Run{
			Phase:      run.Phase,
			Index:      run.Index,
			ExitCode:   run.ExitCode,
			DurationMS: run.DurationMS,
			Outcome:    run.Outcome,
			Signal:     run.Signal,
			StartedAt:  startedAt,
			LogExcerpt: safeUTF8Excerpt(stored, excerptBytes),
			LogSHA256:  logSHA,
		})
		files[logPath] = stored

		flags := make([]string, 0, 2)
		if redacted {
			flags = append(flags, "redacted")
		}
		if run.LogTruncated {
			flags = append(flags, "truncated by runner")
		}
		description := fmt.Sprintf("Log output from %s phase, run %d", run.Phase, run.Index)
		if len(flags) > 0 {
			description += " (" + strings.Join(flags, "; ") + ")"
		}
		artifacts = append(artifacts, model.Artifact{
			Path:        logPath,
			SHA256:      logSHA,
			MediaType:   "text/plain",
			SizeBytes:   int64(len(stored)),
			Redacted:    redacted,
			Description: description,
		})
	}

	addOptionalLog := func(path string, input *BuildLogInput, defaultDescription string) {
		if input == nil {
			return
		}
		stored, redacted := redactLog(input.Data)
		if input.Redacted {
			redacted = true
		}
		if input.Truncated {
			anyTruncated = true
			stored = appendTruncationMarker(stored)
		}
		sum := sha256.Sum256(stored)
		logSHA := hex.EncodeToString(sum[:])
		description := input.Description
		if strings.TrimSpace(description) == "" {
			description = defaultDescription
		}
		var flags []string
		if redacted {
			flags = append(flags, "redacted")
		}
		if input.Truncated {
			flags = append(flags, "truncated by runner")
		}
		if len(flags) > 0 {
			description += " (" + strings.Join(flags, "; ") + ")"
		}
		files[path] = stored
		artifacts = append(artifacts, model.Artifact{
			Path:        path,
			SHA256:      logSHA,
			MediaType:   "text/plain",
			SizeBytes:   int64(len(stored)),
			Redacted:    redacted,
			Description: description,
		})
	}
	addOptionalLog(logsDir+"/build.log", in.BuildLog, "Output of sandbox image preparation")
	addOptionalLog(logsDir+"/assist.log", in.AssistLog, "Output of agent-assisted completion")

	limitations := make([]string, 0, len(in.Limitations)+2)
	for i, limitation := range in.Limitations {
		if strings.TrimSpace(limitation) == "" {
			return nil, fmt.Errorf("evidence: limitation %d is empty", i)
		}
		limitations = append(limitations, limitation)
	}
	if anyTruncated && !containsLimitation(limitations, TruncationLimitation) {
		limitations = append(limitations, TruncationLimitation)
	}
	if len(limitations) == 0 {
		limitations = append(limitations, DefaultLimitation)
	}

	bundle := &model.Bundle{
		SchemaVersion: model.SchemaVersion,
		BundleID:      "", // set by Seal
		CreatedAt:     createdAt.UTC().Format(time.RFC3339),
		Generator:     in.Generator,
		Subject:       in.Subject,
		Claim:         in.Claim,
		Verdict:       in.Verdict,
		Environment:   environment,
		Recipe:        recipe,
		Runs:          runs,
		PatchCheck:    patchCheck,
		Artifacts:     artifacts,
		Limitations:   limitations,
		Signature:     nil,
	}
	return &Built{Bundle: bundle, Files: files}, nil
}

// appendTruncationMarker appends TruncationMarker as its own line to a copy
// of log. It never mutates log.
func appendTruncationMarker(log []byte) []byte {
	out := append([]byte(nil), log...)
	if len(out) > 0 && out[len(out)-1] != '\n' {
		out = append(out, '\n')
	}
	out = append(out, TruncationMarker...)
	out = append(out, '\n')
	return out
}

// safeUTF8Excerpt returns at most maxBytes leading bytes of data decoded safely
// as valid UTF-8.
//
// A multi-byte character cut by the byte limit is dropped rather than emitted
// partially. Invalid UTF-8 bytes within the prefix become the Unicode
// replacement character U+FFFD (which is three bytes when encoded, so the
// returned string can be longer than maxBytes in that case). The result is
// always valid UTF-8 and is safe to place in JSON and Markdown.
func safeUTF8Excerpt(data []byte, maxBytes int) string {
	if maxBytes <= 0 {
		maxBytes = DefaultLogExcerptBytes
	}
	if len(data) > maxBytes {
		data = data[:maxBytes]
	}
	var sb strings.Builder
	sb.Grow(len(data))
	for len(data) > 0 {
		if !utf8.FullRune(data) {
			// The byte cap sliced through a multi-byte encoding; stop before it.
			break
		}
		r, size := utf8.DecodeRune(data)
		sb.WriteRune(r)
		data = data[size:]
	}
	return sb.String()
}
