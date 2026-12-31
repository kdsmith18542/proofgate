package evidence

import (
	"time"

	"proofgate/internal/model"
	"proofgate/internal/redact"
)

const (
	// DefaultLogExcerptBytes is used when BuildInput.LogExcerptBytes is zero.
	DefaultLogExcerptBytes = 4096

	// RedactedPlaceholder replaces recognised secrets in stored logs.
	RedactedPlaceholder = redact.Placeholder

	// TruncationMarker is appended to a stored log when the runner reported
	// that the log was truncated. It is followed by a newline. The exact text
	// is part of the stored bytes and therefore of their SHA-256.
	TruncationMarker = "[proofgate: log truncated by the runner; subsequent output was not captured]"

	// TruncationLimitation is added once to bundle.limitations when any run
	// reported LogTruncated, unless the caller already supplied that exact
	// limitation.
	TruncationLimitation = "One or more run logs were truncated by the runner before this bundle was built; the stored logs and excerpts do not contain the omitted output."

	// DefaultLimitation is added when the caller supplied no limitations (and
	// no truncation limitation was added). Limitations are mandatory because a
	// bundle states only what was observed under the recorded conditions.
	DefaultLimitation = "This bundle records only what was observed under the recorded environment, recipe and limits; it does not by itself establish exploitability or the absence of other vulnerabilities."
)

// Unexported names used for bundle files and log paths.
const (
	bundleJSONName = "bundle.json"
	bundleMDName   = "bundle.md"
	logsDir        = "logs"
)

// RunInput is one observed execution of the recipe in one phase, as supplied
// to [Build].
//
// Log is the captured (possibly truncated) output. Build never executes
// anything and never mutates the supplied bytes: it copies, redacts and stores
// them. StartedAt may be zero; the bundle then omits started_at. All other
// fields are recorded as given, and their validity is checked by the schema
// when the bundle is sealed.
type RunInput struct {
	Phase        string
	Index        int
	ExitCode     int
	DurationMS   int64
	StartedAt    time.Time
	Outcome      string
	Signal       string
	Log          []byte
	LogTruncated bool
}

// BuildLogInput is optional bounded output from an explicit sandbox image
// build or pull. When supplied to [Build], it is redacted and stored as
// "logs/build.log" with a matching artifact entry.
type BuildLogInput struct {
	Data        []byte
	Truncated   bool
	Description string
	// Redacted declares that the caller already redacted Data before passing
	// it (for example the assistant log, which is redacted as it is built).
	// Build still applies its own redaction rules and marks the artifact
	// Redacted when either pass changed bytes or Redacted is true.
	Redacted bool
}

// BuildInput is everything needed to build an unsigned, unsealed evidence
// bundle. Fields map one-to-one onto the 0.1.0 bundle schema, except the
// optional BuildLog and AssistLog values, which become log artifacts.
//
// CreatedAt defaults to the current UTC time when zero. LogExcerptBytes
// defaults to [DefaultLogExcerptBytes] when zero and must not be negative.
// Limitations must contain no empty or whitespace-only entries; if empty, a
// general limitation (and any truncation limitation) is added automatically.
type BuildInput struct {
	Generator       model.Generator
	Subject         model.Subject
	Claim           model.Claim
	Verdict         string
	Environment     model.Environment
	Recipe          model.Recipe
	Runs            []RunInput
	PatchCheck      *model.PatchCheck
	Limitations     []string
	CreatedAt       time.Time
	LogExcerptBytes int
	BuildLog        *BuildLogInput
	// AssistLog is optional output from an explicitly enabled assistant
	// exploration session. When supplied it is stored as "logs/assist.log".
	AssistLog *BuildLogInput
}

// Built is the result of [Build]: the unsealed bundle and the log files that
// belong with it, keyed by their slash-separated path relative to the bundle
// directory (for example "logs/before-1.log").
//
// Files contains only the run logs; bundle.json and bundle.md are rendered by
// [Built.Write] and are never present in Files. Artifact entries for the logs
// are appended to Bundle.Artifacts by Build. A caller may append additional
// (external) artifacts to Bundle.Artifacts, but every path in Files must be
// declared by an artifact entry or Write refuses to write it.
type Built struct {
	Bundle *model.Bundle
	Files  map[string][]byte
}
