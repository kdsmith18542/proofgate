// Package model contains the domain types shared across ProofGate.
//
// The JSON tags on Bundle mirror schemas/evidence-bundle.schema.json (0.1.0).
// Do not add fields to Bundle or its child structs without versioning the
// evidence-bundle schema first.
package model

const SchemaVersion = "0.1.0"

// Verdicts. These are the exact, deliberately narrow words used in reports.
const (
	VerdictReproduced       = "reproduced"
	VerdictNotReproduced    = "not_reproduced"
	VerdictNeedsInformation = "needs_information"
	VerdictInconclusive     = "inconclusive"
)

// Run phases.
const (
	PhaseBefore = "before"
	PhaseAfter  = "after"
)

// Per-run outcomes.
const (
	OutcomeVulnerableSignal   = "vulnerable_signal"
	OutcomeNoVulnerableSignal = "no_vulnerable_signal"
	OutcomeTimeout            = "timeout"
	OutcomeError              = "error"
)

// Recipe kinds.
const (
	RecipeShell   = "shell"
	RecipeGoTest  = "go_test"
	RecipeCommand = "command"
)

// Report source channels accepted by the evidence-bundle schema.
const (
	SourceGitHubAdvisory = "github_advisory"
	SourceIssue          = "issue"
	SourceBugBounty      = "bug_bounty"
	SourceScanner        = "scanner"
	SourceAPI            = "api"
	SourceManual         = "manual"
)

// Signing schemes accepted by the evidence-bundle schema.
const (
	// SignatureEd25519 is the classical Ed25519-only scheme implemented here.
	SignatureEd25519 = "ed25519"
	// SignatureHybridEd25519MLDSA65 is the hybrid AND composition of Ed25519
	// and ML-DSA-65: both signatures must verify. The signature bytes are the
	// 64-byte Ed25519 signature followed by the 3309-byte ML-DSA-65 signature,
	// both over a domain-separated signing payload.
	SignatureHybridEd25519MLDSA65 = "ed25519+ml-dsa-65"
)

// Generator identifies the program that produced a bundle.
type Generator struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Commit  string `json:"commit,omitempty"`
}

// Subject identifies the repository revisions and image being verified.
type Subject struct {
	Repo            string `json:"repo"`
	BaseCommit      string `json:"base_commit"`
	HeadCommit      string `json:"head_commit,omitempty"`
	BaseImageDigest string `json:"base_image_digest,omitempty"`
}

// Claim is the normalized vulnerability claim extracted from a report.
type Claim struct {
	Summary      string `json:"summary"`
	Source       string `json:"source"`
	ReportURL    string `json:"report_url,omitempty"`
	ReportSHA256 string `json:"report_sha256,omitempty"`
}

// Limits are the recorded runtime limits for a verification.
type Limits struct {
	TimeoutSeconds int `json:"timeout_seconds"`
	MemoryMB       int `json:"memory_mb"`
	CPUMillis      int `json:"cpu_millis"`
}

// Environment records where and how the reproducer ran.
type Environment struct {
	Runner    string  `json:"runner"`
	Isolation string  `json:"isolation"`
	Network   string  `json:"network"`
	OS        string  `json:"os"`
	Arch      string  `json:"arch"`
	Limits    *Limits `json:"limits,omitempty"`
}

// Recipe is the normalized reproduction command and its expected exit codes.
type Recipe struct {
	Type                   string   `json:"type"`
	Command                []string `json:"command"`
	RunsPerPhase           int      `json:"runs_per_phase"`
	WorkingDir             string   `json:"working_dir,omitempty"`
	ExpectedBeforeExitCode int      `json:"expected_before_exit_code"`
	ExpectedAfterExitCode  int      `json:"expected_after_exit_code"`
}

// Run records one execution of the recipe in one phase.
type Run struct {
	Phase      string `json:"phase"`
	Index      int    `json:"index"`
	ExitCode   int    `json:"exit_code"`
	DurationMS int64  `json:"duration_ms"`
	Outcome    string `json:"outcome"`
	Signal     string `json:"signal,omitempty"`
	StartedAt  string `json:"started_at,omitempty"`
	LogExcerpt string `json:"log_excerpt,omitempty"`
	LogSHA256  string `json:"log_sha256,omitempty"`
}

// PatchCheck records whether a candidate patch was evaluated and passed.
type PatchCheck struct {
	Evaluated  bool   `json:"evaluated"`
	Passed     bool   `json:"passed"`
	BaseCommit string `json:"base_commit,omitempty"`
	HeadCommit string `json:"head_commit,omitempty"`
	Note       string `json:"note,omitempty"`
}

// Artifact describes a file shipped alongside the bundle.
type Artifact struct {
	Path        string `json:"path"`
	SHA256      string `json:"sha256"`
	MediaType   string `json:"media_type"`
	SizeBytes   int64  `json:"size_bytes"`
	Redacted    bool   `json:"redacted"`
	Description string `json:"description,omitempty"`
}

// Signature is an optional detached-signature block carried in the bundle.
type Signature struct {
	Scheme       string `json:"scheme"`
	SignatureB64 string `json:"signature_b64"`
	KeyID        string `json:"key_id,omitempty"`
	SignedAt     string `json:"signed_at,omitempty"`
}

// Bundle is the signed or signable evidence record described by schema 0.1.0.
type Bundle struct {
	SchemaVersion string      `json:"schema_version"`
	BundleID      string      `json:"bundle_id"`
	CreatedAt     string      `json:"created_at"`
	Generator     Generator   `json:"generator"`
	Subject       Subject     `json:"subject"`
	Claim         Claim       `json:"claim"`
	Verdict       string      `json:"verdict"`
	Environment   Environment `json:"environment"`
	Recipe        Recipe      `json:"recipe"`
	Runs          []Run       `json:"runs"`
	PatchCheck    *PatchCheck `json:"patch_check,omitempty"`
	Artifacts     []Artifact  `json:"artifacts"`
	Limitations   []string    `json:"limitations"`
	Signature     *Signature  `json:"signature,omitempty"`
}
