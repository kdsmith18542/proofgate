// Package ingest reads untrusted vulnerability reports and turns them into a
// normalized verification request.
//
// Four report encodings are supported and detected from the file content:
//
//   - FormatJSON: a normalized ProofGate JSON report with report_version,
//     claim, subject and recipe.
//   - FormatMarkdown: a Markdown document with an H1 and exactly one
//     ```proofgate fenced metadata block (YAML or JSON inside).
//   - FormatGitHubIssue: an exported GitHub issue payload (a REST issue object
//     or a webhook envelope with an "issue" object). Metadata is read from a
//     ```proofgate block in the issue body; source, summary, report_url and
//     repo fall back to the payload.
//   - FormatGitHubAdvisory: an exported GitHub advisory payload (a flat REST
//     advisory object). Metadata is read from a ```proofgate block in the
//     description, with the same payload fallbacks.
//
// ParseFile never executes report content and never makes a network request:
// report_url is validated and recorded, not fetched. Every content problem
// (empty or oversized file, malformed JSON/YAML, missing or unknown fields,
// bad URLs, sources, commits, recipes or images) is reported as an error
// wrapping ErrIncomplete. Failures to read the file at all (for example a
// missing path) are returned as ordinary errors so callers can tell an
// unreadable path from a report that needs more information.
//
// Parsing is strict. Unknown fields are rejected in normalized reports and in
// ```proofgate metadata blocks; JSON object keys must be unique; a metadata
// block must be a single JSON value or YAML document; files must be valid
// UTF-8 without NUL bytes and at most 4 MiB. The raw file bytes are hashed
// verbatim into Claim.ReportSHA256; a hash supplied inside a report is never
// trusted and is rejected as an unknown field.
//
// Reports are hostile data. Nothing here starts a process, resolves a URL,
// reads a referenced file or interprets report text as instructions.
package ingest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"proofgate/internal/imagepin"
	"proofgate/internal/model"
	"proofgate/internal/recipe"
)

// ReportVersion is the only report_version this build understands. The field
// is optional; when present it must equal ReportVersion.
const ReportVersion = 1

// Report formats reported in Report.Format.
const (
	// FormatJSON is a normalized ProofGate JSON report.
	FormatJSON = "json"
	// FormatMarkdown is a Markdown report with a ```proofgate metadata block.
	FormatMarkdown = "markdown"
	// FormatGitHubIssue is an exported GitHub issue payload.
	FormatGitHubIssue = "github_issue"
	// FormatGitHubAdvisory is an exported GitHub advisory payload.
	FormatGitHubAdvisory = "github_advisory"
)

// maxReportBytes caps the size of a report file read into memory. It is large
// enough for a detailed written report and small enough that hashing and
// strict parsing of hostile input stay bounded.
const maxReportBytes = 4 << 20

// ErrIncomplete marks report content that cannot be turned into a complete
// verification request: malformed syntax, missing required fields, an
// unsupported report_version, an invalid URL, source, commit, recipe or image,
// or an empty or oversized report. Errors from ParseFile caused by report
// content wrap ErrIncomplete; test with errors.Is. File I/O failures do not
// wrap it.
var ErrIncomplete = errors.New("incomplete or invalid report")

// utf8BOM is stripped before format detection and parsing. It is still
// included in the hash of the raw bytes.
var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// commitHashRE mirrors the commit pattern in schemas/evidence-bundle.schema.json.
var commitHashRE = regexp.MustCompile(`^[a-f0-9]{7,64}$`)

// Report is a normalized verification request produced from one report file.
//
// Claim and Subject are ready to record in an evidence bundle. Recipe is the
// raw report recipe (its omitted optional values remain zero/nil); call
// recipe.Normalize to apply defaults and obtain the model.Recipe the runner
// should execute. BaseImage is the parsed digest-pinned reference and is the
// zero value when the report did not supply subject.base_image; when present
// its digest is also in Subject.BaseImageDigest. RawSHA256 is the lowercase
// hex SHA-256 of the raw report bytes and always equals Claim.ReportSHA256.
type Report struct {
	Claim     model.Claim
	Subject   model.Subject
	BaseImage imagepin.Ref
	Recipe    recipe.Input
	RawSHA256 string
	Format    string
	// RecipePresent reports whether the report supplied a recipe metadata
	// field. It is always true for reports parsed with the default ParseFile;
	// ParseFileWithOptions may allow a missing recipe for agent-assisted
	// completion, in which case Recipe is the zero value and RecipePresent is
	// false.
	RecipePresent bool
	// RawText is a copy of the raw report bytes that were hashed into
	// RawSHA256. Report content is untrusted data; callers must not treat it
	// as instructions.
	RawText []byte
}

// ParseOptions controls optional ingestion behavior. The zero value is the
// strict default used by ParseFile: every report must contain a valid recipe.
type ParseOptions struct {
	// AllowMissingRecipe permits a report to omit its recipe metadata so a
	// caller such as explicitly enabled agent-assisted completion can attempt
	// to propose one. A recipe that is present must still be valid. Claim and
	// subject remain mandatory and strictly validated.
	AllowMissingRecipe bool
}

// fallbacks are the values an adapter can supply when the report metadata
// leaves the corresponding field out.
type fallbacks struct {
	summary   string
	source    string
	reportURL string
	repo      string
}

// ParseFile reads path as UTF-8 report text and parses it into a Report. The
// format is detected from content (see the package documentation). See
// ErrIncomplete for how content and I/O failures are reported.
func ParseFile(path string) (*Report, error) {
	return ParseFileWithOptions(path, ParseOptions{})
}

// ParseFileWithOptions is ParseFile with explicit options. See ParseOptions.
func ParseFileWithOptions(path string, opts ParseOptions) (*Report, error) {
	raw, err := readReportFile(path)
	if err != nil {
		return nil, err
	}
	return parseReportWithOptions(raw, opts)
}

// readReportFile reads at most maxReportBytes from path. Errors opening or
// reading the file are I/O errors and do not wrap ErrIncomplete; an
// oversized file is a content problem and does.
func readReportFile(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("read report: %w", err)
	}
	defer file.Close()

	raw, err := io.ReadAll(io.LimitReader(file, maxReportBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read report: %w", err)
	}
	if len(raw) > maxReportBytes {
		return nil, incomplete("report is larger than the %d-byte limit", maxReportBytes)
	}
	return raw, nil
}

// parseReport detects the format of raw and builds the normalized Report. raw
// is the untouched file content and is what gets hashed.
func parseReport(raw []byte) (*Report, error) {
	return parseReportWithOptions(raw, ParseOptions{})
}

func parseReportWithOptions(raw []byte, opts ParseOptions) (*Report, error) {
	if len(raw) == 0 {
		return nil, incomplete("report is empty")
	}
	if !utf8.Valid(raw) {
		return nil, incomplete("report is not valid UTF-8 text")
	}
	if bytes.IndexByte(raw, 0) >= 0 {
		return nil, incomplete("report contains a NUL byte")
	}

	body := bytes.TrimPrefix(raw, utf8BOM)
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, incomplete("report is empty")
	}

	var (
		format string
		doc    reportDoc
		fb     fallbacks
		err    error
	)
	switch trimmed[0] {
	case '{':
		format, doc, fb, err = decodeJSONReport(body)
	case '[':
		return nil, incomplete("top-level JSON value must be an object, not an array")
	default:
		format, doc, fb, err = decodeMarkdownReport(body)
	}
	if err != nil {
		return nil, err
	}
	return buildReport(raw, format, doc, fb, opts)
}

// decodeJSONReport classifies a JSON file as a normalized report, a GitHub
// issue payload or a GitHub advisory payload and decodes it. Unknown outer
// fields are allowed in GitHub payloads (they carry many fields ProofGate does
// not need), but unknown fields in a normalized report are rejected.
func decodeJSONReport(data []byte) (string, reportDoc, fallbacks, error) {
	if err := checkJSONDuplicates(data); err != nil {
		return "", reportDoc{}, fallbacks{}, incomplete("malformed JSON report: %v", err)
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(data, &probe); err != nil {
		return "", reportDoc{}, fallbacks{}, incomplete("malformed JSON report: %v", err)
	}

	// A normalized report is recognised by any of its four top-level keys. If
	// one is present the file is treated as a normalized report and everything
	// else (including unknown fields) is validated strictly.
	if _, ok := probe["report_version"]; ok || hasAnyKey(probe, "claim", "subject", "recipe") {
		var doc reportDoc
		if err := decodeJSONStrict(data, &doc, true); err != nil {
			return "", reportDoc{}, fallbacks{}, incomplete("malformed JSON report: %v", err)
		}
		return FormatJSON, doc, fallbacks{source: model.SourceManual}, nil
	}
	if looksLikeIssuePayload(probe) {
		doc, fb, err := decodeGitHubIssue(data)
		if err != nil {
			return "", reportDoc{}, fallbacks{}, err
		}
		return FormatGitHubIssue, doc, fb, nil
	}
	if looksLikeAdvisoryPayload(probe) {
		doc, fb, err := decodeGitHubAdvisory(data)
		if err != nil {
			return "", reportDoc{}, fallbacks{}, err
		}
		return FormatGitHubAdvisory, doc, fb, nil
	}
	return "", reportDoc{}, fallbacks{}, incomplete("unrecognized JSON report: expected a normalized proofgate report (claim, subject, recipe), a GitHub issue payload or a GitHub advisory payload")
}

// looksLikeIssuePayload recognises the issue shapes ProofGate supports: a
// nested webhook "issue" object, a top-level issue "body", or title plus an
// issue-ish URL/number field.
func looksLikeIssuePayload(keys map[string]json.RawMessage) bool {
	if _, ok := keys["issue"]; ok {
		return true
	}
	if _, ok := keys["body"]; ok {
		return true
	}
	if _, ok := keys["title"]; ok && hasAnyKey(keys, "html_url", "url", "number", "repository_url", "repository") {
		return true
	}
	return false
}

// looksLikeAdvisoryPayload recognises flat GitHub advisory payloads: a
// ghsa_id, or summary plus description.
func looksLikeAdvisoryPayload(keys map[string]json.RawMessage) bool {
	if _, ok := keys["ghsa_id"]; ok {
		return true
	}
	_, hasSummary := keys["summary"]
	_, hasDescription := keys["description"]
	return hasSummary && hasDescription
}

// hasAnyKey reports whether keys contains at least one of the named fields.
func hasAnyKey(keys map[string]json.RawMessage, names ...string) bool {
	for _, name := range names {
		if _, ok := keys[name]; ok {
			return true
		}
	}
	return false
}

// decodeMarkdownReport parses a standalone Markdown report: one ```proofgate
// metadata block plus an optional H1 that can supply a missing summary.
func decodeMarkdownReport(body []byte) (string, reportDoc, fallbacks, error) {
	doc, h1, err := decodeMetadataFromMarkdown("Markdown report", string(body))
	if err != nil {
		return "", reportDoc{}, fallbacks{}, err
	}
	return FormatMarkdown, doc, fallbacks{summary: h1, source: model.SourceManual}, nil
}

// buildReport turns decoded metadata plus adapter fallbacks into a validated
// Report and hashes the untouched raw bytes.
func buildReport(raw []byte, format string, doc reportDoc, fb fallbacks, opts ParseOptions) (*Report, error) {
	if doc.ReportVersion != nil && *doc.ReportVersion != ReportVersion {
		return nil, incomplete("unsupported report_version %d; this build supports report_version %d", *doc.ReportVersion, ReportVersion)
	}

	claim, err := buildClaim(doc.Claim, fb)
	if err != nil {
		return nil, err
	}
	subject, baseImage, err := buildSubject(doc.Subject, fb)
	if err != nil {
		return nil, err
	}
	recipePresent := doc.Recipe != nil
	var input recipe.Input
	if !recipePresent {
		if !opts.AllowMissingRecipe {
			return nil, incomplete("recipe is required")
		}
	} else {
		// Normalize without keeping the result: this checks the recipe with the
		// same rules the CLI and runner use. Report.Recipe keeps the raw Input so
		// the caller can apply defaults (and its own config/flag overrides).
		if _, err := recipe.Normalize(*doc.Recipe); err != nil {
			return nil, incomplete("recipe: %v", err)
		}
		input = *doc.Recipe
		input.Command = append([]string(nil), doc.Recipe.Command...)
	}

	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	claim.ReportSHA256 = digest

	return &Report{
		Claim:         claim,
		Subject:       subject,
		BaseImage:     baseImage,
		Recipe:        input,
		RawSHA256:     digest,
		Format:        format,
		RecipePresent: recipePresent,
		RawText:       append([]byte(nil), raw...),
	}, nil
}

// buildClaim resolves the claim fields from the metadata block and adapter
// fallbacks, validating each one. Explicit non-blank block values win over
// fallbacks; an explicit but invalid value is an error rather than a silent
// fallback.
func buildClaim(doc *claimDoc, fb fallbacks) (model.Claim, error) {
	var summary, source, reportURL string
	if doc != nil {
		if doc.Summary != nil {
			summary = strings.TrimSpace(*doc.Summary)
		}
		if doc.Source != nil {
			source = strings.TrimSpace(*doc.Source)
		}
		if doc.ReportURL != nil {
			reportURL = strings.TrimSpace(*doc.ReportURL)
		}
	}
	if summary == "" {
		summary = strings.TrimSpace(fb.summary)
	}
	if summary == "" {
		return model.Claim{}, incomplete("claim.summary is required (supply it in the claim, or provide a Markdown H1, issue title or advisory summary to fall back to)")
	}
	if err := validateSummary(summary); err != nil {
		return model.Claim{}, incomplete("%v", err)
	}

	if source == "" {
		source = strings.TrimSpace(fb.source)
	}
	if source == "" {
		source = model.SourceManual
	}
	if err := validateSource(source); err != nil {
		return model.Claim{}, incomplete("%v", err)
	}

	if reportURL == "" {
		reportURL = strings.TrimSpace(fb.reportURL)
	}
	if reportURL != "" {
		normalized, err := validateReportURL(reportURL)
		if err != nil {
			return model.Claim{}, incomplete("claim.report_url: %v", err)
		}
		reportURL = normalized
	}

	return model.Claim{Summary: summary, Source: source, ReportURL: reportURL}, nil
}

// buildSubject resolves subject fields and the optional base image. repo may
// fall back to a GitHub payload; base_commit must come from the metadata.
func buildSubject(doc *subjectDoc, fb fallbacks) (model.Subject, imagepin.Ref, error) {
	if doc == nil {
		return model.Subject{}, imagepin.Ref{}, incomplete("subject is required (repo and base_commit must be supplied)")
	}

	repoRaw := ""
	if doc.Repo != nil {
		repoRaw = strings.TrimSpace(*doc.Repo)
	}
	if repoRaw == "" {
		repoRaw = strings.TrimSpace(fb.repo)
	}
	repo, err := normalizeRepo(repoRaw)
	if err != nil {
		return model.Subject{}, imagepin.Ref{}, incomplete("%v", err)
	}

	baseCommitRaw := ""
	if doc.BaseCommit != nil {
		baseCommitRaw = *doc.BaseCommit
	}
	baseCommit, err := normalizeCommit("subject.base_commit", baseCommitRaw)
	if err != nil {
		return model.Subject{}, imagepin.Ref{}, incomplete("%v", err)
	}

	var headCommit string
	if doc.HeadCommit != nil {
		if strings.TrimSpace(*doc.HeadCommit) == "" {
			return model.Subject{}, imagepin.Ref{}, incomplete("subject.head_commit must not be empty when present; omit it instead")
		}
		headCommit, err = normalizeCommit("subject.head_commit", *doc.HeadCommit)
		if err != nil {
			return model.Subject{}, imagepin.Ref{}, incomplete("%v", err)
		}
	}

	// The base image is optional at ingest: the CLI may supply one with
	// --image. When the report does supply one, it must already be pinned by
	// sha256 digest; mutable tags and malformed references are rejected here.
	var baseImage imagepin.Ref
	if doc.BaseImage != nil {
		ref, err := imagepin.Parse(*doc.BaseImage)
		if err != nil {
			return model.Subject{}, imagepin.Ref{}, incomplete("subject.base_image: %v", err)
		}
		baseImage = ref
	}

	subject := model.Subject{
		Repo:            repo,
		BaseCommit:      baseCommit,
		HeadCommit:      headCommit,
		BaseImageDigest: baseImage.Digest,
	}
	return subject, baseImage, nil
}

// validateSummary checks the resolved claim summary: valid text without NUL or
// other C0 control characters (tab and line breaks are tolerated).
func validateSummary(summary string) error {
	if !utf8.ValidString(summary) {
		return errors.New("claim.summary is not valid UTF-8")
	}
	for _, r := range summary {
		if r == 0 {
			return errors.New("claim.summary must not contain a NUL byte")
		}
		if (r < 0x20 && r != '\n' && r != '\r' && r != '\t') || r == 0x7f {
			return fmt.Errorf("claim.summary must not contain control character %q", r)
		}
	}
	return nil
}

// validateSource requires one of the source channels accepted by the
// evidence-bundle schema.
func validateSource(source string) error {
	switch source {
	case model.SourceGitHubAdvisory, model.SourceIssue, model.SourceBugBounty,
		model.SourceScanner, model.SourceAPI, model.SourceManual:
		return nil
	default:
		return fmt.Errorf("claim.source %q is not supported; want one of %q, %q, %q, %q, %q or %q",
			source, model.SourceGitHubAdvisory, model.SourceIssue, model.SourceBugBounty,
			model.SourceScanner, model.SourceAPI, model.SourceManual)
	}
}

// validateReportURL accepts only absolute, hierarchical http(s) URLs with a
// host and no embedded credentials. Whitespace, control characters and
// backslashes are rejected before parsing so the recorded URL is unambiguous.
// The URL is validated as data only; it is never fetched.
func validateReportURL(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	if !utf8.ValidString(s) {
		return "", errors.New("must be valid UTF-8")
	}
	for _, r := range s {
		if r <= 0x20 || r == 0x7f {
			return "", errors.New("must not contain whitespace or control characters")
		}
	}
	if strings.ContainsRune(s, '\\') {
		return "", errors.New("must not contain backslashes")
	}
	parsed, err := url.Parse(s)
	if err != nil {
		return "", fmt.Errorf("is not a valid URL: %v", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", errors.New("must be an absolute http or https URL")
	}
	if parsed.Host == "" || parsed.Hostname() == "" {
		return "", errors.New("must include a host")
	}
	if parsed.User != nil {
		return "", errors.New("must not contain embedded credentials")
	}
	if parsed.Opaque != "" {
		return "", errors.New("must be a hierarchical http or https URL")
	}
	return s, nil
}

// normalizeRepo trims subject.repo and rejects blank values, whitespace,
// invalid UTF-8 and control characters. It deliberately accepts host-qualified
// names ("github.com/owner/repo"), "owner/repo" and local-style names: the
// evidence-bundle schema only requires a non-empty string.
func normalizeRepo(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("subject.repo is required (supply it in subject.repo or in the GitHub payload's repository fields)")
	}
	if !utf8.ValidString(s) {
		return "", errors.New("subject.repo is not valid UTF-8")
	}
	for _, r := range s {
		if r == 0 || unicode.IsControl(r) {
			return "", errors.New("subject.repo must not contain control characters")
		}
		if unicode.IsSpace(r) {
			return "", errors.New("subject.repo must not contain whitespace")
		}
	}
	return s, nil
}

// normalizeCommit validates a commit hash against the evidence-bundle schema
// pattern: 7 to 64 lowercase hexadecimal characters.
func normalizeCommit(field, raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("%s is required (7 to 64 lowercase hexadecimal characters)", field)
	}
	if !commitHashRE.MatchString(s) {
		return "", fmt.Errorf("%s must be 7 to 64 lowercase hexadecimal characters, got %q", field, s)
	}
	return s, nil
}

// incomplete wraps ErrIncomplete with a human-readable explanation. Every
// content validation failure in this package goes through it.
func incomplete(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrIncomplete, fmt.Sprintf(format, args...))
}
