package evidence

import (
	"encoding/json"
	"fmt"
	"strings"
	"unicode"

	"proofgate/internal/model"
)

// RenderMarkdown renders a human-readable summary of b. It contains the same
// verdict and limitation strings as bundle.json. The summary may be posted as an
// issue comment, so text that could be markup, HTML, a link, a mention or a
// reference is rendered as code; see mdText.
//
// RenderMarkdown never returns an error and performs no external calls.
func RenderMarkdown(b *model.Bundle) string {
	if b == nil {
		return "# ProofGate evidence bundle\n\nNo bundle was provided.\n"
	}
	var sb strings.Builder
	line := func(format string, args ...any) {
		fmt.Fprintf(&sb, format, args...)
		sb.WriteByte('\n')
	}

	line("# ProofGate evidence bundle")
	line("")
	line("**Verdict:** %s", mdText(b.Verdict))
	if b.Verdict == model.VerdictNotReproduced {
		line("")
		line("Not reproduced means the vulnerable signal was not observed under the recorded conditions. It does **not** mean the report is false.")
	}
	line("")
	line("**Bundle ID:** %s", mdText(b.BundleID))
	line("**Created at:** %s", mdText(b.CreatedAt))
	generator := b.Generator.Name + " " + b.Generator.Version
	if b.Generator.Commit != "" {
		generator += " (commit " + b.Generator.Commit + ")"
	}
	line("**Generator:** %s", mdText(strings.TrimSpace(generator)))
	if b.Signature == nil {
		line("**Signature:** none (unsigned bundle; bundle ID is not an authenticity proof)")
	} else {
		line("**Signature:** %s signature present, key id %s, signed at %s (verify with the public key)", mdText(b.Signature.Scheme), mdText(b.Signature.KeyID), mdText(b.Signature.SignedAt))
	}
	line("")

	line("## Claim")
	line("")
	if b.Claim.Summary != "" {
		line("> %s", mdText(b.Claim.Summary))
		line("")
	}
	line("- **Source:** %s", mdText(b.Claim.Source))
	if b.Claim.ReportURL != "" {
		line("- **Report URL:** %s", mdCode(b.Claim.ReportURL))
	}
	if b.Claim.ReportSHA256 != "" {
		line("- **Report SHA-256:** %s", mdCode(b.Claim.ReportSHA256))
	}
	line("")

	line("## Subject")
	line("")
	line("| Field | Value |")
	line("|---|---|")
	subjectRows := [][2]string{
		{"Repository", b.Subject.Repo},
		{"Base commit", b.Subject.BaseCommit},
		{"Base image digest", b.Subject.BaseImageDigest},
	}
	if b.Subject.HeadCommit != "" {
		subjectRows = append(subjectRows, [2]string{"Patched commit", b.Subject.HeadCommit})
	}
	for _, row := range subjectRows {
		line("| %s | %s |", row[0], mdCodeCell(row[1]))
	}
	line("")

	line("## Environment")
	line("")
	line("| Field | Value |")
	line("|---|---|")
	line("| Runner | %s |", mdTextCell(b.Environment.Runner))
	line("| Isolation | %s |", mdTextCell(b.Environment.Isolation))
	line("| Network | %s |", mdTextCell(b.Environment.Network))
	line("| OS / architecture | %s / %s |", mdTextCell(b.Environment.OS), mdTextCell(b.Environment.Arch))
	if b.Environment.Limits != nil {
		line("| Limits | timeout %d s, memory %d MB, CPU %d millicores |", b.Environment.Limits.TimeoutSeconds, b.Environment.Limits.MemoryMB, b.Environment.Limits.CPUMillis)
	} else {
		line("| Limits | not recorded |")
	}
	line("")

	line("## Recipe")
	line("")
	line("| Field | Value |")
	line("|---|---|")
	line("| Type | %s |", mdTextCell(b.Recipe.Type))
	line("| Command (argv) | %s |", mdCodeCell(formatArgv(b.Recipe.Command)))
	line("| Working directory | %s |", mdCodeCell(b.Recipe.WorkingDir))
	line("| Runs per phase | %d |", b.Recipe.RunsPerPhase)
	line("| Expected before exit code | %d |", b.Recipe.ExpectedBeforeExitCode)
	line("| Expected after exit code | %d |", b.Recipe.ExpectedAfterExitCode)
	line("")

	line("## Runs")
	line("")
	if len(b.Runs) == 0 {
		line("No runs recorded.")
	} else {
		line("| Phase | # | Exit | Duration | Outcome | Signal |")
		line("|---|---:|---:|---:|---|---|")
		for _, run := range b.Runs {
			line("| %s | %d | %d | %d ms | %s | %s |", mdTextCell(run.Phase), run.Index, run.ExitCode, run.DurationMS, mdTextCell(run.Outcome), mdTextCell(run.Signal))
		}
	}
	line("")

	line("## Patch check")
	line("")
	if b.PatchCheck == nil {
		line("Not evaluated: no candidate patch was requested.")
	} else {
		state := "not passed"
		if b.PatchCheck.Passed {
			state = "passed"
		}
		line("Evaluated: yes. **Result: %s.**", state)
		line("")
		line("- **Evaluated:** %t", b.PatchCheck.Evaluated)
		line("- **Passed:** %t", b.PatchCheck.Passed)
		if b.PatchCheck.BaseCommit != "" {
			line("- **Base commit:** %s", mdText(b.PatchCheck.BaseCommit))
		}
		if b.PatchCheck.HeadCommit != "" {
			line("- **Patched commit:** %s", mdText(b.PatchCheck.HeadCommit))
		}
		if b.PatchCheck.Note != "" {
			line("- **Note:** %s", mdText(b.PatchCheck.Note))
		}
	}
	line("")

	line("## Artifacts")
	line("")
	if len(b.Artifacts) == 0 {
		line("No artifacts recorded.")
	} else {
		line("| Path | Size (bytes) | SHA-256 | Redacted | Description |")
		line("|---|---:|---|---|---|")
		for _, a := range b.Artifacts {
			line("| %s | %d | %s | %t | %s |", mdCodeCell(a.Path), a.SizeBytes, mdCodeCell(a.SHA256), a.Redacted, mdTextCell(a.Description))
		}
	}
	line("")

	line("## Limitations")
	line("")
	if len(b.Limitations) == 0 {
		line("- No limitations were recorded. This is unexpected and should be treated as a bundle defect.")
	} else {
		for _, limitation := range b.Limitations {
			line("- %s", mdText(limitation))
		}
	}
	line("")

	if b.Signature != nil {
		line("## Signature")
		line("")
		line("- **Scheme:** %s", mdText(b.Signature.Scheme))
		if b.Signature.KeyID != "" {
			line("- **Key ID:** %s", mdText(b.Signature.KeyID))
		}
		if b.Signature.SignedAt != "" {
			line("- **Signed at:** %s", mdText(b.Signature.SignedAt))
		}
		line("")
		line("Signature blocks bind the bundle content to a signing key. They do not by themselves prove the claim or establish that the signer is trustworthy.")
		line("")
	}
	line("---")
	line("")
	line("This summary is rendered from bundle.json. The JSON bundle, its bundle ID and any verified signature are authoritative.")
	return sb.String()
}

// formatArgv renders a command as a compact JSON array so spaces inside an
// argument remain unambiguous.
func formatArgv(argv []string) string {
	if len(argv) == 0 {
		return "[]"
	}
	data, err := json.Marshal(argv)
	if err != nil {
		return strings.Join(argv, " ")
	}
	return string(data)
}

// mdText renders untrusted text as one line of Markdown prose. Ordinary words
// and numbers are written as they are. Every other word, such as a mention, a
// URL, an issue reference, a commit hash or Markdown syntax, becomes a code
// span, where GitHub creates no links or notifications and the text stays
// readable and can be copied unchanged.
func mdText(s string) string {
	return renderWords(s, mdCode)
}

// mdTextCell is mdText for a table cell.
func mdTextCell(s string) string {
	return renderWords(s, mdCodeCell)
}

func renderWords(s string, code func(string) string) string {
	words := strings.FieldsFunc(s, isSpaceOrControl)
	for i, word := range words {
		if !isPlainWord(word) {
			words[i] = code(word)
		}
	}
	return strings.Join(words, " ")
}

// mdCode renders an untrusted value as a single code span. Line breaks and
// control characters become spaces.
func mdCode(s string) string {
	s = strings.Map(func(r rune) rune {
		if isSpaceOrControl(r) {
			return ' '
		}
		return r
	}, s)
	if strings.TrimSpace(s) == "" {
		return ""
	}
	// The fence must be longer than any run of backticks in the content.
	longest, run := 0, 0
	for _, r := range s {
		if r == '`' {
			run++
			longest = max(longest, run)
		} else {
			run = 0
		}
	}
	fence := strings.Repeat("`", longest+1)
	// Markdown strips one space from each end when both are present.
	if strings.HasPrefix(s, "`") || strings.HasSuffix(s, "`") ||
		(strings.HasPrefix(s, " ") && strings.HasSuffix(s, " ")) {
		s = " " + s + " "
	}
	return fence + s + fence
}

// mdCodeCell is mdCode for a table cell. Tables are split at "|" before code
// spans are recognised, so each "|" is written between spans as an escaped
// character. A backslash in the value therefore never precedes it directly.
func mdCodeCell(s string) string {
	parts := strings.Split(s, "|")
	for i, part := range parts {
		parts[i] = mdCode(part)
	}
	return strings.Join(parts, `\|`)
}

// isSpaceOrControl reports whether r separates words in rendered text.
func isSpaceOrControl(r rune) bool {
	return unicode.IsSpace(r) || unicode.IsControl(r)
}

// isPlainWord reports whether word can be written outside a code span. It is an
// allowlist: letters or digits, optionally joined by a hyphen, slash or
// apostrophe, with ordinary punctuation around them. Nothing it accepts is
// Markdown syntax or something GitHub links.
func isPlainWord(word string) bool {
	core := strings.TrimLeft(word, `("'`)
	core = strings.TrimRight(core, `.,;:!?)"'`)
	letters, digits, hexRun := false, false, 0
	afterJoin := true // also rejects an empty core and a leading join
	for _, r := range core {
		join := false
		switch {
		case r >= '0' && r <= '9':
			digits = true
		case r < unicode.MaxASCII && unicode.IsLetter(r):
			letters = true
		case r > unicode.MaxASCII && unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S):
			// Visible non-ASCII text has no meaning in Markdown. Invisible
			// formatting characters are not in these categories.
			letters = true
		case (r == '-' || r == '/' || r == '\'') && !afterJoin:
			join = true
		default:
			return false
		}
		afterJoin = join
		// GitHub links commit hashes of seven or more hexadecimal digits.
		if strings.ContainsRune("0123456789abcdefABCDEF", r) {
			hexRun++
		} else {
			hexRun = 0
		}
		if hexRun >= 7 {
			return false
		}
	}
	// A mix of letters and digits could be a reference such as GH-1.
	return !afterJoin && !(letters && digits)
}
