package evidence

import (
	"encoding/json"
	"fmt"
	"strings"

	"proofgate/internal/model"
)

// RenderMarkdown renders a human-readable summary of b. It contains the same
// verdict and limitation strings as bundle.json and is deliberately plain
// Markdown: untrusted values are escaped in a single pass (HTML is not emitted,
// newlines are collapsed, and table separators are escaped), so report or log
// text cannot inject markup, links or script into a rendered summary.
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
		line("- **Report URL:** %s", mdText(b.Claim.ReportURL))
	}
	if b.Claim.ReportSHA256 != "" {
		line("- **Report SHA-256:** %s", mdText(b.Claim.ReportSHA256))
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
		line("| %s | %s |", mdCell(row[0]), mdCell(row[1]))
	}
	line("")

	line("## Environment")
	line("")
	line("| Field | Value |")
	line("|---|---|")
	line("| Runner | %s |", mdCell(b.Environment.Runner))
	line("| Isolation | %s |", mdCell(b.Environment.Isolation))
	line("| Network | %s |", mdCell(b.Environment.Network))
	line("| OS / architecture | %s / %s |", mdCell(b.Environment.OS), mdCell(b.Environment.Arch))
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
	line("| Type | %s |", mdCell(b.Recipe.Type))
	line("| Command (argv) | %s |", mdCell(formatArgv(b.Recipe.Command)))
	line("| Working directory | %s |", mdCell(b.Recipe.WorkingDir))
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
			line("| %s | %d | %d | %d ms | %s | %s |", mdCell(run.Phase), run.Index, run.ExitCode, run.DurationMS, mdCell(run.Outcome), mdCell(run.Signal))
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
			line("| %s | %d | %s | %t | %s |", mdCell(a.Path), a.SizeBytes, mdCell(a.SHA256), a.Redacted, mdCell(a.Description))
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

// mdText escapes untrusted text for use in Markdown prose. It removes line
// structure, prevents raw HTML and neutralises characters that can start
// emphasis, code, links, tables or headings. Output is readable plain text.
func mdText(s string) string {
	var sb strings.Builder
	sb.Grow(len(s) + 8)
	for _, r := range s {
		switch r {
		case '&':
			sb.WriteString("&amp;")
		case '<':
			sb.WriteString("&lt;")
		case '>':
			sb.WriteString("&gt;")
		case '\n', '\r', '\t':
			sb.WriteByte(' ')
		case '\\', '`', '*', '_', '[', ']', '(', ')', '|', '#', '~', '$':
			sb.WriteByte('\\')
			sb.WriteRune(r)
		default:
			sb.WriteRune(r)
		}
	}
	return sb.String()
}

// mdCell additionally removes literal tab characters (already normalized) and
// is used inside Markdown table cells. mdText already escapes "|".
func mdCell(s string) string {
	return mdText(s)
}
