package evidence

import (
	"strings"
	"testing"

	"proofgate/internal/model"
)

func TestMDTextRendersReferencesAsCode(t *testing.T) {
	cases := map[string]string{
		// Ordinary text is unchanged.
		"The parser doesn't check its input, and/or panics (32 times)!": "The parser doesn't check its input, and/or panics (32 times)!",
		"Überlauf beim Lesen — 入力を確認":                                   "Überlauf beim Lesen — 入力を確認",
		"reported on 2026-12-15":                                        "reported on 2026-12-15",
		"two\nlines\tand  spaces":                                       "two lines and spaces",
		"":                                                              "",

		// Everything GitHub links or notifies about.
		"ask @octocat, please":               "ask `@octocat,` please",
		"(@example/security)":                "`(@example/security)`",
		"fixes #12":                          "fixes `#12`",
		"see GH-12":                          "see `GH-12`",
		"owner/repo#12":                      "`owner/repo#12`",
		"owner/repo@3b2ea03":                 "`owner/repo@3b2ea03`",
		"commit 3b2ea03":                     "commit `3b2ea03`",
		"commit deadbeef":                    "commit `deadbeef`",
		"commit 1234567":                     "commit `1234567`",
		"https://evil.invalid/a":             "`https://evil.invalid/a`",
		"(http://evil.invalid)":              "`(http://evil.invalid)`",
		"www.evil.invalid":                   "`www.evil.invalid`",
		"mail a@evil.invalid":                "mail `a@evil.invalid`",
		"CVE-2021-44228":                     "`CVE-2021-44228`",
		"defaced—x":                          "`defaced—x`",
		"zero\u200bwidth and \u202ereversed": "`zero\u200bwidth` and `\u202ereversed`",

		// Markdown and HTML syntax.
		"*bold* _it_ ~~x~~ $x$ :tada:": "`*bold*` `_it_` `~~x~~` `$x$` `:tada:`",
		"![x](y) <b> &amp; \\":         "`![x](y)` `<b>` `&amp;` `\\`",
		"- item":                       "`-` item",

		// Backticks cannot close the code span early.
		"`@a`":    "`` `@a` ``",
		"x``@a`y": "```x``@a`y```",
	}
	for in, want := range cases {
		if got := mdText(in); got != want {
			t.Errorf("mdText(%q)\n got %q\nwant %q", in, got, want)
		}
	}
}

func TestMDCodeCellKeepsPipesInsideOneCell(t *testing.T) {
	cases := map[string]string{
		`a|b`:     "`a`\\|`b`",
		`a\|@b`:   "`a\\`\\|`@b`",
		`|@a||`:   "\\|`@a`\\|\\|",
		"`|`@a":   "`` ` ``\\|`` `@a ``",
		" a ":     "`  a  `",
		"a\n\n@b": "`a  @b`",
		"  ":      "",
	}
	for in, want := range cases {
		if got := mdCodeCell(in); got != want {
			t.Errorf("mdCodeCell(%q)\n got %q\nwant %q", in, got, want)
		}
	}
}

// TestRenderMarkdownNeverLeavesReportTextLive fills every text field of a bundle
// with hostile values and checks that none of it is outside a code span.
func TestRenderMarkdownNeverLeavesReportTextLive(t *testing.T) {
	for _, hostile := range []string{
		"@octocat owner/repo#1 https://evil.invalid <img src=x>",
		"`@octocat` | `` https://evil.invalid | \\",
		"x\\|@octocat|`|owner/repo#1",
		"a\n\n# @octocat\n\n```\nhttps://evil.invalid",
	} {
		b := &model.Bundle{
			Verdict: hostile, BundleID: hostile, CreatedAt: hostile,
			Generator:   model.Generator{Name: hostile, Version: hostile, Commit: hostile},
			Claim:       model.Claim{Summary: hostile, Source: hostile, ReportURL: hostile, ReportSHA256: hostile},
			Subject:     model.Subject{Repo: hostile, BaseCommit: hostile, BaseImageDigest: hostile, HeadCommit: hostile},
			Environment: model.Environment{Runner: hostile, Isolation: hostile, Network: hostile, OS: hostile, Arch: hostile},
			Recipe:      model.Recipe{Type: hostile, Command: []string{hostile, hostile}, WorkingDir: hostile},
			Runs:        []model.Run{{Phase: hostile, Outcome: hostile, Signal: hostile}},
			PatchCheck:  &model.PatchCheck{BaseCommit: hostile, HeadCommit: hostile, Note: hostile},
			Artifacts:   []model.Artifact{{Path: hostile, SHA256: hostile, Description: hostile}},
			Limitations: []string{hostile},
			Signature:   &model.Signature{Scheme: hostile, KeyID: hostile, SignedAt: hostile},
		}
		for _, line := range strings.Split(RenderMarkdown(b), "\n") {
			visible := outsideCode(line)
			for _, bad := range []string{"octocat", "evil", "repo", "img", "`"} {
				if strings.Contains(visible, bad) {
					t.Errorf("hostile value %q left %q outside code:\n%s", hostile, bad, line)
				}
			}
			if strings.HasPrefix(line, "|") && strings.HasSuffix(line, "|") {
				if got := strings.Count(strings.ReplaceAll(line, `\|`, ""), "|"); got != 3 && got != 6 && got != 7 {
					t.Errorf("hostile value %q changed the number of table cells:\n%s", hostile, line)
				}
			}
		}
	}
}

// outsideCode returns line without its code spans, following the CommonMark
// rule that a span ends at the next backtick run of the same length.
func outsideCode(line string) string {
	var sb strings.Builder
	for line != "" {
		start := strings.IndexByte(line, '`')
		if start < 0 {
			break
		}
		sb.WriteString(line[:start])
		rest := strings.TrimLeft(line[start:], "`")
		fence := len(line) - start - len(rest)
		end := -1
		for i := 0; i < len(rest); {
			if rest[i] != '`' {
				i++
				continue
			}
			j := i
			for j < len(rest) && rest[j] == '`' {
				j++
			}
			if j-i == fence {
				end = j
				break
			}
			i = j
		}
		if end < 0 {
			sb.WriteString(line[start:])
			return sb.String()
		}
		line = rest[end:]
	}
	return sb.String() + line
}
