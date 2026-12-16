package ingest

import (
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"proofgate/internal/model"
)

// repositoryRef is the repository object found in GitHub issue webhooks,
// issue payloads and (optionally) advisory payloads.
type repositoryRef struct {
	FullName string `json:"full_name"`
	HTMLURL  string `json:"html_url"`
}

// issuePayload is the subset of a GitHub issue payload ProofGate reads. It
// accepts either a REST issue object (title/body/html_url at the top level)
// or a webhook-style envelope whose nested "issue" object carries them. All
// other payload fields are ignored.
type issuePayload struct {
	Title         *string        `json:"title"`
	Body          *string        `json:"body"`
	HTMLURL       *string        `json:"html_url"`
	URL           *string        `json:"url"`
	RepositoryURL *string        `json:"repository_url"`
	Repository    *repositoryRef `json:"repository"`
	Issue         *issuePayload  `json:"issue"`
}

// advisoryPayload is the subset of a GitHub advisory payload ProofGate reads:
// the flat REST representations returned for global and repository
// advisories. All other payload fields are ignored.
type advisoryPayload struct {
	GHSAID             *string        `json:"ghsa_id"`
	Summary            *string        `json:"summary"`
	Description        *string        `json:"description"`
	HTMLURL            *string        `json:"html_url"`
	URL                *string        `json:"url"`
	SourceCodeLocation *string        `json:"source_code_location"`
	Repository         *repositoryRef `json:"repository"`
}

// decodeGitHubIssue extracts ProofGate metadata from an exported GitHub issue
// payload. The metadata must be in exactly one ```proofgate block in the issue
// body. claim.source, claim.summary, claim.report_url and subject.repo fall
// back to the payload when the block leaves them out:
//
//	source      "issue"
//	summary     issue title, then the body's first H1
//	report_url  html_url, then url
//	repo        repository.html_url, repository.full_name (github.com/...),
//	            repository_url, issue html_url, issue url
func decodeGitHubIssue(data []byte) (reportDoc, fallbacks, error) {
	var payload issuePayload
	if err := decodeJSONStrict(data, &payload, false); err != nil {
		return reportDoc{}, fallbacks{}, incomplete("malformed GitHub issue payload: %v", err)
	}

	issue := &payload
	topRepo := payload.Repository
	if payload.Issue != nil {
		issue = payload.Issue
		if topRepo == nil {
			topRepo = payload.Issue.Repository
		}
	}

	if issue.Body == nil {
		return reportDoc{}, fallbacks{}, incomplete("GitHub issue payload has no body; a \"%s\" metadata block is required in the issue body", proofgateFenceLanguage)
	}
	doc, h1, err := decodeMetadataFromMarkdown("GitHub issue body", *issue.Body)
	if err != nil {
		return reportDoc{}, fallbacks{}, err
	}

	fb := fallbacks{source: model.SourceIssue}
	if issue.Title != nil {
		fb.summary = strings.TrimSpace(*issue.Title)
	}
	if fb.summary == "" {
		fb.summary = h1
	}
	fb.reportURL = firstNonEmpty(issue.HTMLURL, issue.URL)
	fb.repo = issueRepoFallback(issue.Repository, topRepo, issue.RepositoryURL, issue.HTMLURL, issue.URL)
	return doc, fb, nil
}

// decodeGitHubAdvisory extracts ProofGate metadata from an exported GitHub
// advisory payload. The metadata must be in exactly one ```proofgate block in
// the advisory description. Fallbacks when the block leaves a value out:
//
//	source      "github_advisory"
//	summary     advisory summary, then the description's first H1
//	report_url  html_url, then url
//	repo        repository.html_url, repository.full_name (github.com/...),
//	            source_code_location, html_url, url
func decodeGitHubAdvisory(data []byte) (reportDoc, fallbacks, error) {
	var payload advisoryPayload
	if err := decodeJSONStrict(data, &payload, false); err != nil {
		return reportDoc{}, fallbacks{}, incomplete("malformed GitHub advisory payload: %v", err)
	}
	if payload.Description == nil {
		return reportDoc{}, fallbacks{}, incomplete("GitHub advisory payload has no description; a \"%s\" metadata block is required in the description", proofgateFenceLanguage)
	}
	doc, h1, err := decodeMetadataFromMarkdown("GitHub advisory description", *payload.Description)
	if err != nil {
		return reportDoc{}, fallbacks{}, err
	}

	fb := fallbacks{source: model.SourceGitHubAdvisory}
	if payload.Summary != nil {
		fb.summary = strings.TrimSpace(*payload.Summary)
	}
	if fb.summary == "" {
		fb.summary = h1
	}
	fb.reportURL = firstNonEmpty(payload.HTMLURL, payload.URL)
	fb.repo = advisoryRepoFallback(payload.Repository, payload.SourceCodeLocation, payload.HTMLURL, payload.URL)
	return doc, fb, nil
}

// decodeMetadataFromMarkdown extracts the single metadata block and H1 from a
// GitHub body/description. kind names the document in error messages.
func decodeMetadataFromMarkdown(kind, markdown string) (reportDoc, string, error) {
	scan, err := scanMarkdown(markdown)
	if err != nil {
		return reportDoc{}, "", incomplete("%s: %v", kind, err)
	}
	switch len(scan.proofgateBlocks) {
	case 0:
		return reportDoc{}, "", incomplete("%s has no \"%s\" fenced metadata block", kind, proofgateFenceLanguage)
	case 1:
	default:
		return reportDoc{}, "", incomplete("%s has %d \"%s\" fenced metadata blocks; exactly one is required", kind, len(scan.proofgateBlocks), proofgateFenceLanguage)
	}
	doc, err := decodeMetadataBlock(scan.proofgateBlocks[0])
	if err != nil {
		return reportDoc{}, "", incomplete("%s: invalid \"%s\" metadata block: %v", kind, proofgateFenceLanguage, err)
	}
	return doc, scan.h1, nil
}

// issueRepoFallback derives subject.repo from an issue payload, trying the
// repository object first and then the payload's issue and API URLs.
func issueRepoFallback(issueRepo, topRepo *repositoryRef, repositoryURL, htmlURL, url *string) string {
	var candidates []string
	if issueRepo != nil {
		candidates = append(candidates, repoFromRepository(issueRepo))
	}
	if topRepo != nil && topRepo != issueRepo {
		candidates = append(candidates, repoFromRepository(topRepo))
	}
	candidates = append(candidates, derefString(repositoryURL), derefString(htmlURL), derefString(url))
	for _, candidate := range candidates {
		if repo := repoFromURL(candidate); repo != "" {
			return repo
		}
	}
	return ""
}

// advisoryRepoFallback derives subject.repo from an advisory payload. A
// global advisory's html_url has no repository in its path, so
// source_code_location and repository.full_name are tried as well.
func advisoryRepoFallback(repo *repositoryRef, sourceCodeLocation, htmlURL, url *string) string {
	var candidates []string
	if repo != nil {
		candidates = append(candidates, repoFromRepository(repo))
	}
	candidates = append(candidates, derefString(sourceCodeLocation), derefString(htmlURL), derefString(url))
	for _, candidate := range candidates {
		if derived := repoFromURL(candidate); derived != "" {
			return derived
		}
	}
	return ""
}

// repoFromRepository derives "host/owner/repo" from a repository object,
// preferring its html_url (which carries the host) over full_name (which is
// assumed to live on github.com).
func repoFromRepository(repo *repositoryRef) string {
	if repo == nil {
		return ""
	}
	if derived := repoFromURL(repo.HTMLURL); derived != "" {
		return derived
	}
	return repoFromFullName(repo.FullName)
}

// repoFromFullName turns a GitHub "owner/repo" pair into "github.com/owner/repo".
func repoFromFullName(fullName string) string {
	parts := strings.Split(strings.TrimSpace(fullName), "/")
	if len(parts) != 2 {
		return ""
	}
	return joinRepo("github.com", parts[0], parts[1])
}

// repoFromURL derives a host-qualified "host/owner/repo" from a GitHub-style
// URL. Recognised shapes are:
//
//	https://github.com/owner/repo[/...]
//	https://github.com/owner/repo/security/advisories/GHSA-...
//	https://api.github.com/repos/owner/repo[/...]
//	https://<api-host>/repos/owner/repo[/...]   (e.g. GitHub Enterprise)
//
// Global advisory pages ("https://github.com/advisories/GHSA-...") carry no
// repository and yield "". Anything unparseable or non-http(s) also yields ""
// so the caller can try the next fallback.
func repoFromURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil || u.User != nil {
		return ""
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return ""
	}
	host := strings.ToLower(u.Host)
	if host == "" {
		return ""
	}
	segments := strings.Split(strings.Trim(u.Path, "/"), "/")
	// API shape: /repos/<owner>/<repo>[/...]. "api.github.com" and other
	// "api." hosts map back to the corresponding web host.
	if len(segments) >= 3 && segments[0] == "repos" {
		if strings.HasPrefix(host, "api.") {
			return joinRepo(strings.TrimPrefix(host, "api."), segments[1], segments[2])
		}
		return joinRepo("github.com", segments[1], segments[2])
	}
	if len(segments) < 2 || segments[0] == "advisories" {
		return ""
	}
	return joinRepo(host, segments[0], segments[1])
}

// joinRepo validates and joins a host, owner and repository name. It returns
// "" when any part is empty, a dot segment, invalid UTF-8, or contains
// whitespace or control characters.
func joinRepo(host, owner, repository string) string {
	for _, part := range []string{host, owner, repository} {
		if part == "" || part == "." || part == ".." || !utf8.ValidString(part) {
			return ""
		}
		for _, r := range part {
			if r == 0 || unicode.IsControl(r) || unicode.IsSpace(r) {
				return ""
			}
		}
	}
	return host + "/" + owner + "/" + repository
}

// firstNonEmpty returns the first non-blank value among the optional strings.
func firstNonEmpty(values ...*string) string {
	for _, value := range values {
		if s := derefString(value); s != "" {
			return s
		}
	}
	return ""
}

// derefString trims an optional string, treating nil and blank as "".
func derefString(value *string) string {
	if value == nil {
		return ""
	}
	return strings.TrimSpace(*value)
}
