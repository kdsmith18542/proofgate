// Package imagepin parses digest-pinned container image references.
//
// ProofGate only runs images that are pinned by a sha256 digest. Mutable tags
// are rejected so that the recorded image identity cannot drift between runs.
package imagepin

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

var (
	digestRE = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	// repositoryRE accepts ordinary OCI repository names, including an optional
	// registry host and port. It intentionally does not try to be a complete
	// distribution reference parser; it only admits safe, digest-pinned names.
	repositoryRE = regexp.MustCompile(`^[a-z0-9]+(?:[._-][a-z0-9]+)*(?::[0-9]+)?(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*$`)
)

// Ref is a parsed, immutable image reference.
type Ref struct {
	// Original is the input as supplied.
	Original string
	// Repository is the name before "@sha256:...", or empty for a local image ID.
	Repository string
	// Digest is the pinned "sha256:<64 hex>" value.
	Digest string
	// Pinned is what is passed to the container runtime. It is either
	// "repo@sha256:<hex>" or the bare local image ID "sha256:<hex>".
	Pinned string
}

// Parse validates that raw is pinned by a sha256 digest. Accepted forms are:
//
//	sha256:<64 lowercase hex>              (a local image ID / content digest)
//	repository[@registry][:port]@sha256:<64 lowercase hex>
//
// Tags and mutable references are rejected. The returned Ref is safe to pass
// as a single argv element to the Docker CLI: it never starts with "-" and
// contains no whitespace or control characters.
func Parse(raw string) (Ref, error) {
	if raw == "" {
		return Ref{}, errors.New("image reference is empty; supply a digest-pinned image such as repo@sha256:<64 hex>")
	}
	if strings.TrimSpace(raw) != raw {
		return Ref{}, fmt.Errorf("image reference %q has leading or trailing whitespace", raw)
	}
	for _, r := range raw {
		if r <= 0x20 || r == 0x7f {
			return Ref{}, fmt.Errorf("image reference %q contains whitespace or a control character", raw)
		}
	}
	if strings.HasPrefix(raw, "-") {
		return Ref{}, fmt.Errorf("image reference %q must not start with '-'", raw)
	}

	if strings.HasPrefix(raw, "sha256:") {
		if !digestRE.MatchString(raw) {
			return Ref{}, fmt.Errorf("image digest %q must be sha256 followed by 64 lowercase hex characters", raw)
		}
		return Ref{Original: raw, Digest: raw, Pinned: raw}, nil
	}

	repo, digest, ok := strings.Cut(raw, "@")
	if !ok || repo == "" || digest == "" || strings.Contains(digest, "@") {
		return Ref{}, fmt.Errorf("image reference %q must be pinned by digest, for example ghcr.io/example/app@sha256:<64 hex>", raw)
	}
	if !digestRE.MatchString(digest) {
		return Ref{}, fmt.Errorf("image reference %q must pin sha256 followed by 64 lowercase hex characters", raw)
	}
	// Tags before @ are confusing and ignored by Docker, so reject them unless
	// the colon belongs to a registry port. repositoryRE allows a port only on
	// the first component; stripping it gives a simple tag check.
	if hasTag(repo) {
		return Ref{}, fmt.Errorf("image reference %q includes a tag as well as a digest; use only repository@sha256:<64 hex>", raw)
	}
	if !repositoryRE.MatchString(repo) {
		return Ref{}, fmt.Errorf("image repository %q is not a valid lowercase OCI repository name", repo)
	}
	return Ref{Original: raw, Repository: repo, Digest: digest, Pinned: repo + "@" + digest}, nil
}

// hasTag reports whether repo contains a tag (a colon after the last slash that
// is not a registry port). A registry port is a colon in the first component
// before any slash, followed only by digits.
func hasTag(repo string) bool {
	lastSlash := strings.LastIndex(repo, "/")
	lastColon := strings.LastIndex(repo, ":")
	if lastColon < 0 {
		return false
	}
	// With no slash, any colon separates a tag (repository:tag).
	if lastSlash < 0 {
		return true
	}
	// With a slash, a colon after the last slash is a tag; a colon before it
	// belongs to a registry host:port.
	return lastColon > lastSlash
}
