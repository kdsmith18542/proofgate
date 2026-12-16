package imagepin

import (
	"strings"
	"testing"
)

const hex64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestParseValidPinnedReferences(t *testing.T) {
	cases := []struct {
		in         string
		repo       string
		digest     string
		wantPinned string
	}{
		{"sha256:" + hex64, "", "sha256:" + hex64, "sha256:" + hex64},
		{"ghcr.io/example/demo@sha256:" + hex64, "ghcr.io/example/demo", "sha256:" + hex64, "ghcr.io/example/demo@sha256:" + hex64},
		{"example/demo@sha256:" + hex64, "example/demo", "sha256:" + hex64, "example/demo@sha256:" + hex64},
		{"registry.example:5000/team/demo@sha256:" + hex64, "registry.example:5000/team/demo", "sha256:" + hex64, "registry.example:5000/team/demo@sha256:" + hex64},
		{"demo@sha256:" + hex64, "demo", "sha256:" + hex64, "demo@sha256:" + hex64},
	}
	for _, tc := range cases {
		ref, err := Parse(tc.in)
		if err != nil {
			t.Errorf("Parse(%q) error: %v", tc.in, err)
			continue
		}
		if ref.Repository != tc.repo || ref.Digest != tc.digest || ref.Pinned != tc.wantPinned {
			t.Errorf("Parse(%q) = %+v", tc.in, ref)
		}
		if strings.HasPrefix(ref.Pinned, "-") {
			t.Errorf("pinned ref must never start with '-': %q", ref.Pinned)
		}
	}
}

func TestParseRejectsMutableOrMalformedReferences(t *testing.T) {
	long := strings.Repeat("a", 63)
	cases := []string{
		"",
		" ",
		"demo:latest",
		"demo",
		"ghcr.io/example/demo:latest@sha256:" + hex64,
		"demo:123@sha256:" + hex64,
		"demo@sha256:" + hex64 + "@x",
		"demo@sha256:" + strings.ToUpper(hex64),
		"demo@sha256:" + long,
		"demo@sha512:" + hex64,
		"sha256:" + long,
		"sha256:short",
		"sha256:" + strings.ToUpper(hex64),
		"-demo@sha256:" + hex64,
		"de mo@sha256:" + hex64,
		"demo@sha256:" + hex64 + "\n",
		"../demo@sha256:" + hex64,
		"Demo@sha256:" + hex64,
		"ghcr.io/@sha256:" + hex64,
		"@sha256:" + hex64,
		"ghcr.io/example/demo@sha256:" + hex64 + "@",
	}
	for _, in := range cases {
		if ref, err := Parse(in); err == nil {
			t.Errorf("Parse(%q) = %+v, want error", in, ref)
		}
	}
}
