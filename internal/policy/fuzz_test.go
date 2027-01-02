package policy

import (
	"os"
	"path/filepath"
	"testing"

	"proofgate/internal/model"
)

// FuzzParse checks that any policy the strict parser accepts can route every
// verdict to a non-empty action. Seed corpora also run as part of go test.
func FuzzParse(f *testing.F) {
	if data, err := os.ReadFile(filepath.Join("..", "..", "examples", "policy.yml")); err == nil {
		f.Add(data)
	}
	seeds := []string{
		"",
		" ",
		"version: 1\n",
		"version: 1\nrules:\n  reproduced:\n    action: triage\n",
		"version: 2\n",
		"version: [1]\n",
		"unknown: true\n",
		"---\nversion: 1\n---\nversion: 1\n",
		"version: 1\nlabels:\n  triage: [a]\n  follow_up: [b]\n  manual_review: [c]\nrules:\n  reproduced: {action: triage}\n  needs_information: {action: follow_up, message: hi}\n  not_reproduced: {action: follow_up, message: hi}\n  inconclusive: {action: manual_review}\n",
	}
	for _, seed := range seeds {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := Parse(data)
		if err != nil {
			return
		}
		if p == nil {
			t.Fatal("Parse returned nil policy with nil error")
		}
		for _, verdict := range []string{
			model.VerdictReproduced,
			model.VerdictNotReproduced,
			model.VerdictNeedsInformation,
			model.VerdictInconclusive,
		} {
			decision, err := p.Decide(verdict)
			if err != nil {
				t.Fatalf("accepted policy cannot route %q: %v", verdict, err)
			}
			if decision.Action == "" {
				t.Fatalf("accepted policy returned empty action for %q", verdict)
			}
		}
	})
}
