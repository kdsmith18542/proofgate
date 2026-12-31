// Command genexample regenerates the shipped example evidence bundle from a
// small synthetic scenario. It is a maintenance tool, not part of the CLI.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"proofgate/internal/evidence"
	"proofgate/internal/model"
	"proofgate/internal/verifier"
	"proofgate/internal/version"
)

func main() {
	root, err := os.Getwd()
	if err != nil {
		panic(err)
	}
	reportPath := filepath.Join(root, "examples", "reports", "report.json")
	reportBytes, err := os.ReadFile(reportPath)
	if err != nil {
		panic(err)
	}
	sum := sha256.Sum256(reportBytes)
	digest := hex.EncodeToString(sum[:])

	base := "4f3c2b1a9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a"
	head := "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b"
	imageDigest := "sha256:246002ea8ce703c3ff5761e64b4483c5cf4b2a012e300dfef7576b01165cbaa6"
	recipe := model.Recipe{
		Type:                   model.RecipeShell,
		Command:                []string{"sh", "./repro/run.sh"},
		RunsPerPhase:           3,
		WorkingDir:             "/workspace",
		ExpectedBeforeExitCode: 1,
		ExpectedAfterExitCode:  0,
	}

	start := time.Date(2026, 12, 15, 18, 38, 1, 0, time.UTC)
	var runInputs []evidence.RunInput
	var before, after []model.Run
	for i := 1; i <= recipe.RunsPerPhase; i++ {
		ri := evidence.RunInput{
			Phase:      model.PhaseBefore,
			Index:      i,
			ExitCode:   1,
			DurationMS: int64(4100 + i*83),
			StartedAt:  start.Add(time.Duration(i-1) * 6 * time.Second),
			Outcome:    model.OutcomeVulnerableSignal,
			Signal:     "exit code 1 matched the expected vulnerable exit code",
			Log: []byte("loading coupon fixture...\n" +
				"panic: runtime error: index out of range [7] with length 7\n\n" +
				"goroutine 1 [running]:\n" +
				"example.invalid/checkout-api/coupon.(*Parser).Decode(0xc000010120, {0xc000014180, 0x7})\n" +
				"\t/workspace/coupon/parser.go:42 +0x1a7\n" +
				"main.main()\n" +
				"\t/workspace/repro/main.go:18 +0x65\n" +
				"exit status 2\n"),
		}
		runInputs = append(runInputs, ri)
		before = append(before, runModel(ri))
	}
	afterStart := time.Date(2026, 12, 15, 18, 40, 2, 0, time.UTC)
	for i := 1; i <= recipe.RunsPerPhase; i++ {
		ri := evidence.RunInput{
			Phase:      model.PhaseAfter,
			Index:      i,
			ExitCode:   0,
			DurationMS: int64(3700 + i*61),
			StartedAt:  afterStart.Add(time.Duration(i-1) * 5 * time.Second),
			Outcome:    model.OutcomeNoVulnerableSignal,
			Log:        []byte("loading coupon fixture...\nPASS: oversized multibyte coupon rejected with a validation error\n"),
		}
		runInputs = append(runInputs, ri)
		after = append(after, runModel(ri))
	}

	outcome := verifier.Evaluate(verifier.Input{
		Recipe:         recipe,
		PatchRequested: true,
		Before:         before,
		After:          after,
	})
	if outcome.PatchCheck == nil || !outcome.PatchCheck.Passed || outcome.Verdict != model.VerdictReproduced {
		panic(fmt.Sprintf("unexpected verdict for example: %s %+v", outcome.Verdict, outcome.PatchCheck))
	}
	outcome.PatchCheck.BaseCommit = base
	outcome.PatchCheck.HeadCommit = head

	limitations := verifier.Limitations(outcome)
	limitations = append(limitations,
		"This bundle was produced by ProofGate's deterministic verifier; no language model was used to decide the verdict.",
		"An optional signature, when present, binds the canonical bundle content to a signing key; it does not by itself prove the claim or establish that the signer is trustworthy.",
	)

	built, err := evidence.Build(evidence.BuildInput{
		Generator: version.Generator(),
		Subject: model.Subject{
			Repo:            "example.invalid/example/checkout-api",
			BaseCommit:      base,
			HeadCommit:      head,
			BaseImageDigest: imageDigest,
		},
		Claim: model.Claim{
			Summary:      "Unauthenticated request to /v1/orders/coupon causes a panic when a coupon code contains an oversized multibyte value.",
			Source:       model.SourceGitHubAdvisory,
			ReportURL:    "https://example.invalid/example/checkout-api/security/advisories/GHSA-example-0001",
			ReportSHA256: digest,
		},
		Verdict: outcome.Verdict,
		Environment: model.Environment{
			Runner:    "docker/27.0.0-example",
			Isolation: "docker",
			Network:   "disabled",
			OS:        "linux",
			Arch:      "amd64",
			Limits:    &model.Limits{TimeoutSeconds: 120, MemoryMB: 512, CPUMillis: 1000},
		},
		Recipe:          recipe,
		Runs:            runInputs,
		PatchCheck:      outcome.PatchCheck,
		Limitations:     limitations,
		CreatedAt:       time.Date(2026, 12, 15, 18, 42, 10, 0, time.UTC),
		LogExcerptBytes: 4096,
	})
	if err != nil {
		panic(err)
	}
	if err := evidence.Seal(built.Bundle); err != nil {
		panic(err)
	}

	tmp, err := os.MkdirTemp("", "proofgate-example-*")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(tmp)
	if err := built.Write(tmp); err != nil {
		panic(err)
	}
	if data, err := os.ReadFile(filepath.Join(tmp, "bundle.json")); err != nil {
		panic(err)
	} else if _, err := evidence.VerifyBundleJSON(data, nil); err != nil {
		panic(err)
	} else if err := os.WriteFile(filepath.Join(root, "examples", "evidence-bundle.example.json"), data, 0o644); err != nil {
		panic(err)
	}
	if data, err := os.ReadFile(filepath.Join(tmp, "bundle.md")); err != nil {
		panic(err)
	} else if err := os.WriteFile(filepath.Join(root, "examples", "evidence-bundle.example.md"), data, 0o644); err != nil {
		panic(err)
	}
	logDir := filepath.Join(root, "examples", "logs")
	if err := os.MkdirAll(logDir, 0o755); err != nil {
		panic(err)
	}
	entries, err := os.ReadDir(logDir)
	if err != nil {
		panic(err)
	}
	for _, entry := range entries {
		_ = os.Remove(filepath.Join(logDir, entry.Name()))
	}
	for i := 1; i <= recipe.RunsPerPhase; i++ {
		for _, phase := range []string{model.PhaseBefore, model.PhaseAfter} {
			name := fmt.Sprintf("%s-%d.log", phase, i)
			data, err := os.ReadFile(filepath.Join(tmp, "logs", name))
			if err != nil {
				panic(err)
			}
			if err := os.WriteFile(filepath.Join(logDir, name), data, 0o644); err != nil {
				panic(err)
			}
		}
	}
	fmt.Printf("wrote examples/evidence-bundle.example.json (%s), bundle.md, and logs\n", built.Bundle.BundleID)
}

func runModel(r evidence.RunInput) model.Run {
	return model.Run{
		Phase:      r.Phase,
		Index:      r.Index,
		ExitCode:   r.ExitCode,
		DurationMS: r.DurationMS,
		Outcome:    r.Outcome,
		Signal:     r.Signal,
	}
}
