package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"proofgate/internal/config"
	"proofgate/internal/evidence"
	"proofgate/internal/imagebuild"
	"proofgate/internal/imagepin"
	"proofgate/internal/ingest"
	"proofgate/internal/model"
	"proofgate/internal/recipe"
	"proofgate/internal/sandbox"
	"proofgate/internal/verifier"
	"proofgate/internal/version"
	"proofgate/internal/workspace"
)

type verifyOptions struct {
	report            string
	repo              string
	image             string
	pull              bool
	dockerfile        string
	buildContext      string
	composeFile       string
	composeService    string
	devcontainer      string
	allowBuildNetwork bool
	out               string
	config            string
	signKey           string
	runs              int
	noHistory         bool
}

func parseVerifyFlags(command string, args []string, stdout, stderr io.Writer) (verifyOptions, bool, int) {
	var opts verifyOptions
	if hasHelpFlag(args) {
		printVerifyUsage(stdout, command)
		return opts, true, ExitOK
	}
	fs := flag.NewFlagSet("proofgate "+command, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { printVerifyUsage(fs.Output(), command) }
	fs.StringVar(&opts.report, "report", "", "report file (required)")
	fs.StringVar(&opts.repo, "repo", ".", "local git repository")
	fs.StringVar(&opts.image, "image", "", "digest-pinned image reference override")
	fs.BoolVar(&opts.pull, "pull", false, "explicitly pull the digest-pinned image before running")
	fs.StringVar(&opts.dockerfile, "dockerfile", "", "build the sandbox image from a Dockerfile")
	fs.StringVar(&opts.buildContext, "build-context", "", "build context directory for --dockerfile (default: Dockerfile's directory)")
	fs.StringVar(&opts.composeFile, "compose-file", "", "Compose YAML file whose service image/build defines the sandbox image")
	fs.StringVar(&opts.composeService, "compose-service", "", "service name for --compose-file when the file defines multiple services")
	fs.StringVar(&opts.devcontainer, "devcontainer", "", "devcontainer.json file (or directory) defining the sandbox image")
	fs.BoolVar(&opts.allowBuildNetwork, "allow-build-network", false, "allow network access during Dockerfile build RUN steps (default: disabled)")
	fs.StringVar(&opts.out, "out", "", "exact output directory")
	fs.StringVar(&opts.config, "config", "", "YAML config path")
	fs.StringVar(&opts.signKey, "sign-key", "", "signing private key PEM path (Ed25519 or hybrid Ed25519 + ML-DSA-65)")
	fs.IntVar(&opts.runs, "runs", 0, "override runs_per_phase (1-50)")
	fs.BoolVar(&opts.noHistory, "no-history", false, "do not record local verification history")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return opts, true, ExitOK
		}
		return opts, true, ExitError
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "proofgate %s: unexpected positional argument %q\n\n", command, fs.Arg(0))
		printVerifyUsage(stderr, command)
		return opts, true, ExitError
	}
	if opts.report == "" {
		return opts, true, usageError(stderr, "%s requires --report FILE", command)
	}
	if opts.runs != 0 && (opts.runs < 1 || opts.runs > 50) {
		return opts, true, usageError(stderr, "--runs must be between 1 and 50, got %d", opts.runs)
	}
	buildSources := 0
	for _, value := range []string{opts.dockerfile, opts.composeFile, opts.devcontainer} {
		if value != "" {
			buildSources++
		}
	}
	switch {
	case buildSources > 1:
		return opts, true, usageError(stderr, "specify only one of --dockerfile, --compose-file or --devcontainer")
	case opts.buildContext != "" && opts.dockerfile == "":
		return opts, true, usageError(stderr, "--build-context requires --dockerfile")
	case opts.composeService != "" && opts.composeFile == "":
		return opts, true, usageError(stderr, "--compose-service requires --compose-file")
	case opts.image != "" && buildSources > 0:
		return opts, true, usageError(stderr, "--image cannot be combined with --dockerfile, --compose-file or --devcontainer")
	case opts.pull && buildSources > 0:
		return opts, true, usageError(stderr, "--pull applies only to a digest-pinned image, not a build source")
	case opts.allowBuildNetwork && buildSources == 0:
		return opts, true, usageError(stderr, "--allow-build-network requires --dockerfile, --compose-file or --devcontainer")
	}
	return opts, false, 0
}

func runVerify(ctx context.Context, command string, requirePatch bool, args []string, stdout, stderr io.Writer, deps Deps) int {
	opts, done, code := parseVerifyFlags(command, args, stdout, stderr)
	if done {
		return code
	}

	cfg, cfgPath, found, err := config.Lookup(".", opts.config)
	if err != nil {
		return usageError(stderr, "%v", err)
	}
	if found {
		fmt.Fprintf(stderr, "proofgate %s: using config %s\n", command, cfgPath)
	}

	report, err := ingest.ParseFile(opts.report)
	if err != nil {
		if errors.Is(err, ingest.ErrIncomplete) {
			fmt.Fprintf(stderr, "proofgate %s: needs_information: %v\n", command, err)
			return ExitNeedsInformation
		}
		return usageError(stderr, "read report: %v", err)
	}

	buildSource := opts.dockerfile != "" || opts.composeFile != "" || opts.devcontainer != ""
	var imageReq imagebuild.Request
	if buildSource {
		imageReq = imagebuild.Request{
			Dockerfile:        opts.dockerfile,
			BuildContext:      opts.buildContext,
			ComposeFile:       opts.composeFile,
			ComposeService:    opts.composeService,
			Devcontainer:      opts.devcontainer,
			AllowBuildNetwork: opts.allowBuildNetwork,
		}
	} else {
		imageRef := report.BaseImage
		if opts.image != "" {
			imageRef, err = imagepin.Parse(opts.image)
			if err != nil {
				return usageError(stderr, "--image: %v", err)
			}
		}
		if imageRef.Pinned == "" {
			fmt.Fprintf(stderr, "proofgate %s: needs_information: no pinned container image; set subject.base_image in the report, pass --image repo@sha256:<64 hex>, or supply a sandbox build with --dockerfile, --compose-file or --devcontainer\n", command)
			return ExitNeedsInformation
		}
		imageReq = imagebuild.Request{Image: imageRef.Pinned, Pull: opts.pull}
	}
	imagePlan, err := imagebuild.PlanSource(imageReq)
	if err != nil {
		if errors.Is(err, imagebuild.ErrInvalidSource) {
			fmt.Fprintf(stderr, "proofgate %s: needs_information: %v\n", command, err)
			return ExitNeedsInformation
		}
		return usageError(stderr, "prepare sandbox image source: %v", err)
	}

	if opts.runs != 0 {
		report.Recipe.RunsPerPhase = opts.runs
	} else if report.Recipe.RunsPerPhase == 0 {
		// The config value is the default for reports that do not specify a
		// recipe run count. An explicit recipe run count is part of the claim.
		report.Recipe.RunsPerPhase = cfg.RunsPerPhase
	}
	recipeValue, err := recipe.Normalize(report.Recipe)
	if err != nil {
		fmt.Fprintf(stderr, "proofgate %s: needs_information: invalid recipe: %v\n", command, err)
		return ExitNeedsInformation
	}
	if err := recipe.Validate(recipeValue); err != nil {
		fmt.Fprintf(stderr, "proofgate %s: needs_information: invalid recipe: %v\n", command, err)
		return ExitNeedsInformation
	}

	patchRequested := report.Subject.HeadCommit != ""
	if requirePatch && !patchRequested {
		fmt.Fprintf(stderr, "proofgate patch-check: needs_information: subject.head_commit is required for patch-check\n")
		return ExitNeedsInformation
	}

	runner := deps.runner()
	checkCtx, cancelCheck := context.WithTimeout(ctx, 20*time.Second)
	info, err := runner.Check(checkCtx)
	cancelCheck()
	if err != nil {
		fmt.Fprintf(stderr, "proofgate %s: Docker runner is not available: %v\n", command, err)
		fmt.Fprintln(stderr, "Install a Docker-compatible runtime, start its daemon, and ensure the docker CLI is on PATH before running ProofGate.")
		return ExitError
	}

	baseSnap, err := workspace.Prepare(ctx, opts.repo, report.Subject.BaseCommit)
	if err != nil {
		if errors.Is(err, workspace.ErrCommitNotFound) {
			fmt.Fprintf(stderr, "proofgate %s: needs_information: base_commit %s was not found in repository %q: %v\n", command, report.Subject.BaseCommit, opts.repo, err)
			return ExitNeedsInformation
		}
		return usageError(stderr, "prepare base snapshot: %v", err)
	}
	snapshots := []*workspace.Snapshot{baseSnap}
	defer func() {
		for _, snap := range snapshots {
			if cleanupErr := snap.Cleanup(); cleanupErr != nil {
				fmt.Fprintf(stderr, "proofgate: warning: clean up snapshot: %v\n", cleanupErr)
			}
		}
	}()

	var headSnap *workspace.Snapshot
	if patchRequested {
		headSnap, err = workspace.Prepare(ctx, opts.repo, report.Subject.HeadCommit)
		if err != nil {
			if errors.Is(err, workspace.ErrCommitNotFound) {
				fmt.Fprintf(stderr, "proofgate %s: needs_information: head_commit %s was not found in repository %q: %v\n", command, report.Subject.HeadCommit, opts.repo, err)
				return ExitNeedsInformation
			}
			return usageError(stderr, "prepare patched snapshot: %v", err)
		}
		snapshots = append(snapshots, headSnap)
	}

	if imagePlan.IsBuild() || imagePlan.Pull {
		fmt.Fprintf(stderr, "proofgate %s: %s\n", command, imagePlan.Description)
	}
	imageResult, err := deps.images(cfg).Resolve(ctx, imagePlan)
	if err != nil {
		if ctx.Err() != nil {
			fmt.Fprintf(stderr, "proofgate %s: interrupted: %v\n", command, ctx.Err())
			return ExitError
		}
		fmt.Fprintf(stderr, "proofgate %s: sandbox image preparation failed: %v\n", command, err)
		return ExitError
	}
	if imageResult.ImageRef.Pinned == "" || imageResult.Digest == "" {
		return usageError(stderr, "sandbox image preparation returned an incomplete image reference")
	}

	limits := model.Limits{
		TimeoutSeconds: cfg.TimeoutSeconds,
		MemoryMB:       cfg.MemoryMB,
		CPUMillis:      cfg.CPUMillis,
	}
	runInputs := make([]evidence.RunInput, 0, recipeValue.RunsPerPhase)
	if patchRequested {
		runInputs = make([]evidence.RunInput, 0, recipeValue.RunsPerPhase*2)
	}
	before := make([]model.Run, 0, recipeValue.RunsPerPhase)
	after := make([]model.Run, 0, recipeValue.RunsPerPhase)

	phases := []struct {
		phase string
		snap  *workspace.Snapshot
	}{
		{phase: model.PhaseBefore, snap: baseSnap},
	}
	if patchRequested {
		phases = append(phases, struct {
			phase string
			snap  *workspace.Snapshot
		}{phase: model.PhaseAfter, snap: headSnap})
	}

	for _, phaseInfo := range phases {
		for index := 1; index <= recipeValue.RunsPerPhase; index++ {
			if err := ctx.Err(); err != nil {
				fmt.Fprintf(stderr, "proofgate %s: interrupted: %v\n", command, err)
				return ExitError
			}
			started := deps.now().UTC()
			spec := sandbox.Spec{
				ImageRef:      imageResult.ImageRef.Pinned,
				Command:       append([]string(nil), recipeValue.Command...),
				WorkingDir:    recipeValue.WorkingDir,
				SnapshotDir:   phaseInfo.snap.Dir,
				Limits:        limits,
				PidsLimit:     cfg.PidsLimit,
				TmpfsMB:       cfg.TmpfsMB,
				LogLimitBytes: cfg.LogLimitBytes,
			}
			result, runErr := runner.Run(ctx, spec)
			ri := evidence.RunInput{
				Phase:     phaseInfo.phase,
				Index:     index,
				StartedAt: started,
			}
			if runErr != nil {
				if ctx.Err() != nil {
					fmt.Fprintf(stderr, "proofgate %s: interrupted: %v\n", command, ctx.Err())
					return ExitError
				}
				// A runner failure is not silently skipped: it is recorded as
				// an error run, which makes the verdict inconclusive if it is
				// in the vulnerable phase (or prevents a patch from passing).
				ri.ExitCode = -1
				ri.Outcome = model.OutcomeError
				ri.Log = []byte(fmt.Sprintf("proofgate: sandbox runner error: %v\n", runErr))
			} else {
				ri.ExitCode = result.ExitCode
				ri.DurationMS = result.DurationMS
				ri.Log = result.Log
				ri.LogTruncated = result.LogTruncated
				if !result.StartedAt.IsZero() {
					ri.StartedAt = result.StartedAt.UTC()
				}
				if result.TimedOut {
					ri.Outcome = model.OutcomeTimeout
				} else {
					ri.Outcome = verifier.ClassifyRun(recipeValue, phaseInfo.phase, result.ExitCode, false)
				}
				if ri.Outcome == model.OutcomeVulnerableSignal {
					ri.Signal = fmt.Sprintf("exit code %d matched the expected vulnerable exit code", result.ExitCode)
				}
			}
			runInputs = append(runInputs, ri)
			modelRun := model.Run{
				Phase:      ri.Phase,
				Index:      ri.Index,
				ExitCode:   ri.ExitCode,
				DurationMS: ri.DurationMS,
				Outcome:    ri.Outcome,
				Signal:     ri.Signal,
			}
			if phaseInfo.phase == model.PhaseBefore {
				before = append(before, modelRun)
			} else {
				after = append(after, modelRun)
			}
		}
	}

	outcome := verifier.Evaluate(verifier.Input{
		Recipe:         recipeValue,
		PatchRequested: patchRequested,
		Before:         before,
		After:          after,
	})
	if outcome.PatchCheck != nil && headSnap != nil {
		outcome.PatchCheck.BaseCommit = baseSnap.Commit
		outcome.PatchCheck.HeadCommit = headSnap.Commit
	}

	limitations := verifier.Limitations(outcome)
	if imageResult.Built {
		limitations = append(limitations, "The sandbox image was built locally from an operator-supplied build definition before verification. Build steps run on the Docker builder rather than inside the hardened verification container; the verification runs themselves used the isolation settings recorded in this bundle.")
	}
	if imageResult.Pulled {
		limitations = append(limitations, "The sandbox image was fetched by an explicit operator-requested pull before verification; the verification runs themselves used the isolation settings recorded in this bundle.")
	}
	limitations = append(limitations,
		"This bundle was produced by ProofGate's deterministic verifier; no language model was used to decide the verdict.",
		"An optional signature, when present, binds the canonical bundle content to a signing key; it does not by itself prove the claim or establish that the signer is trustworthy.",
	)

	osName := info.OS
	if osName == "" {
		osName = "linux"
	}
	arch := info.Arch
	if arch == "" {
		arch = fallbackArch()
	}
	runnerName := "docker"
	if info.Version != "" {
		runnerName = "docker/" + info.Version
	}
	environment := model.Environment{
		Runner:    runnerName,
		Isolation: "docker",
		Network:   "disabled",
		OS:        osName,
		Arch:      arch,
		Limits:    &limits,
	}
	subject := report.Subject
	subject.BaseCommit = baseSnap.Commit
	subject.BaseImageDigest = imageResult.Digest
	if headSnap != nil {
		subject.HeadCommit = headSnap.Commit
	} else {
		subject.HeadCommit = ""
	}
	claim := report.Claim
	claim.ReportSHA256 = report.RawSHA256

	var buildLog *evidence.BuildLogInput
	if imageResult.Built || imageResult.Pulled {
		description := "Output of sandbox image build"
		if imageResult.Pulled && !imageResult.Built {
			description = "Output of explicit sandbox image pull"
		}
		buildLog = &evidence.BuildLogInput{
			Data:        append([]byte(nil), imageResult.Log...),
			Truncated:   imageResult.LogTruncated,
			Description: description,
		}
	}

	built, err := evidence.Build(evidence.BuildInput{
		Generator:       version.Generator(),
		Subject:         subject,
		Claim:           claim,
		Verdict:         outcome.Verdict,
		Environment:     environment,
		Recipe:          recipeValue,
		Runs:            runInputs,
		PatchCheck:      outcome.PatchCheck,
		Limitations:     limitations,
		CreatedAt:       deps.now().UTC(),
		LogExcerptBytes: cfg.LogExcerptBytes,
		BuildLog:        buildLog,
	})
	if err != nil {
		return usageError(stderr, "build evidence bundle: %v", err)
	}
	if err := evidence.Seal(built.Bundle); err != nil {
		return usageError(stderr, "seal evidence bundle: %v", err)
	}
	if opts.signKey != "" {
		keyPEM, readErr := os.ReadFile(opts.signKey)
		if readErr != nil {
			return usageError(stderr, "read signing key: %v", readErr)
		}
		signingKey, parseErr := evidence.ParseSigningKeyPEM(keyPEM)
		if parseErr != nil {
			return usageError(stderr, "parse signing key: %v", parseErr)
		}
		if err := evidence.SignBundle(built.Bundle, signingKey); err != nil {
			return usageError(stderr, "sign evidence bundle: %v", err)
		}
	}

	outDir := opts.out
	if outDir == "" {
		outDir = filepath.Join(cfg.OutputDir, built.Bundle.BundleID)
	}
	outDirAbs, err := filepath.Abs(outDir)
	if err != nil {
		return usageError(stderr, "resolve output directory: %v", err)
	}
	if err := built.Write(outDirAbs); err != nil {
		return usageError(stderr, "write evidence bundle: %v", err)
	}
	historyID, historyPath := recordVerification(ctx, cfg, opts.noHistory, built.Bundle, filepath.Join(outDirAbs, "bundle.json"), deps.now().UTC(), stderr)

	fmt.Fprint(stdout, evidence.RenderMarkdown(built.Bundle))
	if len(runInputs) > 0 {
		fmt.Fprintln(stdout)
	}
	for _, reason := range outcome.Reasons {
		fmt.Fprintf(stdout, "- %s\n", reason)
	}
	fmt.Fprintf(stdout, "\nBundle: %s\nSummary: %s\n", filepath.Join(outDirAbs, "bundle.json"), filepath.Join(outDirAbs, "bundle.md"))
	if historyID > 0 {
		fmt.Fprintf(stdout, "History: #%d (%s)\n", historyID, historyPath)
	}
	return exitForVerdict(outcome.Verdict)
}
