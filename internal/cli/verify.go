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

	"proofgate/internal/assist"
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
	useReportImage    bool
	pull              bool
	dockerfile        string
	buildContext      string
	composeFile       string
	composeService    string
	devcontainer      string
	allowBuildNetwork bool
	assist            bool
	assistPolicy      string
	assistEndpoint    string
	assistModel       string
	assistKeyFile     string
	assistLog         string
	isolation         string
	containerRuntime  string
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
	fs.BoolVar(&opts.useReportImage, "use-report-image", false, "run the image named in the untrusted report's subject.base_image (off by default; never pulled)")
	fs.BoolVar(&opts.pull, "pull", false, "explicitly pull the digest-pinned --image before running")
	fs.StringVar(&opts.dockerfile, "dockerfile", "", "build the sandbox image from a Dockerfile")
	fs.StringVar(&opts.buildContext, "build-context", "", "build context directory for --dockerfile (default: Dockerfile's directory)")
	fs.StringVar(&opts.composeFile, "compose-file", "", "Compose YAML file whose service image/build defines the sandbox image")
	fs.StringVar(&opts.composeService, "compose-service", "", "service name for --compose-file when the file defines multiple services")
	fs.StringVar(&opts.devcontainer, "devcontainer", "", "devcontainer.json file (or directory) defining the sandbox image")
	fs.BoolVar(&opts.allowBuildNetwork, "allow-build-network", false, "allow network access during Dockerfile build RUN steps (default: disabled)")
	fs.BoolVar(&opts.assist, "assist", false, "use an explicitly opted-in BYO-key model assistant to propose a missing recipe")
	fs.StringVar(&opts.assistPolicy, "assist-policy", "", "strict YAML allowlist policy for --assist")
	fs.StringVar(&opts.assistEndpoint, "assist-endpoint", "", "OpenAI-compatible chat completions endpoint URL for --assist")
	fs.StringVar(&opts.assistModel, "assist-model", "", "model name for --assist")
	fs.StringVar(&opts.assistKeyFile, "assist-key-file", "", "file containing the operator-supplied API key for --assist")
	fs.StringVar(&opts.assistLog, "assist-log", "", "standalone assistant action log path (default under output directory)")
	fs.StringVar(&opts.isolation, "isolation", "", "container isolation profile: docker (default), docker_rootless, gvisor or other")
	fs.StringVar(&opts.containerRuntime, "container-runtime", "", "Docker runtime name for --isolation other (for example kata-runtime)")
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
	case opts.useReportImage && (opts.image != "" || buildSources > 0):
		return opts, true, usageError(stderr, "--use-report-image cannot be combined with --image, --dockerfile, --compose-file or --devcontainer")
	case opts.pull && opts.useReportImage:
		return opts, true, usageError(stderr, "--pull cannot be combined with --use-report-image: an image named by the untrusted report is never pulled; pass the reference with --image instead")
	case opts.pull && opts.image == "":
		return opts, true, usageError(stderr, "--pull requires --image repo@sha256:<64 hex>; an image named by the untrusted report is never pulled")
	case opts.allowBuildNetwork && buildSources == 0:
		return opts, true, usageError(stderr, "--allow-build-network requires --dockerfile, --compose-file or --devcontainer")
	}
	assistFlagsUsed := opts.assistPolicy != "" || opts.assistEndpoint != "" || opts.assistModel != "" || opts.assistKeyFile != "" || opts.assistLog != ""
	if assistFlagsUsed && !opts.assist {
		return opts, true, usageError(stderr, "--assist-policy, --assist-endpoint, --assist-model, --assist-key-file and --assist-log require --assist")
	}
	if opts.isolation != "" && opts.isolation != "docker" && opts.isolation != "docker_rootless" && opts.isolation != "gvisor" && opts.isolation != "other" {
		return opts, true, usageError(stderr, "--isolation must be \"docker\", \"docker_rootless\", \"gvisor\" or \"other\", got %q", opts.isolation)
	}
	if opts.containerRuntime != "" {
		if err := sandbox.ValidateRuntimeName(opts.containerRuntime); err != nil {
			return opts, true, usageError(stderr, "--container-runtime: %v", err)
		}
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
	isolation := cfg.Isolation
	if opts.isolation != "" {
		isolation = opts.isolation
	}
	containerRuntime := cfg.ContainerRuntime
	if opts.containerRuntime != "" {
		containerRuntime = opts.containerRuntime
	}
	runtimeName := ""
	switch isolation {
	case "docker", "docker_rootless":
		if containerRuntime != "" {
			return usageError(stderr, "--container-runtime is only allowed with isolation \"other\"")
		}
	case "gvisor":
		if containerRuntime != "" {
			return usageError(stderr, "--container-runtime is only allowed with isolation \"other\"; gvisor uses the fixed Docker runtime \"runsc\"")
		}
		runtimeName = "runsc"
	case "other":
		if containerRuntime == "" {
			return usageError(stderr, "isolation \"other\" requires --container-runtime NAME (or config container_runtime)")
		}
		if err := sandbox.ValidateRuntimeName(containerRuntime); err != nil {
			return usageError(stderr, "isolation \"other\": container_runtime: %v", err)
		}
		runtimeName = containerRuntime
	default:
		return usageError(stderr, "isolation must be \"docker\", \"docker_rootless\", \"gvisor\" or \"other\", got %q", isolation)
	}

	report, err := ingest.ParseFileWithOptions(opts.report, ingest.ParseOptions{AllowMissingRecipe: opts.assist})
	if err != nil {
		if errors.Is(err, ingest.ErrIncomplete) {
			fmt.Fprintf(stderr, "proofgate %s: needs_information: %v\n", command, err)
			return ExitNeedsInformation
		}
		return usageError(stderr, "read report: %v", err)
	}

	buildSource := opts.dockerfile != "" || opts.composeFile != "" || opts.devcontainer != ""
	var imageReq imagebuild.Request
	imageFromReport := false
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
		// The sandbox image is operator input. The report's subject.base_image
		// is untrusted: it is used only when the operator explicitly opts in
		// with --use-report-image, and it is never pulled.
		var imageRef imagepin.Ref
		switch {
		case opts.image != "":
			imageRef, err = imagepin.Parse(opts.image)
			if err != nil {
				return usageError(stderr, "--image: %v", err)
			}
		case opts.useReportImage:
			imageRef = report.BaseImage
			imageFromReport = imageRef.Pinned != ""
		}
		if imageRef.Pinned == "" {
			switch {
			case opts.useReportImage:
				fmt.Fprintf(stderr, "proofgate %s: needs_information: --use-report-image was passed but the report has no subject.base_image; pass --image repo@sha256:<64 hex> or supply a sandbox build with --dockerfile, --compose-file or --devcontainer\n", command)
			case report.BaseImage.Pinned != "":
				fmt.Fprintf(stderr, "proofgate %s: needs_information: no operator-chosen container image; the report names subject.base_image %s, but report content is untrusted and is not used to choose the sandbox image. Pass --image repo@sha256:<64 hex>, supply a sandbox build with --dockerfile, --compose-file or --devcontainer, or pass --use-report-image to run the report's image (local only, never pulled)\n", command, report.BaseImage.Pinned)
			default:
				fmt.Fprintf(stderr, "proofgate %s: needs_information: no pinned container image; pass --image repo@sha256:<64 hex> or supply a sandbox build with --dockerfile, --compose-file or --devcontainer\n", command)
			}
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

	prepareRecipe := func() (model.Recipe, error) {
		if opts.runs != 0 {
			report.Recipe.RunsPerPhase = opts.runs
		} else if report.Recipe.RunsPerPhase == 0 {
			// The config value is the default for reports that do not specify a
			// recipe run count. An explicit recipe run count is part of the claim.
			report.Recipe.RunsPerPhase = cfg.RunsPerPhase
		}
		value, err := recipe.Normalize(report.Recipe)
		if err != nil {
			return model.Recipe{}, err
		}
		if err := recipe.Validate(value); err != nil {
			return model.Recipe{}, err
		}
		return value, nil
	}
	var recipeValue model.Recipe
	recipeReady := false
	if report.RecipePresent {
		recipeValue, err = prepareRecipe()
		if err != nil {
			fmt.Fprintf(stderr, "proofgate %s: needs_information: invalid recipe: %v\n", command, err)
			return ExitNeedsInformation
		}
		recipeReady = true
	}

	var assistPolicy *assist.Policy
	var assistClient *assist.Client
	var assistLogPath string
	var assistUsed bool
	var assistLogBytes []byte
	var assistLogTruncated bool
	if !recipeReady {
		if !opts.assist {
			fmt.Fprintf(stderr, "proofgate %s: needs_information: recipe is required\n", command)
			return ExitNeedsInformation
		}
		if opts.assistPolicy == "" || opts.assistEndpoint == "" || opts.assistModel == "" || opts.assistKeyFile == "" {
			return usageError(stderr, "--assist with a missing recipe requires --assist-policy, --assist-endpoint, --assist-model and --assist-key-file")
		}
		assistPolicy, err = assist.LoadPolicyFile(opts.assistPolicy)
		if err != nil {
			return usageError(stderr, "%v", err)
		}
		if err := assistPolicy.Authorize(report.Claim.Source, report.Subject.Repo); err != nil {
			return usageError(stderr, "assistant not allowed: %v", err)
		}
		assistClient, err = assist.NewClient(opts.assistEndpoint, opts.assistModel, opts.assistKeyFile, assistPolicy.RequestTimeout)
		if err != nil {
			return usageError(stderr, "%v", err)
		}
		assistLogPath, err = resolveAssistLogPath(opts.assistLog, opts.out, cfg.OutputDir)
		if err != nil {
			return usageError(stderr, "assist log: %v", err)
		}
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
	if runtimeName != "" {
		checker, ok := runner.(sandbox.RuntimeChecker)
		if !ok {
			fmt.Fprintf(stderr, "proofgate %s: isolation profile %q requires a runner that can verify the Docker runtime %q; refusing to fall back to the default runtime\n", command, isolation, runtimeName)
			return ExitError
		}
		if err := checker.CheckRuntime(ctx, runtimeName); err != nil {
			fmt.Fprintf(stderr, "proofgate %s: requested isolation %q (Docker runtime %q) is not available: %v\n", command, isolation, runtimeName, err)
			fmt.Fprintln(stderr, "Register the runtime with the Docker daemon (for gVisor, runsc) or use --isolation docker. ProofGate never silently falls back to a weaker runtime.")
			return ExitError
		}
	}
	if isolation == "docker_rootless" {
		checker, ok := runner.(sandbox.RootlessChecker)
		if !ok {
			fmt.Fprintf(stderr, "proofgate %s: isolation profile %q requires a runner that can verify rootless Docker; refusing to fall back to a rootful daemon\n", command, isolation)
			return ExitError
		}
		if err := checker.CheckRootless(ctx); err != nil {
			fmt.Fprintf(stderr, "proofgate %s: requested isolation %q requires a rootless Docker daemon: %v\n", command, isolation, err)
			fmt.Fprintln(stderr, "Use a rootless Docker daemon or isolation: docker. ProofGate never silently falls back to a weaker runtime.")
			return ExitError
		}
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
	if !recipeReady {
		assistUsed = true
		fmt.Fprintf(stderr, "proofgate %s: assistant completion enabled by policy (max_steps=%d, network disabled in sandbox)\n", command, assistPolicy.MaxSteps)
		outcome, assistErr := assist.Complete(ctx, assistClient, runner, assist.Request{
			Claim:         report.Claim,
			Subject:       report.Subject,
			ReportText:    report.RawText,
			BaseCommit:    baseSnap.Commit,
			SnapshotDir:   baseSnap.Dir,
			ImageRef:      imageResult.ImageRef.Pinned,
			Runtime:       runtimeName,
			Limits:        limits,
			PidsLimit:     cfg.PidsLimit,
			TmpfsMB:       cfg.TmpfsMB,
			LogLimitBytes: cfg.LogLimitBytes,
		}, assistPolicy.MaxSteps)
		assistLogBytes = outcome.Log
		assistLogTruncated = outcome.LogTruncated
		standalone := standaloneAssistLog(assistLogBytes, assistLogTruncated)
		standalone, _ = evidence.RedactLog(standalone)
		if writeErr := writeAssistLogFile(assistLogPath, standalone); writeErr != nil {
			if assistErr != nil {
				fmt.Fprintf(stderr, "proofgate %s: assistant failed: %v; also failed to write action log: %v\n", command, assistErr, writeErr)
			} else {
				fmt.Fprintf(stderr, "proofgate %s: failed to write assistant action log: %v\n", command, writeErr)
			}
			return ExitError
		}
		fmt.Fprintf(stderr, "proofgate %s: assistant action log: %s\n", command, assistLogPath)
		if assistErr != nil {
			if ctx.Err() != nil {
				fmt.Fprintf(stderr, "proofgate %s: interrupted: %v\n", command, ctx.Err())
				return ExitError
			}
			if errors.Is(assistErr, assist.ErrNoRecipe) {
				fmt.Fprintf(stderr, "proofgate %s: needs_information: %v\n", command, assistErr)
				return ExitNeedsInformation
			}
			fmt.Fprintf(stderr, "proofgate %s: assistant failed: %v\n", command, assistErr)
			return ExitError
		}
		report.Recipe = outcome.Recipe
		recipeValue, err = prepareRecipe()
		if err != nil {
			fmt.Fprintf(stderr, "proofgate %s: needs_information: invalid assistant recipe: %v\n", command, err)
			return ExitNeedsInformation
		}
		recipeReady = true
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
				Runtime:       runtimeName,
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
	if imageFromReport {
		limitations = append(limitations, "The sandbox image was chosen by the untrusted report (subject.base_image) because the operator passed --use-report-image. Whoever controls that image controls the environment the reproducer ran in, so this verdict is only as trustworthy as the image; it was used only because it already existed locally and was not pulled.")
	}
	if imageResult.Built {
		limitations = append(limitations, "The sandbox image was built locally from an operator-supplied build definition before verification. Build steps run on the Docker builder rather than inside the hardened verification container; the verification runs themselves used the isolation settings recorded in this bundle.")
	}
	if imageResult.Pulled {
		limitations = append(limitations, "The sandbox image was fetched by an explicit operator-requested pull before verification; the verification runs themselves used the isolation settings recorded in this bundle.")
	}
	if assistUsed {
		limitations = append(limitations, "An explicitly enabled language-model assistant was used to propose commands and/or a reproduction recipe; model output is untrusted. Every proposed command ran only through the Docker sandbox with network disabled, bounded resources and no host secrets, and the verdict was computed deterministically from the recorded runs. The assistant action log is included as a bundle artifact.")
	}
	switch isolation {
	case "gvisor":
		limitations = append(limitations, "The verification ran with the operator-selected gVisor container runtime (runsc); this provides additional isolation defense in depth but is not a formal security certification or a guarantee against all kernel/container escape classes.")
	case "docker_rootless":
		limitations = append(limitations, "The verification ran on a Docker daemon that reported rootless mode in its SecurityOptions; this improves daemon privilege isolation but is not a formal security certification or a guarantee against all kernel/container escape classes.")
	case "other":
		limitations = append(limitations, fmt.Sprintf("The verification ran with the operator-selected Docker runtime %q (isolation \"other\"); ProofGate verified the runtime name is registered with the daemon but did not attest its underlying implementation, configuration or isolation guarantees.", containerRuntime))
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
		Isolation: isolation,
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
	var assistLog *evidence.BuildLogInput
	if assistUsed {
		assistLog = &evidence.BuildLogInput{
			Data:        append([]byte(nil), assistLogBytes...),
			Truncated:   assistLogTruncated,
			Description: "Output of agent-assisted completion",
			Redacted:    true,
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
		AssistLog:       assistLog,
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
