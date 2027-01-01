// Package cli implements the ProofGate command-line interface.
//
// Exit codes for verify and patch-check are part of the interface:
//
//	0  reproduced (or command/help/version succeeded for non-verification commands)
//	1  usage, I/O, configuration, Docker or other operational error
//	2  not_reproduced
//	3  needs_information (incomplete or malformed report/config/image/commit)
//	4  inconclusive
//
// A verification that reaches a verdict always writes an evidence bundle
// unless writing itself fails. Preflight needs_information failures do not
// write a bundle: the evidence-bundle schema requires a complete subject and
// recipe, and a bundle with invented runs would be misleading.
package cli

import (
	"context"
	"fmt"
	"io"
	"runtime"
	"time"

	"proofgate/internal/config"
	"proofgate/internal/imagebuild"
	"proofgate/internal/sandbox"
	"proofgate/internal/version"
)

// Exit codes. See the package comment and README.
const (
	ExitOK               = 0
	ExitError            = 1
	ExitNotReproduced    = 2
	ExitNeedsInformation = 3
	ExitInconclusive     = 4
)

// Deps contains injectable dependencies for tests. Production callers use the
// zero value, which selects the real Docker CLI and the system clock.
type Deps struct {
	Runner sandbox.Runner
	Images imagebuild.Resolver
	Now    func() time.Time
}

func (d Deps) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

func (d Deps) runner() sandbox.Runner {
	if d.Runner != nil {
		return d.Runner
	}
	return sandbox.NewDocker(nil)
}

func (d Deps) images(cfg config.Config) imagebuild.Resolver {
	if d.Images != nil {
		return d.Images
	}
	return imagebuild.NewDocker(&imagebuild.Options{
		Timeout:       time.Duration(cfg.BuildTimeoutSeconds) * time.Second,
		LogLimitBytes: cfg.LogLimitBytes,
	})
}

// fallbackArch is used only if the runtime reports no architecture.
func fallbackArch() string {
	if runtime.GOARCH == "" {
		return "unknown"
	}
	return runtime.GOARCH
}

// Run executes one CLI invocation without the program name and returns its
// process exit code. It never calls os.Exit and never reads host secrets. All
// diagnostics go through a logWriter, because they can quote report text.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer, deps Deps) int {
	safe := &logWriter{w: stderr}
	defer func() { _ = safe.Flush() }()
	return run(ctx, args, stdout, safe, deps)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer, deps Deps) int {
	if len(args) == 0 {
		printUsage(stderr)
		return ExitError
	}
	switch args[0] {
	case "help", "-h", "--help":
		return runHelp(args[1:], stdout, stderr)
	case "version", "--version", "-version":
		if len(args) > 1 {
			return usageError(stderr, "version takes no arguments")
		}
		fmt.Fprintln(stdout, version.String())
		return ExitOK
	case "verify":
		return runVerify(ctx, "verify", false, args[1:], stdout, stderr, deps)
	case "patch-check":
		return runVerify(ctx, "patch-check", true, args[1:], stdout, stderr, deps)
	case "keygen":
		return runKeygen(args[1:], stdout, stderr)
	case "bundle":
		return runBundle(args[1:], stdout, stderr)
	case "policy":
		return runPolicy(args[1:], stdout, stderr)
	case "history":
		return runHistory(ctx, args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "proofgate: unknown command %q\n\n", args[0])
		printUsage(stderr)
		return ExitError
	}
}

func usageError(stderr io.Writer, format string, args ...any) int {
	fmt.Fprintf(stderr, "proofgate: "+format+"\n", args...)
	return ExitError
}

// exitForVerdict maps the four verdicts to the documented exit codes.
func exitForVerdict(verdict string) int {
	switch verdict {
	case "reproduced":
		return ExitOK
	case "not_reproduced":
		return ExitNotReproduced
	case "needs_information":
		return ExitNeedsInformation
	case "inconclusive":
		return ExitInconclusive
	default:
		return ExitError
	}
}
