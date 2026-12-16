package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"proofgate/internal/evidence"
	"proofgate/internal/model"
	"proofgate/internal/policy"
)

func runPolicy(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		printPolicyUsage(stdout)
		if len(args) == 0 {
			return ExitError
		}
		return ExitOK
	}
	switch args[0] {
	case "validate":
		return runPolicyValidate(args[1:], stdout, stderr)
	case "evaluate":
		return runPolicyEvaluate(args[1:], stdout, stderr)
	default:
		return usageError(stderr, "policy: unknown subcommand %q (want \"validate\" or \"evaluate\")", args[0])
	}
}

func runPolicyValidate(args []string, stdout, stderr io.Writer) int {
	if hasHelpFlag(args) {
		printPolicyUsage(stdout)
		return ExitOK
	}
	fs := flag.NewFlagSet("proofgate policy validate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { printPolicyUsage(fs.Output()) }
	path := ""
	fs.StringVar(&path, "policy", "", "YAML policy file; built-in default when empty")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitError
	}
	if fs.NArg() > 0 {
		return usageError(stderr, "policy validate: unexpected positional argument %q", fs.Arg(0))
	}
	p, err := loadPolicy(path)
	if err != nil {
		return usageError(stderr, "policy validate: %v", err)
	}
	fmt.Fprintf(stdout, "Policy is valid (version %d).\n", p.Version)
	for _, verdict := range []string{model.VerdictReproduced, model.VerdictNeedsInformation, model.VerdictNotReproduced, model.VerdictInconclusive} {
		d, _ := p.Decide(verdict)
		fmt.Fprintf(stdout, "  %-16s -> %-13s labels: %v\n", verdict, d.Action, d.Labels)
	}
	return ExitOK
}

func runPolicyEvaluate(args []string, stdout, stderr io.Writer) int {
	if hasHelpFlag(args) {
		printPolicyUsage(stdout)
		return ExitOK
	}
	fs := flag.NewFlagSet("proofgate policy evaluate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { printPolicyUsage(fs.Output()) }
	policyPath := ""
	bundlePath := ""
	verdict := ""
	format := "text"
	fs.StringVar(&policyPath, "policy", "", "YAML policy file; built-in default when empty")
	fs.StringVar(&bundlePath, "bundle", "", "evidence bundle.json to evaluate")
	fs.StringVar(&verdict, "verdict", "", "verdict to evaluate without a bundle (only needs_information is allowed)")
	fs.StringVar(&format, "format", format, "output format: text or json")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitError
	}
	if fs.NArg() > 0 {
		return usageError(stderr, "policy evaluate: unexpected positional argument %q", fs.Arg(0))
	}
	if format != "text" && format != "json" {
		return usageError(stderr, "policy evaluate: --format must be \"text\" or \"json\", got %q", format)
	}
	if bundlePath == "" && verdict == "" {
		return usageError(stderr, "policy evaluate requires either --bundle FILE or --verdict needs_information")
	}
	if bundlePath != "" && verdict != "" {
		return usageError(stderr, "policy evaluate accepts either --bundle or --verdict, not both")
	}
	p, err := loadPolicy(policyPath)
	if err != nil {
		return usageError(stderr, "policy evaluate: %v", err)
	}

	effectiveVerdict := verdict
	if bundlePath != "" {
		data, readErr := os.ReadFile(bundlePath)
		if readErr != nil {
			return usageError(stderr, "policy evaluate: read bundle: %v", readErr)
		}
		// Policy routing must not act on a malformed or self-inconsistent
		// bundle. Signature verification, when a signing key is in use, is a
		// separate check: proofgate bundle verify --public-key.
		bundle, verifyErr := evidence.VerifyBundleJSON(data, nil)
		if verifyErr != nil {
			return usageError(stderr, "policy evaluate: bundle failed verification: %v", verifyErr)
		}
		effectiveVerdict = bundle.Verdict
	} else if verdict != model.VerdictNeedsInformation {
		return usageError(stderr, "policy evaluate: --verdict without a bundle is only allowed for needs_information (got %q)", verdict)
	}

	decision, err := p.Decide(effectiveVerdict)
	if err != nil {
		return usageError(stderr, "policy evaluate: %v", err)
	}
	switch format {
	case "json":
		if err := writeJSON(stdout, decision); err != nil {
			return usageError(stderr, "policy evaluate: write JSON: %v", err)
		}
	default:
		fmt.Fprintf(stdout, "Verdict: %s\nAction: %s\n", decision.Verdict, decision.Action)
		if len(decision.Labels) == 0 {
			fmt.Fprintln(stdout, "Labels: (none)")
		} else {
			fmt.Fprintf(stdout, "Labels: %v\n", decision.Labels)
		}
		if decision.Message != "" {
			fmt.Fprintf(stdout, "\nFollow-up message:\n%s\n", decision.Message)
		}
	}
	return ExitOK
}

func loadPolicy(path string) (*policy.Policy, error) {
	if path == "" {
		return policy.Default(), nil
	}
	return policy.LoadFile(path)
}

func writeJSON(w io.Writer, v any) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return err
	}
	_, err := w.Write(buf.Bytes())
	return err
}
