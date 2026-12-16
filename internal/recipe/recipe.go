// Package recipe defines the reproduction recipe supplied by a report and
// normalizes and validates it for execution.
//
// A recipe is untrusted report content: nothing in this package executes a
// command, starts a process or touches the network.
//
// Normalize applies ProofGate's defaults and returns the normalized
// model.Recipe that is recorded in an evidence bundle and handed to the
// runner:
//
//	runs_per_phase:            3
//	working_dir:               /workspace
//	expected_before_exit_code: 1
//	expected_after_exit_code:  0
//
// In an Input, a zero RunsPerPhase and an empty WorkingDir mean "omitted" and
// are replaced by those defaults. The expected exit codes are pointers so an
// explicit 0 can be told apart from an omitted value. Validate checks a
// model.Recipe that is already normalized; an empty working directory or a
// zero run count is not a normalized value.
package recipe

import (
	"errors"
	"fmt"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"

	"proofgate/internal/model"
)

// Defaults and bounds for a normalized recipe.
const (
	// DefaultRunsPerPhase is the number of runs per phase when a report does
	// not specify runs_per_phase.
	DefaultRunsPerPhase = 3
	// MinRunsPerPhase and MaxRunsPerPhase bound runs_per_phase.
	MinRunsPerPhase = 1
	MaxRunsPerPhase = 50
	// DefaultWorkingDir is the working directory inside the sandbox when a
	// report does not specify one.
	DefaultWorkingDir = "/workspace"
	// DefaultExpectedBeforeExitCode is the exit code that demonstrates the
	// vulnerable behaviour before the patch.
	DefaultExpectedBeforeExitCode = 1
	// DefaultExpectedAfterExitCode is the exit code expected after the patch.
	DefaultExpectedAfterExitCode = 0
)

// defaultGoTestCommand is used when a go_test recipe leaves command empty.
var defaultGoTestCommand = []string{"go", "test", "./..."}

// Input is the raw recipe as it appears in a report or metadata block.
//
// It mirrors model.Recipe, except that the two expected exit codes are
// pointers so that an omitted code can be defaulted while an explicit 0 is
// kept. A zero RunsPerPhase and an empty WorkingDir mean "omitted"; use
// Normalize to obtain the concrete values.
type Input struct {
	Type                   string   `json:"type" yaml:"type"`
	Command                []string `json:"command" yaml:"command"`
	RunsPerPhase           int      `json:"runs_per_phase,omitempty" yaml:"runs_per_phase,omitempty"`
	WorkingDir             string   `json:"working_dir,omitempty" yaml:"working_dir,omitempty"`
	ExpectedBeforeExitCode *int     `json:"expected_before_exit_code,omitempty" yaml:"expected_before_exit_code,omitempty"`
	ExpectedAfterExitCode  *int     `json:"expected_after_exit_code,omitempty" yaml:"expected_after_exit_code,omitempty"`
}

// Normalize applies the documented defaults to in and returns a validated,
// normalized recipe.
//
// Rules:
//   - Type must be "shell", "go_test" or "command".
//   - Command must contain at least one non-empty argument for shell and
//     command recipes. A go_test recipe with no command defaults to
//     ["go", "test", "./..."].
//   - RunsPerPhase 0 means "omitted" and becomes 3; any other value must be
//     within 1..50.
//   - WorkingDir "" means "omitted" and becomes /workspace; otherwise it must
//     be a clean absolute POSIX path without ".." segments, backslashes or
//     control characters.
//   - Nil expected exit codes become 1 (before) and 0 (after); explicit
//     values, including 0, are preserved. The two codes must differ.
//   - Command arguments must be non-empty, valid UTF-8 and free of NUL bytes.
//
// The returned recipe owns a copy of the command slice. On error the zero
// model.Recipe is returned.
func Normalize(in Input) (model.Recipe, error) {
	out := model.Recipe{
		Type:                   in.Type,
		Command:                append([]string(nil), in.Command...),
		RunsPerPhase:           DefaultRunsPerPhase,
		WorkingDir:             DefaultWorkingDir,
		ExpectedBeforeExitCode: DefaultExpectedBeforeExitCode,
		ExpectedAfterExitCode:  DefaultExpectedAfterExitCode,
	}
	if in.RunsPerPhase != 0 {
		out.RunsPerPhase = in.RunsPerPhase
	}
	if in.WorkingDir != "" {
		out.WorkingDir = in.WorkingDir
	}
	if in.ExpectedBeforeExitCode != nil {
		out.ExpectedBeforeExitCode = *in.ExpectedBeforeExitCode
	}
	if in.ExpectedAfterExitCode != nil {
		out.ExpectedAfterExitCode = *in.ExpectedAfterExitCode
	}
	if out.Type == model.RecipeGoTest && len(out.Command) == 0 {
		out.Command = append([]string(nil), defaultGoTestCommand...)
	}
	if err := Validate(out); err != nil {
		return model.Recipe{}, err
	}
	return out, nil
}

// Validate checks an already-normalized model.Recipe.
//
// It rejects unknown recipe types, empty commands, empty command arguments,
// NUL bytes and invalid UTF-8 in arguments, runs_per_phase outside 1..50,
// working directories that are empty, relative, non-clean, contain ".."
// segments or use backslashes or control characters, and recipes whose
// expected before/after exit codes are equal. It does not modify r.
func Validate(r model.Recipe) error {
	switch r.Type {
	case model.RecipeShell, model.RecipeGoTest, model.RecipeCommand:
	case "":
		return errors.New("recipe.type is required; want \"shell\", \"go_test\" or \"command\"")
	default:
		return fmt.Errorf("recipe.type %q is not supported; want \"shell\", \"go_test\" or \"command\"", r.Type)
	}

	if len(r.Command) == 0 {
		return errors.New("recipe.command must contain at least one argument")
	}
	for i, arg := range r.Command {
		if arg == "" {
			return fmt.Errorf("recipe.command[%d] must not be empty", i)
		}
		if i == 0 && strings.TrimSpace(arg) == "" {
			return errors.New("recipe.command[0] must not be blank")
		}
		if !utf8.ValidString(arg) {
			return fmt.Errorf("recipe.command[%d] is not valid UTF-8", i)
		}
		if strings.IndexByte(arg, 0) >= 0 {
			return fmt.Errorf("recipe.command[%d] must not contain a NUL byte", i)
		}
	}

	if r.RunsPerPhase < MinRunsPerPhase || r.RunsPerPhase > MaxRunsPerPhase {
		return fmt.Errorf("recipe.runs_per_phase must be between %d and %d, got %d", MinRunsPerPhase, MaxRunsPerPhase, r.RunsPerPhase)
	}

	if err := validateWorkingDir(r.WorkingDir); err != nil {
		return err
	}

	if r.ExpectedBeforeExitCode == r.ExpectedAfterExitCode {
		return fmt.Errorf("recipe.expected_before_exit_code and recipe.expected_after_exit_code must differ (both are %d)", r.ExpectedBeforeExitCode)
	}
	return nil
}

// validateWorkingDir accepts only a clean, absolute POSIX path with no
// traversal segments, backslashes or control characters.
func validateWorkingDir(dir string) error {
	if dir == "" {
		return errors.New("recipe.working_dir must not be empty; use \"/workspace\" or call Normalize to apply the default")
	}
	if !utf8.ValidString(dir) {
		return errors.New("recipe.working_dir is not valid UTF-8")
	}
	for _, r := range dir {
		if r == '\\' {
			return fmt.Errorf("recipe.working_dir %q must use forward slashes", dir)
		}
		if unicode.IsControl(r) {
			return fmt.Errorf("recipe.working_dir %q must not contain control characters", dir)
		}
	}
	if strings.TrimSpace(dir) != dir {
		return fmt.Errorf("recipe.working_dir %q must not have leading or trailing whitespace", dir)
	}
	if !strings.HasPrefix(dir, "/") {
		return fmt.Errorf("recipe.working_dir %q must be an absolute POSIX path such as %q", dir, DefaultWorkingDir)
	}
	for _, segment := range strings.Split(dir, "/") {
		if segment == ".." {
			return fmt.Errorf("recipe.working_dir %q must not contain \"..\" path segments", dir)
		}
	}
	if path.Clean(dir) != dir {
		return fmt.Errorf("recipe.working_dir %q must be a clean absolute path (for example %q)", dir, DefaultWorkingDir)
	}
	return nil
}
