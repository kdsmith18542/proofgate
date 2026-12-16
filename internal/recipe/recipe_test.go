package recipe_test

import (
	"reflect"
	"strings"
	"testing"

	"proofgate/internal/model"
	"proofgate/internal/recipe"
)

func intPtr(v int) *int { return &v }

// shCmd is the shared, ordinary shell recipe used by several tables.
func shCmd() []string { return []string{"sh", "./repro/run.sh"} }

func TestNormalizeAppliesDefaults(t *testing.T) {
	tests := []struct {
		name  string
		input recipe.Input
		want  model.Recipe
	}{
		{
			name:  "shell with only type and command",
			input: recipe.Input{Type: model.RecipeShell, Command: shCmd()},
			want: model.Recipe{
				Type:                   model.RecipeShell,
				Command:                shCmd(),
				RunsPerPhase:           3,
				WorkingDir:             "/workspace",
				ExpectedBeforeExitCode: 1,
				ExpectedAfterExitCode:  0,
			},
		},
		{
			name:  "command with only type and command",
			input: recipe.Input{Type: model.RecipeCommand, Command: []string{"./repro"}},
			want: model.Recipe{
				Type:                   model.RecipeCommand,
				Command:                []string{"./repro"},
				RunsPerPhase:           3,
				WorkingDir:             "/workspace",
				ExpectedBeforeExitCode: 1,
				ExpectedAfterExitCode:  0,
			},
		},
		{
			name:  "go_test without command uses the default go test invocation",
			input: recipe.Input{Type: model.RecipeGoTest},
			want: model.Recipe{
				Type:                   model.RecipeGoTest,
				Command:                []string{"go", "test", "./..."},
				RunsPerPhase:           3,
				WorkingDir:             "/workspace",
				ExpectedBeforeExitCode: 1,
				ExpectedAfterExitCode:  0,
			},
		},
		{
			name:  "go_test with an empty command slice uses the default",
			input: recipe.Input{Type: model.RecipeGoTest, Command: []string{}},
			want: model.Recipe{
				Type:                   model.RecipeGoTest,
				Command:                []string{"go", "test", "./..."},
				RunsPerPhase:           3,
				WorkingDir:             "/workspace",
				ExpectedBeforeExitCode: 1,
				ExpectedAfterExitCode:  0,
			},
		},
		{
			name:  "go_test with an explicit command keeps it",
			input: recipe.Input{Type: model.RecipeGoTest, Command: []string{"go", "test", "-run", "TestCoupon", "./internal/orders"}},
			want: model.Recipe{
				Type:                   model.RecipeGoTest,
				Command:                []string{"go", "test", "-run", "TestCoupon", "./internal/orders"},
				RunsPerPhase:           3,
				WorkingDir:             "/workspace",
				ExpectedBeforeExitCode: 1,
				ExpectedAfterExitCode:  0,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := recipe.Normalize(tt.input)
			if err != nil {
				t.Fatalf("Normalize() error = %v, want nil", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("Normalize() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestNormalizeKeepsExplicitValues(t *testing.T) {
	tests := []struct {
		name  string
		input recipe.Input
		want  model.Recipe
	}{
		{
			name: "all fields supplied",
			input: recipe.Input{
				Type:                   model.RecipeShell,
				Command:                []string{"bash", "-c", "exit 7"},
				RunsPerPhase:           5,
				WorkingDir:             "/src/app",
				ExpectedBeforeExitCode: intPtr(7),
				ExpectedAfterExitCode:  intPtr(0),
			},
			want: model.Recipe{
				Type:                   model.RecipeShell,
				Command:                []string{"bash", "-c", "exit 7"},
				RunsPerPhase:           5,
				WorkingDir:             "/src/app",
				ExpectedBeforeExitCode: 7,
				ExpectedAfterExitCode:  0,
			},
		},
		{
			name: "explicit zero before code is not treated as omitted",
			input: recipe.Input{
				Type:                   model.RecipeShell,
				Command:                []string{"sh", "./repro/run.sh"},
				ExpectedBeforeExitCode: intPtr(0),
				ExpectedAfterExitCode:  intPtr(1),
			},
			want: model.Recipe{
				Type:                   model.RecipeShell,
				Command:                []string{"sh", "./repro/run.sh"},
				RunsPerPhase:           3,
				WorkingDir:             "/workspace",
				ExpectedBeforeExitCode: 0,
				ExpectedAfterExitCode:  1,
			},
		},
		{
			name: "explicit zero after code is not treated as omitted",
			input: recipe.Input{
				Type:                   model.RecipeShell,
				Command:                []string{"sh", "./repro/run.sh"},
				ExpectedBeforeExitCode: intPtr(2),
				ExpectedAfterExitCode:  intPtr(0),
			},
			want: model.Recipe{
				Type:                   model.RecipeShell,
				Command:                []string{"sh", "./repro/run.sh"},
				RunsPerPhase:           3,
				WorkingDir:             "/workspace",
				ExpectedBeforeExitCode: 2,
				ExpectedAfterExitCode:  0,
			},
		},
		{
			name: "minimum run count",
			input: recipe.Input{
				Type:         model.RecipeCommand,
				Command:      []string{"./repro"},
				RunsPerPhase: 1,
			},
			want: model.Recipe{
				Type:                   model.RecipeCommand,
				Command:                []string{"./repro"},
				RunsPerPhase:           1,
				WorkingDir:             "/workspace",
				ExpectedBeforeExitCode: 1,
				ExpectedAfterExitCode:  0,
			},
		},
		{
			name: "maximum run count",
			input: recipe.Input{
				Type:         model.RecipeCommand,
				Command:      []string{"./repro"},
				RunsPerPhase: 50,
			},
			want: model.Recipe{
				Type:                   model.RecipeCommand,
				Command:                []string{"./repro"},
				RunsPerPhase:           50,
				WorkingDir:             "/workspace",
				ExpectedBeforeExitCode: 1,
				ExpectedAfterExitCode:  0,
			},
		},
		{
			name: "root working directory is allowed",
			input: recipe.Input{
				Type:       model.RecipeShell,
				Command:    []string{"true"},
				WorkingDir: "/",
			},
			want: model.Recipe{
				Type:                   model.RecipeShell,
				Command:                []string{"true"},
				RunsPerPhase:           3,
				WorkingDir:             "/",
				ExpectedBeforeExitCode: 1,
				ExpectedAfterExitCode:  0,
			},
		},
		{
			name: "negative expected exit codes are preserved when they differ",
			input: recipe.Input{
				Type:                   model.RecipeShell,
				Command:                []string{"true"},
				ExpectedBeforeExitCode: intPtr(-1),
				ExpectedAfterExitCode:  intPtr(0),
			},
			want: model.Recipe{
				Type:                   model.RecipeShell,
				Command:                []string{"true"},
				RunsPerPhase:           3,
				WorkingDir:             "/workspace",
				ExpectedBeforeExitCode: -1,
				ExpectedAfterExitCode:  0,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := recipe.Normalize(tt.input)
			if err != nil {
				t.Fatalf("Normalize() error = %v, want nil", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("Normalize() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestNormalizeRejectsInvalidInput(t *testing.T) {
	tests := []struct {
		name    string
		input   recipe.Input
		wantSub string
	}{
		{name: "missing type", input: recipe.Input{Command: shCmd()}, wantSub: "recipe.type"},
		{name: "unknown type", input: recipe.Input{Type: "bash", Command: shCmd()}, wantSub: "recipe.type"},
		{name: "uppercase type", input: recipe.Input{Type: "SHELL", Command: shCmd()}, wantSub: "recipe.type"},
		{name: "type with surrounding space", input: recipe.Input{Type: " shell", Command: shCmd()}, wantSub: "recipe.type"},
		{name: "type with NUL", input: recipe.Input{Type: "shell\x00", Command: shCmd()}, wantSub: "recipe.type"},

		{name: "shell with nil command", input: recipe.Input{Type: model.RecipeShell}, wantSub: "recipe.command"},
		{name: "shell with empty command", input: recipe.Input{Type: model.RecipeShell, Command: []string{}}, wantSub: "recipe.command"},
		{name: "command type with nil command", input: recipe.Input{Type: model.RecipeCommand}, wantSub: "recipe.command"},
		{name: "empty argument", input: recipe.Input{Type: model.RecipeShell, Command: []string{"sh", ""}}, wantSub: "recipe.command[1]"},
		{name: "empty first argument", input: recipe.Input{Type: model.RecipeShell, Command: []string{"", "run.sh"}}, wantSub: "recipe.command[0]"},
		{name: "blank first argument", input: recipe.Input{Type: model.RecipeShell, Command: []string{" \t "}}, wantSub: "recipe.command[0]"},
		{name: "go_test with empty argument", input: recipe.Input{Type: model.RecipeGoTest, Command: []string{"go", "test", ""}}, wantSub: "recipe.command[2]"},
		{name: "NUL in argument", input: recipe.Input{Type: model.RecipeShell, Command: []string{"sh", "bad\x00arg"}}, wantSub: "NUL"},
		{name: "NUL in first argument", input: recipe.Input{Type: model.RecipeShell, Command: []string{"sh\x00"}}, wantSub: "NUL"},
		{name: "invalid UTF-8 in argument", input: recipe.Input{Type: model.RecipeShell, Command: []string{"sh", string([]byte{0xff, 0xfe})}}, wantSub: "UTF-8"},

		{name: "negative runs", input: recipe.Input{Type: model.RecipeShell, Command: shCmd(), RunsPerPhase: -1}, wantSub: "runs_per_phase"},
		{name: "runs above maximum", input: recipe.Input{Type: model.RecipeShell, Command: shCmd(), RunsPerPhase: 51}, wantSub: "runs_per_phase"},
		{name: "runs far above maximum", input: recipe.Input{Type: model.RecipeShell, Command: shCmd(), RunsPerPhase: 1000}, wantSub: "runs_per_phase"},

		{name: "relative working dir", input: recipe.Input{Type: model.RecipeShell, Command: shCmd(), WorkingDir: "workspace"}, wantSub: "working_dir"},
		{name: "dot relative working dir", input: recipe.Input{Type: model.RecipeShell, Command: shCmd(), WorkingDir: "./workspace"}, wantSub: "working_dir"},
		{name: "parent relative working dir", input: recipe.Input{Type: model.RecipeShell, Command: shCmd(), WorkingDir: "../workspace"}, wantSub: "working_dir"},
		{name: "traversal through workspace", input: recipe.Input{Type: model.RecipeShell, Command: shCmd(), WorkingDir: "/workspace/../etc"}, wantSub: `".."`},
		{name: "traversal at root", input: recipe.Input{Type: model.RecipeShell, Command: shCmd(), WorkingDir: "/.."}, wantSub: `".."`},
		{name: "traversal with prefix", input: recipe.Input{Type: model.RecipeShell, Command: shCmd(), WorkingDir: "/../etc"}, wantSub: `".."`},
		{name: "dot segment", input: recipe.Input{Type: model.RecipeShell, Command: shCmd(), WorkingDir: "/workspace/./sub"}, wantSub: "clean"},
		{name: "double slash", input: recipe.Input{Type: model.RecipeShell, Command: shCmd(), WorkingDir: "/workspace//sub"}, wantSub: "clean"},
		{name: "trailing slash", input: recipe.Input{Type: model.RecipeShell, Command: shCmd(), WorkingDir: "/workspace/"}, wantSub: "clean"},
		{name: "double root slash", input: recipe.Input{Type: model.RecipeShell, Command: shCmd(), WorkingDir: "//"}, wantSub: "clean"},
		{name: "windows separator", input: recipe.Input{Type: model.RecipeShell, Command: shCmd(), WorkingDir: "/workspace\\sub"}, wantSub: "forward slashes"},
		{name: "windows drive path", input: recipe.Input{Type: model.RecipeShell, Command: shCmd(), WorkingDir: "C:\\workspace"}, wantSub: "forward slashes"},
		{name: "NUL in working dir", input: recipe.Input{Type: model.RecipeShell, Command: shCmd(), WorkingDir: "/workspace\x00sub"}, wantSub: "control"},
		{name: "newline in working dir", input: recipe.Input{Type: model.RecipeShell, Command: shCmd(), WorkingDir: "/workspace\nsub"}, wantSub: "control"},
		{name: "leading space in working dir", input: recipe.Input{Type: model.RecipeShell, Command: shCmd(), WorkingDir: " /workspace"}, wantSub: "whitespace"},
		{name: "trailing space in working dir", input: recipe.Input{Type: model.RecipeShell, Command: shCmd(), WorkingDir: "/workspace "}, wantSub: "whitespace"},
		{name: "invalid UTF-8 working dir", input: recipe.Input{Type: model.RecipeShell, Command: shCmd(), WorkingDir: "/workspace/" + string([]byte{0xff})}, wantSub: "UTF-8"},

		{name: "both expected codes zero", input: recipe.Input{Type: model.RecipeShell, Command: shCmd(), ExpectedBeforeExitCode: intPtr(0), ExpectedAfterExitCode: intPtr(0)}, wantSub: "must differ"},
		{name: "both expected codes one", input: recipe.Input{Type: model.RecipeShell, Command: shCmd(), ExpectedBeforeExitCode: intPtr(1), ExpectedAfterExitCode: intPtr(1)}, wantSub: "must differ"},
		{name: "equal negative expected codes", input: recipe.Input{Type: model.RecipeShell, Command: shCmd(), ExpectedBeforeExitCode: intPtr(-1), ExpectedAfterExitCode: intPtr(-1)}, wantSub: "must differ"},
		{name: "default before collides with explicit after", input: recipe.Input{Type: model.RecipeShell, Command: shCmd(), ExpectedAfterExitCode: intPtr(1)}, wantSub: "must differ"},
		{name: "explicit before collides with default after", input: recipe.Input{Type: model.RecipeShell, Command: shCmd(), ExpectedBeforeExitCode: intPtr(0)}, wantSub: "must differ"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := recipe.Normalize(tt.input)
			if err == nil {
				t.Fatalf("Normalize() = %+v, want error containing %q", got, tt.wantSub)
			}
			if !reflect.DeepEqual(got, model.Recipe{}) {
				t.Errorf("Normalize() returned non-zero recipe %+v alongside error", got)
			}
			if !strings.Contains(err.Error(), tt.wantSub) {
				t.Errorf("Normalize() error = %q, want it to contain %q", err, tt.wantSub)
			}
		})
	}
}

func TestNormalizeCopiesCommand(t *testing.T) {
	in := recipe.Input{Type: model.RecipeShell, Command: []string{"sh", "./repro/run.sh"}}
	out, err := recipe.Normalize(in)
	if err != nil {
		t.Fatalf("Normalize() error = %v", err)
	}
	in.Command[1] = "changed"
	if out.Command[1] != "./repro/run.sh" {
		t.Fatalf("Normalize() result aliases the input command slice: %q", out.Command[1])
	}

	out.Command[0] = "bash"
	again, err := recipe.Normalize(in)
	if err != nil {
		t.Fatalf("Normalize() error = %v", err)
	}
	if again.Command[0] != "sh" {
		t.Fatalf("second Normalize() call returned %q, want %q", again.Command[0], "sh")
	}
}

func TestNormalizeGoTestDefaultCommandIsCopied(t *testing.T) {
	first, err := recipe.Normalize(recipe.Input{Type: model.RecipeGoTest})
	if err != nil {
		t.Fatalf("Normalize() error = %v", err)
	}
	first.Command[0] = "mutated"
	second, err := recipe.Normalize(recipe.Input{Type: model.RecipeGoTest})
	if err != nil {
		t.Fatalf("Normalize() error = %v", err)
	}
	if second.Command[0] != "go" {
		t.Fatalf("default go_test command was mutated through a previous result: %q", second.Command)
	}
}

func TestValidateAcceptsNormalizedRecipes(t *testing.T) {
	tests := []struct {
		name    string
		recipe  model.Recipe
		wantErr bool
		wantSub string
	}{
		{
			name: "shell defaults",
			recipe: model.Recipe{
				Type:                   model.RecipeShell,
				Command:                shCmd(),
				RunsPerPhase:           3,
				WorkingDir:             "/workspace",
				ExpectedBeforeExitCode: 1,
				ExpectedAfterExitCode:  0,
			},
		},
		{
			name: "go_test with default command",
			recipe: model.Recipe{
				Type:                   model.RecipeGoTest,
				Command:                []string{"go", "test", "./..."},
				RunsPerPhase:           1,
				WorkingDir:             "/workspace",
				ExpectedBeforeExitCode: 0,
				ExpectedAfterExitCode:  1,
			},
		},
		{
			name: "command at maximum runs in a subdirectory",
			recipe: model.Recipe{
				Type:                   model.RecipeCommand,
				Command:                []string{"./repro", "--mode", "safe"},
				RunsPerPhase:           50,
				WorkingDir:             "/src/app",
				ExpectedBeforeExitCode: 137,
				ExpectedAfterExitCode:  0,
			},
		},
		{
			name: "root working directory",
			recipe: model.Recipe{
				Type:                   model.RecipeShell,
				Command:                []string{"true"},
				RunsPerPhase:           2,
				WorkingDir:             "/",
				ExpectedBeforeExitCode: 1,
				ExpectedAfterExitCode:  0,
			},
		},
		{
			name: "shell -c with newline in the script argument",
			recipe: model.Recipe{
				Type:                   model.RecipeShell,
				Command:                []string{"sh", "-c", "echo one\necho two\nexit 1"},
				RunsPerPhase:           3,
				WorkingDir:             "/workspace",
				ExpectedBeforeExitCode: 1,
				ExpectedAfterExitCode:  0,
			},
		},
		{
			name: "working directory with an internal space",
			recipe: model.Recipe{
				Type:                   model.RecipeShell,
				Command:                []string{"true"},
				RunsPerPhase:           3,
				WorkingDir:             "/workspace/my app",
				ExpectedBeforeExitCode: 1,
				ExpectedAfterExitCode:  0,
			},
		},
		{
			name: "missing type",
			recipe: model.Recipe{
				Command:      []string{"true"},
				RunsPerPhase: 3,
				WorkingDir:   "/workspace",
			},
			wantErr: true,
			wantSub: "recipe.type",
		},
		{
			name: "unknown type",
			recipe: model.Recipe{
				Type:                   "powershell",
				Command:                []string{"true"},
				RunsPerPhase:           3,
				WorkingDir:             "/workspace",
				ExpectedBeforeExitCode: 1,
			},
			wantErr: true,
			wantSub: "recipe.type",
		},
		{
			name: "nil command",
			recipe: model.Recipe{
				Type:                   model.RecipeShell,
				RunsPerPhase:           3,
				WorkingDir:             "/workspace",
				ExpectedBeforeExitCode: 1,
			},
			wantErr: true,
			wantSub: "recipe.command",
		},
		{
			name: "empty argument",
			recipe: model.Recipe{
				Type:                   model.RecipeShell,
				Command:                []string{"sh", ""},
				RunsPerPhase:           3,
				WorkingDir:             "/workspace",
				ExpectedBeforeExitCode: 1,
			},
			wantErr: true,
			wantSub: "recipe.command[1]",
		},
		{
			name: "NUL argument",
			recipe: model.Recipe{
				Type:                   model.RecipeShell,
				Command:                []string{"sh", "a\x00b"},
				RunsPerPhase:           3,
				WorkingDir:             "/workspace",
				ExpectedBeforeExitCode: 1,
			},
			wantErr: true,
			wantSub: "NUL",
		},
		{
			name: "zero runs is not normalized",
			recipe: model.Recipe{
				Type:                   model.RecipeShell,
				Command:                shCmd(),
				RunsPerPhase:           0,
				WorkingDir:             "/workspace",
				ExpectedBeforeExitCode: 1,
			},
			wantErr: true,
			wantSub: "runs_per_phase",
		},
		{
			name: "51 runs",
			recipe: model.Recipe{
				Type:                   model.RecipeShell,
				Command:                shCmd(),
				RunsPerPhase:           51,
				WorkingDir:             "/workspace",
				ExpectedBeforeExitCode: 1,
			},
			wantErr: true,
			wantSub: "runs_per_phase",
		},
		{
			name: "empty working dir is not normalized",
			recipe: model.Recipe{
				Type:                   model.RecipeShell,
				Command:                shCmd(),
				RunsPerPhase:           3,
				ExpectedBeforeExitCode: 1,
			},
			wantErr: true,
			wantSub: "working_dir",
		},
		{
			name: "relative working dir",
			recipe: model.Recipe{
				Type:                   model.RecipeShell,
				Command:                shCmd(),
				RunsPerPhase:           3,
				WorkingDir:             "workspace",
				ExpectedBeforeExitCode: 1,
			},
			wantErr: true,
			wantSub: "working_dir",
		},
		{
			name: "traversal working dir",
			recipe: model.Recipe{
				Type:                   model.RecipeShell,
				Command:                shCmd(),
				RunsPerPhase:           3,
				WorkingDir:             "/workspace/../../etc",
				ExpectedBeforeExitCode: 1,
			},
			wantErr: true,
			wantSub: `".."`,
		},
		{
			name: "backslash working dir",
			recipe: model.Recipe{
				Type:                   model.RecipeShell,
				Command:                shCmd(),
				RunsPerPhase:           3,
				WorkingDir:             `/workspace\sub`,
				ExpectedBeforeExitCode: 1,
			},
			wantErr: true,
			wantSub: "forward slashes",
		},
		{
			name: "equal expected codes",
			recipe: model.Recipe{
				Type:                   model.RecipeShell,
				Command:                shCmd(),
				RunsPerPhase:           3,
				WorkingDir:             "/workspace",
				ExpectedBeforeExitCode: 0,
				ExpectedAfterExitCode:  0,
			},
			wantErr: true,
			wantSub: "must differ",
		},
		{
			name: "equal nonzero expected codes",
			recipe: model.Recipe{
				Type:                   model.RecipeShell,
				Command:                shCmd(),
				RunsPerPhase:           3,
				WorkingDir:             "/workspace",
				ExpectedBeforeExitCode: 2,
				ExpectedAfterExitCode:  2,
			},
			wantErr: true,
			wantSub: "must differ",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := append([]string(nil), tt.recipe.Command...)
			err := recipe.Validate(tt.recipe)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("Validate() = nil, want error containing %q", tt.wantSub)
				}
				if !strings.Contains(err.Error(), tt.wantSub) {
					t.Fatalf("Validate() error = %q, want it to contain %q", err, tt.wantSub)
				}
			} else if err != nil {
				t.Fatalf("Validate() error = %v, want nil", err)
			}
			if !reflect.DeepEqual(tt.recipe.Command, before) {
				t.Errorf("Validate() mutated the recipe command: got %q, want %q", tt.recipe.Command, before)
			}
		})
	}
}

// TestNormalizeThenValidateRoundTrip confirms every value Normalize accepts is
// also accepted by Validate, and that a second Normalize of the normalized
// values is idempotent.
func TestNormalizeThenValidateRoundTrip(t *testing.T) {
	inputs := []recipe.Input{
		{Type: model.RecipeShell, Command: shCmd()},
		{Type: model.RecipeGoTest},
		{Type: model.RecipeGoTest, Command: []string{"go", "test", "./..."}, RunsPerPhase: 1},
		{Type: model.RecipeCommand, Command: []string{"./repro"}, RunsPerPhase: 50, WorkingDir: "/app"},
		{Type: model.RecipeShell, Command: []string{"sh", "-c", "exit 3"}, ExpectedBeforeExitCode: intPtr(3), ExpectedAfterExitCode: intPtr(0)},
		{Type: model.RecipeShell, Command: []string{"sh", "-c", "exit 0"}, ExpectedBeforeExitCode: intPtr(0), ExpectedAfterExitCode: intPtr(1)},
	}
	for _, in := range inputs {
		got, err := recipe.Normalize(in)
		if err != nil {
			t.Errorf("Normalize(%+v) error = %v", in, err)
			continue
		}
		if err := recipe.Validate(got); err != nil {
			t.Errorf("Validate(Normalize(%+v)) error = %v", in, err)
			continue
		}
		again, err := recipe.Normalize(recipe.Input{
			Type:                   got.Type,
			Command:                got.Command,
			RunsPerPhase:           got.RunsPerPhase,
			WorkingDir:             got.WorkingDir,
			ExpectedBeforeExitCode: intPtr(got.ExpectedBeforeExitCode),
			ExpectedAfterExitCode:  intPtr(got.ExpectedAfterExitCode),
		})
		if err != nil {
			t.Errorf("second Normalize(%+v) error = %v", got, err)
			continue
		}
		if !reflect.DeepEqual(got, again) {
			t.Errorf("Normalize is not idempotent: first %+v, second %+v", got, again)
		}
	}
}
