package cli

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// commandRE matches a line GitHub Actions could read as a workflow command.
var commandRE = regexp.MustCompile(`(?m)^[\s\x{feff}\x{200b}]*::|##\[|\r`)

func TestInertLog(t *testing.T) {
	cases := map[string]string{
		"plain: a::b\n\tindented\n": "plain: a::b\n\tindented\n",
		"::x::y\n":                  "| ::x::y\n",
		"a\n  ::x::y":               "a\n|   ::x::y",
		"a\r::x::y\r\nb\n":          "a\n| ::x::y\nb\n",
		"\ufeff\u00a0::x::\n":       "| \ufeff\u00a0::x::\n",
		"see \"##[x]y\" ###[x]\n":   "see \"# #[x]y\" ## #[x]\n",
		"\x1b[31mred\x00\n":         `\x1b[31mred\x00` + "\n",
		"café 入力\n":                 "café 入力\n",
	}
	for in, want := range cases {
		if got := inertLog(in); got != want {
			t.Errorf("inertLog(%q)\n got %q\nwant %q", in, got, want)
		}
	}
}

func TestLogWriterHandlesSplitWrites(t *testing.T) {
	const in = "one ##[x]\n ::two\r::three\nlast ##[y]"
	want := inertLog(in)
	for size := 1; size <= len(in); size++ {
		var buf bytes.Buffer
		w := &logWriter{w: &buf}
		for rest := in; rest != ""; {
			n := min(size, len(rest))
			if got, err := w.Write([]byte(rest[:n])); err != nil || got != n {
				t.Fatalf("Write = %d, %v", got, err)
			}
			rest = rest[n:]
		}
		if err := w.Flush(); err != nil {
			t.Fatal(err)
		}
		if got := buf.String(); got != want {
			t.Errorf("write size %d\n got %q\nwant %q", size, got, want)
		}
	}
}

func TestReportErrorsAreInertInLogs(t *testing.T) {
	chdirTemp(t)
	markdown := func(block string) string { return "# title\n\n```proofgate\n" + block + "\n```\n" }
	reports := map[string]string{
		"unknown YAML key":   markdown(`"a\n::x::y": 1`),
		"carriage return":    markdown(`"a\r::x::y": 1`),
		"legacy form":        markdown(`"a ##[x]y": 1`),
		"unknown JSON key":   `{"report_version": 1, "a\n::x::y": 1}`,
		"legacy form (JSON)": `{"report_version": 1, "##[x]y": 1}`,
		"bad source":         `{"report_version": 1, "claim": {"summary": "s", "source": "##[x]y"}}`,
		"bad commit":         `{"report_version": 1, "claim": {"summary": "s", "source": "manual"}, "subject": {"repo": "r", "base_commit": "##[x]y"}}`,
	}
	for name, body := range reports {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "report.txt")
			if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
			code, _, stderr := runCLI(t, Deps{}, "verify", "--report", path, "--repo", ".", "--image", "sha256:"+strings.Repeat("a", 64))
			if code != ExitNeedsInformation {
				t.Fatalf("exit = %d, want %d\n%s", code, ExitNeedsInformation, stderr)
			}
			if commandRE.MatchString(stderr) {
				t.Errorf("stderr could be read as a workflow command:\n%q", stderr)
			}
		})
	}
}

// TestActionIgnoresLeftoverBundle runs the action's verify step with a stand-in
// for the CLI.
func TestActionIgnoresLeftoverBundle(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the action supports Linux runners only")
	}
	for _, tool := range []string{"bash", "jq"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not available", tool)
		}
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "action.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var action struct {
		Runs struct {
			Steps []struct {
				ID  string `yaml:"id"`
				Run string `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"runs"`
	}
	if err := yaml.Unmarshal(raw, &action); err != nil {
		t.Fatal(err)
	}
	script := ""
	for _, step := range action.Runs.Steps {
		if step.ID == "verify" {
			script = step.Run
		}
	}
	if script == "" {
		t.Fatal("action.yml has no verify step")
	}

	cases := []struct{ code, want string }{
		{"0", "exit-code=0\nbundle-exists=true\nverdict=reproduced\n"},
		{"1", "exit-code=1\nbundle-exists=false\nverdict=\n"},
		{"2", "exit-code=2\nbundle-exists=true\nverdict=reproduced\n"},
		{"3", "exit-code=3\nbundle-exists=false\nverdict=needs_information\n"},
		{"4", "exit-code=4\nbundle-exists=true\nverdict=reproduced\n"},
	}
	for _, tc := range cases {
		t.Run("exit "+tc.code, func(t *testing.T) {
			dir := t.TempDir()
			write := func(name, body string, mode os.FileMode) string {
				path := filepath.Join(dir, name)
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(body), mode); err != nil {
					t.Fatal(err)
				}
				return path
			}
			write("out/bundle.json", `{"verdict": "reproduced"}`, 0o644)
			output := write("output", "", 0o644)
			cmd := exec.Command("bash", "-c", script)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(),
				"PROOFGATE_BIN="+write("proofgate", "#!/bin/sh\nexit "+tc.code+"\n", 0o755),
				"RUNNER_TEMP="+dir, "GITHUB_WORKSPACE="+dir, "GITHUB_OUTPUT="+output,
				"INPUT_REPORT=report.json", "INPUT_REPO=.", "INPUT_OUTPUT_DIR=out")
			for _, name := range regexp.MustCompile(`INPUT_[A-Z_]+`).FindAllString(script, -1) {
				if !strings.Contains(strings.Join(cmd.Env, "\n"), name+"=") {
					cmd.Env = append(cmd.Env, name+"=")
				}
			}
			if log, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("verify step: %v\n%s", err, log)
			}
			got, err := os.ReadFile(output)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(string(got), tc.want) {
				t.Errorf("outputs:\n%s\nwant prefix:\n%s", got, tc.want)
			}
		})
	}
}
