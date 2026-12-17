package sandbox

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"proofgate/internal/model"
)

const testDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// TestHelperProcess is not a real test: it is the child process used as a fake
// docker CLI by the tests below. It only acts when PROOFGATE_FAKE_DOCKER=1 is
// present in the environment.
func TestHelperProcess(t *testing.T) {
	if os.Getenv("PROOFGATE_FAKE_DOCKER") != "1" {
		return
	}
	if v := os.Getenv("FAKE_DOCKER_SLEEP_MS"); v != "" {
		ms, _ := strconv.Atoi(v)
		time.Sleep(time.Duration(ms) * time.Millisecond)
	}
	if out := os.Getenv("FAKE_DOCKER_STDOUT"); out != "" {
		_, _ = os.Stdout.WriteString(out)
	}
	if errOut := os.Getenv("FAKE_DOCKER_STDERR"); errOut != "" {
		_, _ = os.Stderr.WriteString(errOut)
	}
	code := 0
	if v := os.Getenv("FAKE_DOCKER_EXIT"); v != "" {
		code, _ = strconv.Atoi(v)
	}
	os.Exit(code)
}

type fakeDocker struct {
	mu sync.Mutex

	recorded [][]string

	versionOutput string
	versionStderr string
	versionExit   int

	infoOutput      string
	isolationOutput string
	infoStderr      string
	infoExit        int

	runStdout string
	runStderr string
	runExit   int
	runSleep  time.Duration

	rmStderr string
	rmExit   int
}

func (f *fakeDocker) command(ctx context.Context, name string, args ...string) *exec.Cmd {
	f.mu.Lock()
	f.recorded = append(f.recorded, append([]string{name}, append([]string(nil), args...)...))
	f.mu.Unlock()

	action := ""
	if len(args) > 0 {
		action = args[0]
	}
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestHelperProcess$", "--")
	env := append(os.Environ(), "PROOFGATE_FAKE_DOCKER=1", "FAKE_DOCKER_ACTION="+action)
	switch action {
	case "version":
		out := f.versionOutput
		if out == "" && f.versionStderr == "" && f.versionExit == 0 {
			out = `{"Version":"27.0.0-test","Os":"linux","Arch":"amd64"}`
		}
		env = append(env, "FAKE_DOCKER_STDOUT="+out, "FAKE_DOCKER_STDERR="+f.versionStderr, "FAKE_DOCKER_EXIT="+strconv.Itoa(f.versionExit))
	case "info":
		out := f.infoOutput
		if len(args) > 2 && args[2] == "{{json .SecurityOptions}}" {
			out = f.isolationOutput
		}
		env = append(env,
			"FAKE_DOCKER_STDOUT="+out,
			"FAKE_DOCKER_STDERR="+f.infoStderr,
			"FAKE_DOCKER_EXIT="+strconv.Itoa(f.infoExit),
		)
	case "run":
		env = append(env,
			"FAKE_DOCKER_STDOUT="+f.runStdout,
			"FAKE_DOCKER_STDERR="+f.runStderr,
			"FAKE_DOCKER_EXIT="+strconv.Itoa(f.runExit),
			"FAKE_DOCKER_SLEEP_MS="+strconv.Itoa(int(f.runSleep/time.Millisecond)),
		)
	case "rm":
		env = append(env, "FAKE_DOCKER_STDERR="+f.rmStderr, "FAKE_DOCKER_EXIT="+strconv.Itoa(f.rmExit))
	default:
		env = append(env, "FAKE_DOCKER_STDERR=unexpected fake docker action", "FAKE_DOCKER_EXIT=2")
	}
	cmd.Env = env
	return cmd
}

func (f *fakeDocker) calls() [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([][]string, len(f.recorded))
	for i, c := range f.recorded {
		out[i] = append([]string(nil), c...)
	}
	return out
}

func baseSpec(t *testing.T) Spec {
	t.Helper()
	return Spec{
		ImageRef:      "ghcr.io/example/demo@" + testDigest,
		Command:       []string{"sh", "-c", "echo hi"},
		WorkingDir:    "/workspace",
		SnapshotDir:   t.TempDir(),
		Limits:        model.Limits{TimeoutSeconds: 30, MemoryMB: 512, CPUMillis: 1000},
		PidsLimit:     128,
		TmpfsMB:       64,
		LogLimitBytes: 1 << 20,
	}
}

func hasArg(args []string, want string) bool {
	for _, a := range args {
		if a == want {
			return true
		}
	}
	return false
}

func argStartingWith(args []string, prefix string) []string {
	var out []string
	for _, a := range args {
		if strings.HasPrefix(a, prefix) {
			out = append(out, a)
		}
	}
	return out
}

func TestBuildRunArgsEnforcesHardening(t *testing.T) {
	spec := baseSpec(t)
	spec.ImageRef = "ghcr.io/example/demo@" + testDigest
	spec.Command = []string{"sh", "-c", "echo hi"}
	norm, err := normalizeSpec(spec)
	if err != nil {
		t.Fatalf("normalizeSpec: %v", err)
	}
	args := buildRunArgs(norm, "proofgate-test-container")
	joined := strings.Join(args, "\n")

	for _, want := range []string{
		"--rm",
		"--name", "proofgate-test-container",
		"--label=proofgate.managed=true",
		"--pull=never",
		"--network=none",
		"--read-only",
		"--user=65534:65534",
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges:true",
		"--pids-limit=128",
		"--memory=512m",
		"--memory-swap=512m",
		"--cpus=1.000",
		"--log-driver=none",
		"--tmpfs=/tmp:rw,nosuid,nodev,size=64m,mode=1777",
		"--mount=type=bind,source=" + norm.SnapshotDir + ",target=/workspace,readonly",
		"--workdir=/workspace",
	} {
		if !hasArg(args, want) {
			t.Errorf("docker run argv is missing %q\nargv: %v", want, args)
		}
	}
	for _, forbidden := range []string{"--privileged", "--network=host", "--network=bridge", "--volume", "-v", "--env-file", "--pid=host", "--ipc=host", "--uts=host", "--device", "--add-host"} {
		if hasArg(args, forbidden) || strings.Contains(joined, forbidden+"=") {
			t.Errorf("docker run argv must not contain %q", forbidden)
		}
	}
	if strings.Contains(joined, "docker.sock") {
		t.Error("docker socket must never be mounted")
	}

	envs := argStartingWith(args, "--env=")
	wantEnvs := []string{"--env=HOME=/tmp", "--env=GOCACHE=/tmp/go-build", "--env=GOTMPDIR=/tmp", "--env=TMPDIR=/tmp", "--env=XDG_CACHE_HOME=/tmp/.cache"}
	if len(envs) != len(wantEnvs) {
		t.Fatalf("container env flags = %v, want exactly %v", envs, wantEnvs)
	}
	for i := range wantEnvs {
		if envs[i] != wantEnvs[i] {
			t.Errorf("env flag %d = %q, want %q", i, envs[i], wantEnvs[i])
		}
	}
	if strings.Contains(joined, "PATH=") {
		t.Error("container must not inherit a host PATH")
	}

	// The image and command must come after options; the entrypoint is explicit.
	imageIdx := -1
	for i, a := range args {
		if a == spec.ImageRef {
			imageIdx = i
			break
		}
	}
	if imageIdx < 0 {
		t.Fatalf("image %q not present in argv", spec.ImageRef)
	}
	if imageIdx < 2 || args[imageIdx-2] != "--entrypoint" || args[imageIdx-1] != "sh" {
		t.Errorf("--entrypoint sh must immediately precede the image; got context %v", args[max(0, imageIdx-3):min(len(args), imageIdx+3)])
	}
	if got := args[imageIdx+1:]; len(got) != 2 || got[0] != "-c" || got[1] != "echo hi" {
		t.Errorf("command args after image = %v", got)
	}
}

func TestBuildRunArgsDoesNotTreatCommandFlagsAsDockerFlags(t *testing.T) {
	spec := baseSpec(t)
	spec.Command = []string{"sh", "-c", "true", "--privileged", "--network=host"}
	norm, err := normalizeSpec(spec)
	if err != nil {
		t.Fatal(err)
	}
	args := buildRunArgs(norm, "proofgate-test")
	imageIdx := -1
	for i, a := range args {
		if a == norm.ImageRef {
			imageIdx = i
			break
		}
	}
	if imageIdx < 0 {
		t.Fatal("image not found")
	}
	for _, a := range []string{"--privileged", "--network=host"} {
		if !hasArg(args[imageIdx+1:], a) {
			t.Errorf("command argument %q should remain a command argument", a)
		}
		if hasArg(args[:imageIdx], a) {
			t.Errorf("command argument %q leaked into Docker options", a)
		}
	}
}

func TestNewDockerDefaultsAndCheck(t *testing.T) {
	f := &fakeDocker{}
	r := NewDocker(&Options{Command: f.command})
	info, err := r.Check(context.Background())
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if info.Version != "27.0.0-test" || info.OS != "linux" || info.Arch != "amd64" {
		t.Fatalf("info = %+v", info)
	}
	calls := f.calls()
	if len(calls) != 1 || len(calls[0]) < 2 || calls[0][1] != "version" {
		t.Fatalf("recorded calls = %v", calls)
	}

	bad := &fakeDocker{versionExit: 1, versionStderr: "Cannot connect to the Docker daemon"}
	if _, err := NewDocker(&Options{Command: bad.command}).Check(context.Background()); err == nil || !strings.Contains(err.Error(), "Cannot connect") {
		t.Fatalf("Check error = %v, want daemon message", err)
	}

	garbled := &fakeDocker{versionOutput: "not-json"}
	if _, err := NewDocker(&Options{Command: garbled.command}).Check(context.Background()); err == nil {
		t.Fatal("Check accepted invalid server JSON")
	}
	empty := &fakeDocker{versionOutput: `{}`}
	if _, err := NewDocker(&Options{Command: empty.command}).Check(context.Background()); err == nil {
		t.Fatal("Check accepted empty server info")
	}
}

func TestCheckRuntime(t *testing.T) {
	f := &fakeDocker{infoOutput: `{"runc":{},"runsc":{}}`}
	r := NewDocker(&Options{Command: f.command})
	if err := r.CheckRuntime(context.Background(), "runsc"); err != nil {
		t.Fatalf("CheckRuntime runsc: %v", err)
	}
	calls := f.calls()
	if len(calls) != 1 || len(calls[0]) < 4 || calls[0][1] != "info" || calls[0][2] != "--format" || calls[0][3] != "{{json .Runtimes}}" {
		t.Fatalf("runtime check argv = %v", calls)
	}
	if err := r.CheckRuntime(context.Background(), "kata"); err == nil || !strings.Contains(err.Error(), `runtime "kata" is not available`) || !strings.Contains(err.Error(), "runc, runsc") {
		t.Fatalf("missing runtime error = %v", err)
	}
	if err := r.CheckRuntime(context.Background(), "bad name"); err == nil {
		t.Fatal("invalid runtime name should fail before docker")
	}
	if err := r.CheckRuntime(context.Background(), "-bad"); err == nil {
		t.Fatal("flag-like runtime name should fail before docker")
	}

	fail := &fakeDocker{infoExit: 1, infoStderr: "daemon unavailable"}
	if err := NewDocker(&Options{Command: fail.command}).CheckRuntime(context.Background(), "runsc"); err == nil || !strings.Contains(err.Error(), "daemon unavailable") {
		t.Fatalf("runtime check failure error = %v", err)
	}
	garbled := &fakeDocker{infoOutput: "not-json"}
	if err := NewDocker(&Options{Command: garbled.command}).CheckRuntime(context.Background(), "runsc"); err == nil || !strings.Contains(err.Error(), "parse docker runtimes") {
		t.Fatalf("garbled runtimes error = %v", err)
	}
	none := &fakeDocker{infoOutput: `{}`}
	if err := NewDocker(&Options{Command: none.command}).CheckRuntime(context.Background(), "runsc"); err == nil || !strings.Contains(err.Error(), "none reported") {
		t.Fatalf("empty runtimes error = %v", err)
	}
}

func TestCheckRootless(t *testing.T) {
	rootless := &fakeDocker{isolationOutput: `["name=seccomp,profile=builtin","name=rootless"]`}
	r := NewDocker(&Options{Command: rootless.command})
	if err := r.CheckRootless(context.Background()); err != nil {
		t.Fatalf("CheckRootless: %v", err)
	}
	calls := rootless.calls()
	if len(calls) != 1 || len(calls[0]) < 4 || calls[0][1] != "info" || calls[0][2] != "--format" || calls[0][3] != "{{json .SecurityOptions}}" {
		t.Fatalf("rootless check argv = %v", calls)
	}
	rootful := &fakeDocker{isolationOutput: `["name=seccomp,profile=builtin","name=apparmor"]`}
	if err := NewDocker(&Options{Command: rootful.command}).CheckRootless(context.Background()); err == nil || !strings.Contains(err.Error(), "did not report rootless mode") || !strings.Contains(err.Error(), "name=apparmor") {
		t.Fatalf("rootful error = %v", err)
	}
	none := &fakeDocker{isolationOutput: `[]`}
	if err := NewDocker(&Options{Command: none.command}).CheckRootless(context.Background()); err == nil || !strings.Contains(err.Error(), "none reported") {
		t.Fatalf("empty security options error = %v", err)
	}
	garbled := &fakeDocker{isolationOutput: `not-json`}
	if err := NewDocker(&Options{Command: garbled.command}).CheckRootless(context.Background()); err == nil || !strings.Contains(err.Error(), "parse docker security options") {
		t.Fatalf("garbled security options error = %v", err)
	}
	fail := &fakeDocker{infoExit: 1, infoStderr: "daemon unavailable"}
	if err := NewDocker(&Options{Command: fail.command}).CheckRootless(context.Background()); err == nil || !strings.Contains(err.Error(), "daemon unavailable") {
		t.Fatalf("rootless check failure error = %v", err)
	}
}

func TestValidateRuntimeName(t *testing.T) {
	for _, valid := range []string{"runc", "runsc", "kata-runtime", "kata_qemu.v2"} {
		if err := ValidateRuntimeName(valid); err != nil {
			t.Errorf("ValidateRuntimeName(%q) = %v", valid, err)
		}
	}
	for _, invalid := range []string{"", "-runc", "run sc", "a/b", "runsc\n", strings.Repeat("a", 129)} {
		if err := ValidateRuntimeName(invalid); err == nil {
			t.Errorf("ValidateRuntimeName(%q) succeeded; want error", invalid)
		}
	}
}

func TestRunWithRuntimeSelectsDockerRuntime(t *testing.T) {
	f := &fakeDocker{runExit: 0, runStdout: "ok"}
	r := NewDocker(&Options{Command: f.command})
	spec := baseSpec(t)
	spec.Runtime = "runsc"
	if _, err := r.Run(context.Background(), spec); err != nil {
		t.Fatalf("Run: %v", err)
	}
	calls := f.calls()
	if len(calls) != 1 || !hasArg(calls[0], "--runtime=runsc") {
		t.Fatalf("run argv = %v, want --runtime=runsc", calls)
	}
	// Default specs must not pass an explicit runtime flag.
	defaultCalls := &fakeDocker{runExit: 0}
	if _, err := NewDocker(&Options{Command: defaultCalls.command}).Run(context.Background(), baseSpec(t)); err != nil {
		t.Fatalf("Run default: %v", err)
	}
	for _, arg := range defaultCalls.calls()[0] {
		if strings.HasPrefix(arg, "--runtime") {
			t.Fatalf("default run argv unexpectedly has %q", arg)
		}
	}
}

func TestCheckMissingBinary(t *testing.T) {
	r := NewDocker(&Options{
		Command: func(ctx context.Context, name string, args ...string) *exec.Cmd {
			return exec.CommandContext(ctx, "proofgate-no-such-docker-binary")
		},
	})
	if _, err := r.Check(context.Background()); err == nil {
		t.Fatal("Check should fail when the docker CLI is missing")
	}
}

func TestRunSuccessAndExitCode(t *testing.T) {
	t.Setenv("PROOFGATE_HOST_CANARY_SECRET", "host-secret-must-not-reach-the-container")
	f := &fakeDocker{runExit: 7, runStdout: "panic: boom\n"}
	r := NewDocker(&Options{Command: f.command})
	spec := baseSpec(t)
	res, err := r.Run(context.Background(), spec)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.ExitCode != 7 || res.TimedOut || res.LogTruncated || string(res.Log) != "panic: boom\n" {
		t.Fatalf("result = %+v log=%q", res, res.Log)
	}
	if res.StartedAt.IsZero() || res.DurationMS < 0 {
		t.Fatalf("timing = %+v", res)
	}
	calls := f.calls()
	if len(calls) != 1 || calls[0][1] != "run" {
		t.Fatalf("calls = %v", calls)
	}
	if strings.Contains(strings.Join(calls[0], " "), "host-secret-must-not-reach-the-container") {
		t.Fatal("host canary leaked into docker run argv")
	}
	// The only fixed env values reach the container; the host canary remains
	// only in the Docker CLI process environment.
	envs := argStartingWith(calls[0], "--env=")
	if len(envs) != 5 {
		t.Fatalf("container env count = %d (%v)", len(envs), envs)
	}
}

func TestRunLogTruncation(t *testing.T) {
	f := &fakeDocker{runExit: 0, runStdout: "0123456789"}
	r := NewDocker(&Options{Command: f.command})
	spec := baseSpec(t)
	spec.LogLimitBytes = 5
	res, err := r.Run(context.Background(), spec)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.LogTruncated || string(res.Log) != "01234" {
		t.Fatalf("result log = %q truncated=%v", res.Log, res.LogTruncated)
	}
}

func TestRunTimeoutCleansUpContainer(t *testing.T) {
	f := &fakeDocker{runExit: 0, runStdout: "started", runSleep: 5 * time.Second}
	r := NewDocker(&Options{Command: f.command})
	spec := baseSpec(t)
	spec.Limits.TimeoutSeconds = 1
	start := time.Now()
	res, err := r.Run(context.Background(), spec)
	if err != nil {
		t.Fatalf("Run timeout returned error: %v", err)
	}
	if !res.TimedOut || res.ExitCode != -1 {
		t.Fatalf("timeout result = %+v", res)
	}
	if elapsed := time.Since(start); elapsed > 4*time.Second {
		t.Fatalf("timeout took too long: %s", elapsed)
	}
	calls := f.calls()
	if len(calls) != 2 {
		t.Fatalf("calls = %v, want run + explicit rm -f", calls)
	}
	runArgs := calls[0]
	rmArgs := calls[1]
	name := ""
	for i, a := range runArgs {
		if a == "--name" && i+1 < len(runArgs) {
			name = runArgs[i+1]
		}
	}
	if name == "" || !strings.HasPrefix(name, "proofgate-") {
		t.Fatalf("container name = %q", name)
	}
	if len(rmArgs) < 4 || rmArgs[1] != "rm" || rmArgs[2] != "-f" || rmArgs[3] != name {
		t.Fatalf("cleanup argv = %v, want rm -f %s", rmArgs, name)
	}
}

func TestRunCleanupFailureIsReported(t *testing.T) {
	f := &fakeDocker{runSleep: 5 * time.Second, rmExit: 1, rmStderr: "permission denied removing container"}
	r := NewDocker(&Options{Command: f.command})
	spec := baseSpec(t)
	spec.Limits.TimeoutSeconds = 1
	res, err := r.Run(context.Background(), spec)
	if err == nil || !strings.Contains(err.Error(), "cleanup failed") {
		t.Fatalf("error = %v, want cleanup failure", err)
	}
	if !res.TimedOut {
		t.Fatalf("result should retain timeout information: %+v", res)
	}
}

func TestRunDockerExit125IsRunnerError(t *testing.T) {
	const canary = "ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	f := &fakeDocker{runExit: 125, runStdout: "Error response from daemon: No such image token=" + canary}
	r := NewDocker(&Options{Command: f.command})
	res, err := r.Run(context.Background(), baseSpec(t))
	if err == nil || !strings.Contains(err.Error(), "exit 125") {
		t.Fatalf("error = %v, want Docker exit 125 error", err)
	}
	if strings.Contains(err.Error(), canary) || !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("runner error was not redacted: %v", err)
	}
	if res.ExitCode != 125 {
		t.Fatalf("result exit = %d, want 125", res.ExitCode)
	}
}

func TestRunUnusualExitCodeIsRecipeResult(t *testing.T) {
	f := &fakeDocker{runExit: 127, runStdout: "not found"}
	r := NewDocker(&Options{Command: f.command})
	res, err := r.Run(context.Background(), baseSpec(t))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.ExitCode != 127 {
		t.Fatalf("exit = %d, want 127", res.ExitCode)
	}
}

func TestRunMissingBinary(t *testing.T) {
	r := NewDocker(&Options{
		Command: func(ctx context.Context, name string, args ...string) *exec.Cmd {
			return exec.CommandContext(ctx, "proofgate-no-such-docker-binary")
		},
	})
	if _, err := r.Run(context.Background(), baseSpec(t)); err == nil {
		t.Fatal("Run should fail when the docker CLI is missing")
	}
}

func TestRunParentCancellation(t *testing.T) {
	f := &fakeDocker{runSleep: 5 * time.Second}
	r := NewDocker(&Options{Command: f.command})
	spec := baseSpec(t)
	spec.Limits.TimeoutSeconds = 30
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(150 * time.Millisecond)
		cancel()
	}()
	_, err := r.Run(ctx, spec)
	if err == nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
	calls := f.calls()
	if len(calls) != 2 || calls[1][1] != "rm" {
		t.Fatalf("calls = %v, want run + rm cleanup", calls)
	}
}

func TestNormalizeSpecDefaultsAndRejections(t *testing.T) {
	spec := baseSpec(t)
	spec.WorkingDir = ""
	spec.PidsLimit = 0
	spec.TmpfsMB = 0
	spec.LogLimitBytes = 0
	norm, err := normalizeSpec(spec)
	if err != nil {
		t.Fatalf("normalizeSpec defaults: %v", err)
	}
	if norm.WorkingDir != "/workspace" || norm.PidsLimit != 128 || norm.TmpfsMB != 64 || norm.LogLimitBytes != 1<<20 {
		t.Fatalf("defaults not applied: %+v", norm)
	}

	base := func() Spec { return baseSpec(t) }
	clone := func(mut func(*Spec)) Spec {
		s := base()
		mut(&s)
		return s
	}
	cases := map[string]Spec{
		"tag only image":        clone(func(s *Spec) { s.ImageRef = "demo:latest" }),
		"empty command":         clone(func(s *Spec) { s.Command = nil }),
		"empty argv0":           clone(func(s *Spec) { s.Command = []string{"", "x"} }),
		"flag argv0":            clone(func(s *Spec) { s.Command = []string{"--privileged"} }),
		"nul in command":        clone(func(s *Spec) { s.Command = []string{"sh", "a\x00b"} }),
		"relative working dir":  clone(func(s *Spec) { s.WorkingDir = "workspace" }),
		"traversal working dir": clone(func(s *Spec) { s.WorkingDir = "/workspace/../etc" }),
		"backslash working dir": clone(func(s *Spec) { s.WorkingDir = "\\workspace" }),
		"flag runtime":          clone(func(s *Spec) { s.Runtime = "-runc" }),
		"runtime with space":    clone(func(s *Spec) { s.Runtime = "run sc" }),
		"runtime with slash":    clone(func(s *Spec) { s.Runtime = "a/b" }),
		"runtime with newline":  clone(func(s *Spec) { s.Runtime = "runsc\n" }),
		"empty snapshot":        clone(func(s *Spec) { s.SnapshotDir = "" }),
		"missing snapshot":      clone(func(s *Spec) { s.SnapshotDir = s.SnapshotDir + "-missing" }),
		"zero timeout":          clone(func(s *Spec) { s.Limits.TimeoutSeconds = 0 }),
		"zero memory":           clone(func(s *Spec) { s.Limits.MemoryMB = 0 }),
		"zero cpu":              clone(func(s *Spec) { s.Limits.CPUMillis = 0 }),
		"negative pids":         clone(func(s *Spec) { s.PidsLimit = -1 }),
		"negative tmpfs":        clone(func(s *Spec) { s.TmpfsMB = -1 }),
		"negative log limit":    clone(func(s *Spec) { s.LogLimitBytes = -1 }),
		"too many pids":         clone(func(s *Spec) { s.PidsLimit = 1_048_577 }),
	}
	for name, s := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := normalizeSpec(s); err == nil {
				t.Fatalf("normalizeSpec accepted %+v", s)
			}
		})
	}
}

func TestInvalidSpecDoesNotInvokeDocker(t *testing.T) {
	f := &fakeDocker{}
	r := NewDocker(&Options{Command: f.command})
	spec := baseSpec(t)
	spec.ImageRef = "demo:latest"
	if _, err := r.Run(context.Background(), spec); err == nil {
		t.Fatal("Run accepted mutable image")
	}
	if calls := f.calls(); len(calls) != 0 {
		t.Fatalf("docker invoked for invalid spec: %v", calls)
	}
}

func TestLimitedBuffer(t *testing.T) {
	b := newLimitedBuffer(5)
	for _, chunk := range []string{"ab", "cde", "fgh"} {
		n, err := b.Write([]byte(chunk))
		if err != nil || n != len(chunk) {
			t.Fatalf("Write(%q) = %d, %v", chunk, n, err)
		}
	}
	if got := string(b.Bytes()); got != "abcde" || !b.Truncated() {
		t.Fatalf("buffer = %q truncated=%v", got, b.Truncated())
	}
	exact := newLimitedBuffer(3)
	_, _ = exact.Write([]byte("abc"))
	if exact.Truncated() {
		t.Fatal("exact-fit buffer reported truncation")
	}
}

func TestContainerNamesAreUnique(t *testing.T) {
	a, err := newContainerName()
	if err != nil {
		t.Fatal(err)
	}
	b, err := newContainerName()
	if err != nil {
		t.Fatal(err)
	}
	if a == b || !strings.HasPrefix(a, "proofgate-") || len(a) != len("proofgate-")+32 {
		t.Fatalf("names = %q, %q", a, b)
	}
}

func TestDefaultOptions(t *testing.T) {
	r := NewDocker(nil)
	if r.binary != "docker" || r.checkTimeout != 10*time.Second || r.command == nil {
		t.Fatalf("default runner = %+v", r)
	}
}
