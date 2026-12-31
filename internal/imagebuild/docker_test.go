package imagebuild

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"proofgate/internal/imagepin"
)

// TestHelperProcess acts as a fake docker CLI for resolver tests when
// PROOFGATE_FAKE_IMAGEDOCKER=1 is set.
func TestHelperProcess(t *testing.T) {
	if os.Getenv("PROOFGATE_FAKE_IMAGEDOCKER") != "1" {
		return
	}
	if v := os.Getenv("FAKE_IMAGEDOCKER_SLEEP_MS"); v != "" {
		ms, _ := strconv.Atoi(v)
		time.Sleep(time.Duration(ms) * time.Millisecond)
	}
	if out := os.Getenv("FAKE_IMAGEDOCKER_STDOUT"); out != "" {
		_, _ = os.Stdout.WriteString(out)
	}
	if errOut := os.Getenv("FAKE_IMAGEDOCKER_STDERR"); errOut != "" {
		_, _ = os.Stderr.WriteString(errOut)
	}
	if content, ok := os.LookupEnv("FAKE_IMAGEDOCKER_IIDFILE"); ok {
		args := os.Args
		for i, arg := range args {
			if arg == "--iidfile" && i+1 < len(args) {
				_ = os.WriteFile(args[i+1], []byte(content), 0o600)
			}
		}
	}
	code := 0
	if v := os.Getenv("FAKE_IMAGEDOCKER_EXIT"); v != "" {
		code, _ = strconv.Atoi(v)
	}
	os.Exit(code)
}

type fakeImageDocker struct {
	mu sync.Mutex

	recorded [][]string
	stdout   string
	stderr   string
	exit     int
	sleep    time.Duration

	writeIID bool
	iidValue string
}

func (f *fakeImageDocker) command(ctx context.Context, name string, args ...string) *exec.Cmd {
	f.mu.Lock()
	f.recorded = append(f.recorded, append([]string{name}, append([]string(nil), args...)...))
	f.mu.Unlock()

	cmdArgs := append([]string{"-test.run=^TestHelperProcess$", "--"}, args...)
	cmd := exec.CommandContext(ctx, os.Args[0], cmdArgs...)
	env := append(os.Environ(),
		"PROOFGATE_FAKE_IMAGEDOCKER=1",
		"FAKE_IMAGEDOCKER_STDOUT="+f.stdout,
		"FAKE_IMAGEDOCKER_STDERR="+f.stderr,
		"FAKE_IMAGEDOCKER_EXIT="+strconv.Itoa(f.exit),
		"FAKE_IMAGEDOCKER_SLEEP_MS="+strconv.Itoa(int(f.sleep/time.Millisecond)),
	)
	if f.writeIID {
		env = append(env, "FAKE_IMAGEDOCKER_IIDFILE="+f.iidValue)
	}
	cmd.Env = env
	return cmd
}

func (f *fakeImageDocker) calls() [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([][]string, len(f.recorded))
	for i, call := range f.recorded {
		out[i] = append([]string(nil), call...)
	}
	return out
}

func mustParseRef(t *testing.T, raw string) imagepin.Ref {
	t.Helper()
	ref, err := imagepin.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return ref
}

func TestDockerResolverPrebuiltDoesNotInvokeDocker(t *testing.T) {
	fake := &fakeImageDocker{}
	r := NewDocker(&Options{Command: fake.command})
	ref := mustParseRef(t, "ghcr.io/example/demo@"+testDigest)
	plan := Plan{Kind: KindPrebuilt, Image: ref}
	res, err := r.Resolve(context.Background(), plan)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if res.ImageRef.Pinned != ref.Pinned || res.Digest != ref.Digest || res.Built || res.Pulled || res.Log != nil {
		t.Fatalf("result = %+v", res)
	}
	if len(fake.calls()) != 0 {
		t.Fatalf("docker calls = %v, want none", fake.calls())
	}
}

func TestDockerResolverExplicitPull(t *testing.T) {
	fake := &fakeImageDocker{stdout: "pulled-live\n"}
	r := NewDocker(&Options{Command: fake.command})
	ref := mustParseRef(t, "ghcr.io/example/demo@"+testDigest)
	res, err := r.Resolve(context.Background(), Plan{Kind: KindPull, Image: ref, Pull: true})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if !res.Pulled || res.Built || res.Digest != ref.Digest || res.ImageRef.Pinned != ref.Pinned {
		t.Fatalf("result = %+v", res)
	}
	if string(res.Log) != "pulled-live\n" || res.Log == nil || res.LogTruncated {
		t.Fatalf("log = %q truncated=%v", res.Log, res.LogTruncated)
	}
	calls := fake.calls()
	if len(calls) != 1 || len(calls[0]) != 3 || calls[0][1] != "pull" || calls[0][2] != ref.Pinned {
		t.Fatalf("calls = %v", calls)
	}
}

func TestDockerResolverPullFailure(t *testing.T) {
	fake := &fakeImageDocker{stderr: "manifest unknown\n", exit: 1}
	r := NewDocker(&Options{Command: fake.command})
	ref := mustParseRef(t, "ghcr.io/example/demo@"+testDigest)
	res, err := r.Resolve(context.Background(), Plan{Kind: KindPull, Image: ref, Pull: true})
	if err == nil || !strings.Contains(err.Error(), "image pull failed (exit 1)") || !strings.Contains(err.Error(), "manifest unknown") {
		t.Fatalf("error = %v", err)
	}
	if !res.Pulled || !strings.Contains(string(res.Log), "manifest unknown") {
		t.Fatalf("result = %+v", res)
	}
}

func TestDockerResolverPullRequiresRepository(t *testing.T) {
	fake := &fakeImageDocker{}
	r := NewDocker(&Options{Command: fake.command})
	ref := mustParseRef(t, testDigest)
	if _, err := r.Resolve(context.Background(), Plan{Kind: KindPull, Image: ref, Pull: true}); err == nil || !strings.Contains(err.Error(), "requires a repository@sha256") {
		t.Fatalf("error = %v", err)
	}
	if len(fake.calls()) != 0 {
		t.Fatalf("docker calls = %v, want none", fake.calls())
	}
}

func TestDockerResolverBuild(t *testing.T) {
	dir := t.TempDir()
	contextDir := filepath.Join(dir, "context")
	if err := os.MkdirAll(contextDir, 0o755); err != nil {
		t.Fatal(err)
	}
	dockerfile := writeTestFile(t, filepath.Join(dir, "Dockerfile"), "FROM scratch\n")
	const builtID = "sha256:abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd"
	fake := &fakeImageDocker{stdout: "built-output\n", writeIID: true, iidValue: builtID + "\n"}
	r := NewDocker(&Options{Command: fake.command})
	plan := Plan{
		Kind:       KindDockerfile,
		Dockerfile: dockerfile,
		ContextDir: contextDir,
		Target:     "builder",
	}
	res, err := r.Resolve(context.Background(), plan)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if !res.Built || res.Pulled || res.Digest != builtID || res.ImageRef.Pinned != builtID {
		t.Fatalf("result = %+v", res)
	}
	if string(res.Log) != "built-output\n" || res.LogTruncated {
		t.Fatalf("log = %q truncated=%v", res.Log, res.LogTruncated)
	}
	calls := fake.calls()
	if len(calls) != 1 {
		t.Fatalf("calls = %v", calls)
	}
	call := calls[0]
	if call[0] != "docker" || call[1] != "build" {
		t.Fatalf("argv = %v", call)
	}
	joined := strings.Join(call, "\n")
	for _, want := range []string{"--file", dockerfile, "--iidfile", "--pull=false", "--label=proofgate.managed=true", "--network=none", "--target", "builder"} {
		if !containsArg(call, want) {
			t.Errorf("docker build argv missing %q\nargv: %v", want, call)
		}
	}
	if call[len(call)-1] != contextDir {
		t.Errorf("last argv = %q, want build context %q\nargv: %v", call[len(call)-1], contextDir, call)
	}
	for _, forbidden := range []string{"--build-arg", "--secret", "--ssh", "--network=host", "--network=default", "--allow=network.host"} {
		if containsArg(call, forbidden) || strings.Contains(joined, forbidden+"=") {
			t.Errorf("docker build argv must not contain %q\nargv: %v", forbidden, call)
		}
	}
	// The temporary image ID file must be removed after the build.
	for i, arg := range call {
		if arg == "--iidfile" && i+1 < len(call) {
			if _, err := os.Stat(call[i+1]); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("iidfile %q still exists after Resolve (err=%v)", call[i+1], err)
			}
		}
	}
}

func TestDockerResolverBuildNetworkOptIn(t *testing.T) {
	dir := t.TempDir()
	dockerfile := writeTestFile(t, filepath.Join(dir, "Dockerfile"), "FROM scratch\n")
	const builtID = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	fake := &fakeImageDocker{writeIID: true, iidValue: builtID}
	r := NewDocker(&Options{Command: fake.command})
	plan := Plan{
		Kind:              KindDockerfile,
		Dockerfile:        dockerfile,
		ContextDir:        dir,
		AllowBuildNetwork: true,
	}
	if _, err := r.Resolve(context.Background(), plan); err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	call := fake.calls()[0]
	for _, forbidden := range []string{"--network=none", "--network=host", "--network=default"} {
		if containsArg(call, forbidden) {
			t.Errorf("explicit build-network opt-in must not pass %q in argv: %v", forbidden, call)
		}
	}
}

func TestDockerResolverBuildFailureAndBadIID(t *testing.T) {
	dir := t.TempDir()
	dockerfile := writeTestFile(t, filepath.Join(dir, "Dockerfile"), "FROM scratch\n")
	t.Run("build failure", func(t *testing.T) {
		const canary = "ghp_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		fake := &fakeImageDocker{stderr: "RUN failed: boom token=" + canary + "\n", exit: 1}
		r := NewDocker(&Options{Command: fake.command})
		res, err := r.Resolve(context.Background(), Plan{Kind: KindDockerfile, Dockerfile: dockerfile, ContextDir: dir})
		if err == nil || !strings.Contains(err.Error(), "image build failed (exit 1)") || !strings.Contains(err.Error(), "RUN failed: boom") {
			t.Fatalf("error = %v", err)
		}
		if strings.Contains(err.Error(), canary) || !strings.Contains(err.Error(), "[REDACTED]") {
			t.Fatalf("build failure error was not redacted: %v", err)
		}
		if !res.Built || !strings.Contains(string(res.Log), "RUN failed") {
			t.Fatalf("result = %+v", res)
		}
	})
	t.Run("invalid iidfile", func(t *testing.T) {
		fake := &fakeImageDocker{writeIID: true, iidValue: "not-a-digest"}
		r := NewDocker(&Options{Command: fake.command})
		if _, err := r.Resolve(context.Background(), Plan{Kind: KindDockerfile, Dockerfile: dockerfile, ContextDir: dir}); err == nil || !strings.Contains(err.Error(), "invalid image ID") {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("missing iidfile", func(t *testing.T) {
		fake := &fakeImageDocker{stdout: "ok"}
		r := NewDocker(&Options{Command: fake.command})
		if _, err := r.Resolve(context.Background(), Plan{Kind: KindDockerfile, Dockerfile: dockerfile, ContextDir: dir}); err == nil || !strings.Contains(err.Error(), "image ID file could not be read") {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("missing dockerfile plan", func(t *testing.T) {
		r := NewDocker(&Options{Command: (&fakeImageDocker{}).command})
		if _, err := r.Resolve(context.Background(), Plan{Kind: KindDockerfile, ContextDir: dir}); err == nil || !strings.Contains(err.Error(), "Dockerfile and build context") {
			t.Fatalf("error = %v", err)
		}
	})
}

func TestDockerResolverBuildLogCapAndTimeout(t *testing.T) {
	dir := t.TempDir()
	dockerfile := writeTestFile(t, filepath.Join(dir, "Dockerfile"), "FROM scratch\n")
	const builtID = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	t.Run("log cap", func(t *testing.T) {
		fake := &fakeImageDocker{stdout: "0123456789", writeIID: true, iidValue: builtID}
		r := NewDocker(&Options{Command: fake.command, LogLimitBytes: 5})
		res, err := r.Resolve(context.Background(), Plan{Kind: KindDockerfile, Dockerfile: dockerfile, ContextDir: dir})
		if err != nil {
			t.Fatalf("Resolve: %v", err)
		}
		if string(res.Log) != "01234" || !res.LogTruncated {
			t.Fatalf("log = %q truncated=%v", res.Log, res.LogTruncated)
		}
	})
	t.Run("timeout", func(t *testing.T) {
		fake := &fakeImageDocker{sleep: 3 * time.Second}
		r := NewDocker(&Options{Command: fake.command, Timeout: 100 * time.Millisecond})
		start := time.Now()
		_, err := r.Resolve(context.Background(), Plan{Kind: KindDockerfile, Dockerfile: dockerfile, ContextDir: dir})
		if err == nil || !strings.Contains(err.Error(), "image build timed out") {
			t.Fatalf("error = %v", err)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("timeout took too long: %s", elapsed)
		}
	})
	t.Run("missing binary", func(t *testing.T) {
		r := NewDocker(&Options{
			Command: func(ctx context.Context, name string, args ...string) *exec.Cmd {
				return exec.CommandContext(ctx, "proofgate-no-such-imagedocker")
			},
		})
		_, err := r.Resolve(context.Background(), Plan{Kind: KindDockerfile, Dockerfile: dockerfile, ContextDir: dir})
		if err == nil || !strings.Contains(err.Error(), "start docker CLI") {
			t.Fatalf("error = %v", err)
		}
	})
}

func TestNewDockerDefaults(t *testing.T) {
	r := NewDocker(nil)
	if r.binary != "docker" || r.timeout != defaultTimeout || r.logLimit != defaultLogLimit || r.command == nil {
		t.Fatalf("defaults = %+v", r)
	}
}

func containsArg(args []string, want string) bool {
	for _, arg := range args {
		if arg == want {
			return true
		}
	}
	return false
}
