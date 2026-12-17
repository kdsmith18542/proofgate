package sandbox

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"proofgate/internal/imagepin"
	"proofgate/internal/redact"
)

func sanitizeMessage(msg string) string {
	out, _ := redact.String(msg)
	return out
}

// Options configures a DockerRunner. The zero value uses the "docker" binary
// on PATH, exec.CommandContext, and a 10 second Check timeout.
type Options struct {
	Binary       string
	Command      func(ctx context.Context, name string, args ...string) *exec.Cmd
	CheckTimeout time.Duration
}

// DockerRunner runs recipe commands in Docker containers through the Docker
// CLI.
type DockerRunner struct {
	binary       string
	command      func(ctx context.Context, name string, args ...string) *exec.Cmd
	checkTimeout time.Duration
}

// NewDocker returns a DockerRunner. Passing nil is equivalent to &Options{}.
func NewDocker(opts *Options) *DockerRunner {
	r := &DockerRunner{
		binary:       defaultDockerBinary,
		command:      exec.CommandContext,
		checkTimeout: defaultCheckTimeout,
	}
	if opts == nil {
		return r
	}
	if opts.Binary != "" {
		r.binary = opts.Binary
	}
	if opts.Command != nil {
		r.command = opts.Command
	}
	if opts.CheckTimeout > 0 {
		r.checkTimeout = opts.CheckTimeout
	}
	return r
}

// Check verifies that the Docker CLI can reach a daemon and returns the
// server's version, OS and architecture. It never pulls an image.
func (r *DockerRunner) Check(ctx context.Context) (Info, error) {
	timeout := r.checkTimeout
	if timeout <= 0 {
		timeout = defaultCheckTimeout
	}
	checkCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := r.command(checkCtx, r.binary, "version", "--format", "{{json .Server}}")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if errors.Is(checkCtx.Err(), context.DeadlineExceeded) {
			return Info{}, fmt.Errorf("docker version check timed out after %s; is the Docker daemon running?", timeout)
		}
		if ctx.Err() != nil {
			return Info{}, fmt.Errorf("docker version check canceled: %w", ctx.Err())
		}
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return Info{}, fmt.Errorf("docker CLI or daemon unavailable: %s", sanitizeMessage(msg))
	}
	var server struct {
		Version string `json:"Version"`
		OS      string `json:"Os"`
		Arch    string `json:"Arch"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &server); err != nil {
		return Info{}, fmt.Errorf("parse docker server info: %w", err)
	}
	if server.Version == "" {
		return Info{}, errors.New("docker server info did not include a version; is the Docker daemon running?")
	}
	return Info{Version: server.Version, OS: server.OS, Arch: server.Arch}, nil
}

// CheckRuntime verifies that the Docker daemon reports runtimeName (for
// example "runsc") in its registered runtimes. It fails closed rather than
// allowing a stronger-isolation request to fall back to the default runtime.
func (r *DockerRunner) CheckRuntime(ctx context.Context, runtimeName string) error {
	if err := validateRuntimeName(runtimeName); err != nil {
		return err
	}
	timeout := r.checkTimeout
	if timeout <= 0 {
		timeout = defaultCheckTimeout
	}
	checkCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := r.command(checkCtx, r.binary, "info", "--format", "{{json .Runtimes}}")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if errors.Is(checkCtx.Err(), context.DeadlineExceeded) {
			return fmt.Errorf("docker runtime check timed out after %s; is the Docker daemon running?", timeout)
		}
		if ctx.Err() != nil {
			return fmt.Errorf("docker runtime check canceled: %w", ctx.Err())
		}
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("docker runtime check failed: %s", sanitizeMessage(msg))
	}
	raw := strings.TrimSpace(stdout.String())
	var runtimes map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &runtimes); err != nil {
		return fmt.Errorf("parse docker runtimes: %w", err)
	}
	if _, ok := runtimes[runtimeName]; ok {
		return nil
	}
	names := make([]string, 0, len(runtimes))
	for name := range runtimes {
		names = append(names, name)
	}
	sort.Strings(names)
	available := strings.Join(names, ", ")
	if available == "" {
		available = "none reported"
	}
	return fmt.Errorf("docker runtime %q is not available on this daemon (available: %s)", runtimeName, available)
}

// CheckRootless verifies that the Docker daemon reports rootless mode in its
// SecurityOptions. It fails closed rather than allowing a rootless-isolation
// request to run on a rootful daemon.
func (r *DockerRunner) CheckRootless(ctx context.Context) error {
	timeout := r.checkTimeout
	if timeout <= 0 {
		timeout = defaultCheckTimeout
	}
	checkCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := r.command(checkCtx, r.binary, "info", "--format", "{{json .SecurityOptions}}")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if errors.Is(checkCtx.Err(), context.DeadlineExceeded) {
			return fmt.Errorf("docker rootless check timed out after %s; is the Docker daemon running?", timeout)
		}
		if ctx.Err() != nil {
			return fmt.Errorf("docker rootless check canceled: %w", ctx.Err())
		}
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("docker rootless check failed: %s", sanitizeMessage(msg))
	}
	raw := strings.TrimSpace(stdout.String())
	var options []string
	if err := json.Unmarshal([]byte(raw), &options); err != nil {
		return fmt.Errorf("parse docker security options: %w", err)
	}
	for _, option := range options {
		if strings.TrimSpace(option) == "name=rootless" {
			return nil
		}
	}
	listed := strings.Join(options, ", ")
	if listed == "" {
		listed = "none reported"
	}
	return fmt.Errorf("docker daemon did not report rootless mode in SecurityOptions (%s)", listed)
}

// Run executes spec in a fresh container. A recipe exit that matches neither
// Docker infrastructure error convention (125) nor a client failure is
// returned as Result.ExitCode with a nil error. A per-run timeout produces
// Result{TimedOut: true, ExitCode: -1}; after attempting container cleanup it
// returns a nil error if cleanup succeeded. Parent cancellation, invalid
// specs, failure to start the CLI, Docker exit 125 and cleanup failures return
// a non-nil error.
func (r *DockerRunner) Run(ctx context.Context, spec Spec) (Result, error) {
	norm, err := normalizeSpec(spec)
	if err != nil {
		return Result{}, fmt.Errorf("invalid sandbox spec: %w", err)
	}
	name, err := newContainerName()
	if err != nil {
		return Result{}, fmt.Errorf("generate container name: %w", err)
	}
	args := buildRunArgs(norm, name)

	runCtx, cancel := context.WithTimeout(ctx, time.Duration(norm.Limits.TimeoutSeconds)*time.Second)
	defer cancel()

	capture := newLimitedBuffer(norm.LogLimitBytes)
	cmd := r.command(runCtx, r.binary, args...)
	cmd.Stdout = capture
	cmd.Stderr = capture

	started := time.Now().UTC()
	runErr := cmd.Run()
	duration := time.Since(started)
	result := Result{
		ExitCode:     -1,
		DurationMS:   duration.Milliseconds(),
		Log:          capture.Bytes(),
		LogTruncated: capture.Truncated(),
		StartedAt:    started,
	}
	if result.DurationMS < 0 {
		result.DurationMS = 0
	}

	// Deadline exceeded: kill the client, explicitly remove the named
	// container (which may outlive a killed docker CLI), and report a normal
	// timeout outcome if cleanup succeeded.
	if errors.Is(runCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
		result.TimedOut = true
		result.ExitCode = -1
		if cleanupErr := r.removeContainer(name); cleanupErr != nil {
			return result, fmt.Errorf("container %s timed out and cleanup failed: %w", name, cleanupErr)
		}
		return result, nil
	}
	if ctx.Err() != nil {
		// The caller canceled or the surrounding deadline fired. Do not leave
		// the container running; cleanup failures are combined with the cause.
		cleanupErr := r.removeContainer(name)
		if cleanupErr != nil {
			return result, fmt.Errorf("run canceled (%w) and container cleanup failed: %v", ctx.Err(), cleanupErr)
		}
		return result, fmt.Errorf("run canceled: %w", ctx.Err())
	}

	if runErr == nil {
		result.ExitCode = 0
		return result, nil
	}
	var exitErr *exec.ExitError
	if !errors.As(runErr, &exitErr) {
		// The docker CLI could not be started (missing binary, permission,
		// etc.). There should be no container, but a best-effort remove is
		// harmless.
		_ = r.removeContainer(name)
		msg := strings.TrimSpace(string(result.Log))
		if msg == "" {
			msg = runErr.Error()
		}
		return result, fmt.Errorf("start docker CLI %q: %v: %s", r.binary, runErr, sanitizeMessage(msg))
	}

	result.ExitCode = exitErr.ExitCode()
	if result.ExitCode == 125 {
		// Docker reserves 125 for daemon/image/CLI errors. Treat it as a
		// runner error so it can never satisfy an expected recipe exit code.
		_ = r.removeContainer(name)
		msg := strings.TrimSpace(string(result.Log))
		if msg == "" {
			msg = runErr.Error()
		}
		return result, fmt.Errorf("docker run failed before the recipe completed (exit 125): %s", sanitizeMessage(msg))
	}
	if result.ExitCode < 0 {
		// Killed by a signal without a normal exit status. --rm cleanup still
		// applies; surface this as a runner error, not a recipe exit code.
		_ = r.removeContainer(name)
		return result, fmt.Errorf("docker run terminated abnormally: %v", runErr)
	}
	return result, nil
}

// removeContainer explicitly removes a named container after timeout,
// cancellation or a Docker-level error. It uses a fresh context so it still
// runs when the caller's context is canceled. A missing container is treated
// as successfully cleaned up (the --rm flag may already have removed it).
func (r *DockerRunner) removeContainer(name string) error {
	cleanupCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := r.command(cleanupCtx, r.binary, "rm", "-f", name)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if errors.Is(cleanupCtx.Err(), context.DeadlineExceeded) {
			return errors.New("docker rm -f timed out")
		}
		msg := strings.TrimSpace(stderr.String())
		if strings.Contains(strings.ToLower(msg), "no such container") {
			return nil
		}
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("docker rm -f %s: %s", name, sanitizeMessage(msg))
	}
	return nil
}

func newContainerName() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return "proofgate-" + hex.EncodeToString(buf), nil
}

// normalizeSpec validates every field and applies safe defaults for optional
// limits. It returns a copy; the caller's Spec is never mutated.
func normalizeSpec(spec Spec) (Spec, error) {
	ref, err := imagepin.Parse(spec.ImageRef)
	if err != nil {
		return Spec{}, err
	}
	spec.ImageRef = ref.Pinned

	if len(spec.Command) == 0 {
		return Spec{}, errors.New("command must contain at least one argument")
	}
	if len(spec.Command) > maxCommandArgs {
		return Spec{}, fmt.Errorf("command has too many arguments (max %d)", maxCommandArgs)
	}
	if spec.Command[0] == "" || strings.TrimSpace(spec.Command[0]) == "" {
		return Spec{}, errors.New("command[0] must not be empty")
	}
	if strings.HasPrefix(spec.Command[0], "-") {
		return Spec{}, errors.New("command[0] must not start with '-' (it is passed as the container entrypoint)")
	}
	for i, arg := range spec.Command {
		if !utf8.ValidString(arg) {
			return Spec{}, fmt.Errorf("command[%d] is not valid UTF-8", i)
		}
		if strings.ContainsRune(arg, 0) {
			return Spec{}, fmt.Errorf("command[%d] contains a NUL byte", i)
		}
		if len(arg) > maxArgumentLength {
			return Spec{}, fmt.Errorf("command[%d] is too long (max %d bytes)", i, maxArgumentLength)
		}
	}

	if spec.WorkingDir == "" {
		spec.WorkingDir = "/workspace"
	}
	if err := validateWorkingDir(spec.WorkingDir); err != nil {
		return Spec{}, err
	}
	if spec.Runtime != "" {
		if err := validateRuntimeName(spec.Runtime); err != nil {
			return Spec{}, err
		}
	}

	if spec.SnapshotDir == "" {
		return Spec{}, errors.New("snapshot directory is required")
	}
	if strings.ContainsAny(spec.SnapshotDir, ",\r\n") {
		return Spec{}, fmt.Errorf("snapshot directory %q must not contain commas or newlines", spec.SnapshotDir)
	}
	absSnapshot, err := filepath.Abs(spec.SnapshotDir)
	if err != nil {
		return Spec{}, fmt.Errorf("resolve snapshot directory: %w", err)
	}
	info, err := os.Stat(absSnapshot)
	if err != nil {
		return Spec{}, fmt.Errorf("snapshot directory %q: %w", spec.SnapshotDir, err)
	}
	if !info.IsDir() {
		return Spec{}, fmt.Errorf("snapshot path %q is not a directory", spec.SnapshotDir)
	}
	spec.SnapshotDir = absSnapshot

	if spec.Limits.TimeoutSeconds < 1 || spec.Limits.TimeoutSeconds > 86400 {
		return Spec{}, fmt.Errorf("timeout_seconds must be between 1 and 86400, got %d", spec.Limits.TimeoutSeconds)
	}
	if spec.Limits.MemoryMB < 1 || spec.Limits.MemoryMB > 1_048_576 {
		return Spec{}, fmt.Errorf("memory_mb must be between 1 and 1048576, got %d", spec.Limits.MemoryMB)
	}
	if spec.Limits.CPUMillis < 1 || spec.Limits.CPUMillis > 256_000 {
		return Spec{}, fmt.Errorf("cpu_millis must be between 1 and 256000, got %d", spec.Limits.CPUMillis)
	}
	if spec.PidsLimit == 0 {
		spec.PidsLimit = defaultPidsLimit
	}
	if spec.PidsLimit < 1 || spec.PidsLimit > maxPidsLimit {
		return Spec{}, fmt.Errorf("pids_limit must be between 1 and %d, got %d", maxPidsLimit, spec.PidsLimit)
	}
	if spec.TmpfsMB == 0 {
		spec.TmpfsMB = defaultTmpfsMB
	}
	if spec.TmpfsMB < 1 || spec.TmpfsMB > maxTmpfsMB {
		return Spec{}, fmt.Errorf("tmpfs_mb must be between 1 and %d, got %d", maxTmpfsMB, spec.TmpfsMB)
	}
	if spec.LogLimitBytes == 0 {
		spec.LogLimitBytes = defaultLogLimitByte
	}
	if spec.LogLimitBytes < 1 || spec.LogLimitBytes > maxLogLimitBytes {
		return Spec{}, fmt.Errorf("log limit must be between 1 and %d bytes, got %d", maxLogLimitBytes, spec.LogLimitBytes)
	}
	return spec, nil
}

// ValidateRuntimeName reports whether name is a safe Docker runtime name that
// can be passed as a single --runtime=... argv element.
func ValidateRuntimeName(name string) error {
	return validateRuntimeName(name)
}

func validateRuntimeName(name string) error {
	if name == "" {
		return errors.New("docker runtime name must not be empty")
	}
	if len(name) > 128 {
		return errors.New("docker runtime name is too long (max 128 bytes)")
	}
	if !utf8.ValidString(name) {
		return errors.New("docker runtime name is not valid UTF-8")
	}
	for i, r := range name {
		allowed := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
		if i > 0 {
			allowed = allowed || r == '_' || r == '.' || r == '-'
		}
		if !allowed {
			return fmt.Errorf("docker runtime name %q contains an invalid character", name)
		}
	}
	return nil
}

func validateWorkingDir(dir string) error {
	if dir == "" {
		return errors.New("working directory must not be empty")
	}
	if !utf8.ValidString(dir) {
		return errors.New("working directory is not valid UTF-8")
	}
	for _, r := range dir {
		if r == '\\' {
			return fmt.Errorf("working directory %q must use forward slashes", dir)
		}
		if unicode.IsControl(r) {
			return fmt.Errorf("working directory %q must not contain control characters", dir)
		}
	}
	if strings.TrimSpace(dir) != dir {
		return fmt.Errorf("working directory %q must not have leading or trailing whitespace", dir)
	}
	if !strings.HasPrefix(dir, "/") {
		return fmt.Errorf("working directory %q must be an absolute POSIX path", dir)
	}
	for _, segment := range strings.Split(dir, "/") {
		if segment == ".." {
			return fmt.Errorf("working directory %q must not contain \"..\" path segments", dir)
		}
	}
	if path.Clean(dir) != dir {
		return fmt.Errorf("working directory %q must be a clean absolute path", dir)
	}
	return nil
}

// buildRunArgs returns the complete `docker run` argv for a normalized spec.
// Command arguments appear only after the image, and the entrypoint override
// is explicit. Tests inspect this argv to prove the isolation flags and the
// fixed environment.
func buildRunArgs(spec Spec, containerName string) []string {
	cpu := strconv.FormatFloat(float64(spec.Limits.CPUMillis)/1000, 'f', 3, 64)
	args := []string{
		"run",
		"--rm",
		"--name", containerName,
		"--label=proofgate.managed=true",
		"--pull=never",
	}
	if spec.Runtime != "" {
		args = append(args, "--runtime="+spec.Runtime)
	}
	args = append(args,
		"--network=none",
		"--read-only",
		"--user=65534:65534",
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges:true",
		"--pids-limit="+strconv.Itoa(spec.PidsLimit),
		"--memory="+strconv.Itoa(spec.Limits.MemoryMB)+"m",
		"--memory-swap="+strconv.Itoa(spec.Limits.MemoryMB)+"m",
		"--cpus="+cpu,
		"--log-driver=none",
		"--tmpfs=/tmp:rw,nosuid,nodev,size="+strconv.Itoa(spec.TmpfsMB)+"m,mode=1777",
		"--mount=type=bind,source="+spec.SnapshotDir+",target=/workspace,readonly",
		"--workdir="+spec.WorkingDir,
		"--env=HOME=/tmp",
		"--env=GOCACHE=/tmp/go-build",
		"--env=GOTMPDIR=/tmp",
		"--env=TMPDIR=/tmp",
		"--env=XDG_CACHE_HOME=/tmp/.cache",
		"--entrypoint", spec.Command[0],
		spec.ImageRef,
	)
	args = append(args, spec.Command[1:]...)
	return args
}

// limitedBuffer stores at most limit bytes and silently discards the rest
// while still reporting every byte as written, so os/exec never blocks on a
// full pipe. It is safe for concurrent writers.
type limitedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func newLimitedBuffer(limit int) *limitedBuffer {
	return &limitedBuffer{limit: limit}
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.limit <= 0 {
		if len(p) > 0 {
			b.truncated = true
		}
		return len(p), nil
	}
	if b.buf.Len() < b.limit {
		remaining := b.limit - b.buf.Len()
		if len(p) > remaining {
			b.buf.Write(p[:remaining])
			b.truncated = true
		} else {
			b.buf.Write(p)
		}
	} else if len(p) > 0 {
		b.truncated = true
	}
	return len(p), nil
}

func (b *limitedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.buf.Bytes()...)
}

func (b *limitedBuffer) Truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.truncated
}
