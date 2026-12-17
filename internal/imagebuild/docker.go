package imagebuild

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"proofgate/internal/imagepin"
	"proofgate/internal/redact"
)

const (
	defaultDockerBinary = "docker"
	defaultTimeout      = 10 * time.Minute
	defaultLogLimit     = 1 << 20
	maxErrorTailBytes   = 2048
)

// Options configures a DockerResolver. The zero value uses the "docker" binary
// on PATH, exec.CommandContext, a 10 minute pull/build timeout and a 1 MiB log
// cap.
type Options struct {
	Binary        string
	Command       func(ctx context.Context, name string, args ...string) *exec.Cmd
	Timeout       time.Duration
	LogLimitBytes int
}

// DockerResolver performs explicit digest-pinned pulls and image builds via
// the Docker CLI.
type DockerResolver struct {
	binary   string
	command  func(ctx context.Context, name string, args ...string) *exec.Cmd
	timeout  time.Duration
	logLimit int
}

// NewDocker returns a DockerResolver. Passing nil is equivalent to &Options{}.
func NewDocker(opts *Options) *DockerResolver {
	r := &DockerResolver{
		binary:   defaultDockerBinary,
		command:  exec.CommandContext,
		timeout:  defaultTimeout,
		logLimit: defaultLogLimit,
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
	if opts.Timeout > 0 {
		r.timeout = opts.Timeout
	}
	if opts.LogLimitBytes > 0 {
		r.logLimit = opts.LogLimitBytes
	}
	return r
}

// Resolve executes plan. A prebuilt plan that is not explicitly pulled needs
// no Docker invocation; pulls and builds invoke the Docker CLI as argv.
func (r *DockerResolver) Resolve(ctx context.Context, plan Plan) (Result, error) {
	if plan.Pull || plan.Kind == KindPull {
		return r.pull(ctx, plan)
	}
	if plan.IsBuild() || plan.Kind == KindDockerfile {
		return r.build(ctx, plan)
	}
	switch plan.Kind {
	case KindPrebuilt, KindCompose, KindDevcontainer:
		if plan.Image.Pinned == "" {
			return Result{}, errors.New("imagebuild: plan has no digest-pinned image")
		}
		return Result{
			ImageRef: plan.Image,
			Digest:   plan.Image.Digest,
			Log:      nil,
		}, nil
	default:
		return Result{}, fmt.Errorf("imagebuild: unsupported plan kind %q", plan.Kind)
	}
}

func (r *DockerResolver) pull(ctx context.Context, plan Plan) (Result, error) {
	if plan.Image.Repository == "" || plan.Image.Pinned == "" {
		return Result{}, errors.New("imagebuild: explicit pull requires a repository@sha256 image reference")
	}
	args := []string{"pull", plan.Image.Pinned}
	log, truncated, err := r.runCLI(ctx, "image pull", args)
	res := Result{
		ImageRef:     plan.Image,
		Digest:       plan.Image.Digest,
		Pulled:       true,
		Log:          log,
		LogTruncated: truncated,
	}
	if err != nil {
		return res, err
	}
	return res, nil
}

func (r *DockerResolver) build(ctx context.Context, plan Plan) (Result, error) {
	if plan.Dockerfile == "" || plan.ContextDir == "" {
		return Result{}, errors.New("imagebuild: build plan requires a Dockerfile and build context")
	}
	// Use a private temporary directory so no other local user can race or
	// replace the image ID file the Docker CLI writes.
	iidDir, err := os.MkdirTemp("", "proofgate-image-iid-*")
	if err != nil {
		return Result{}, fmt.Errorf("create temporary image ID directory: %w", err)
	}
	defer os.RemoveAll(iidDir)
	iidPath := filepath.Join(iidDir, "iid")

	args := []string{
		"build",
		"--file", plan.Dockerfile,
		"--iidfile", iidPath,
		"--pull=false",
		"--label=proofgate.managed=true",
	}
	if !plan.AllowBuildNetwork {
		args = append(args, "--network=none")
	}
	if plan.Target != "" {
		args = append(args, "--target", plan.Target)
	}
	args = append(args, plan.ContextDir)

	log, truncated, runErr := r.runCLI(ctx, "image build", args)
	res := Result{
		Built:        true,
		Log:          log,
		LogTruncated: truncated,
	}
	if runErr != nil {
		return res, runErr
	}
	raw, err := os.ReadFile(iidPath)
	if err != nil {
		return res, fmt.Errorf("image build completed but the image ID file could not be read: %w", err)
	}
	id := strings.TrimSpace(string(raw))
	ref, err := imagepin.Parse(id)
	if err != nil || ref.Repository != "" || ref.Pinned != id {
		display := id
		if len(display) > 128 {
			display = display[:128] + "..."
		}
		return res, fmt.Errorf("image build returned an invalid image ID %q", display)
	}
	res.ImageRef = ref
	res.Digest = ref.Digest
	return res, nil
}

func (r *DockerResolver) runCLI(ctx context.Context, what string, args []string) ([]byte, bool, error) {
	timeout := r.timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	limit := r.logLimit
	if limit <= 0 {
		limit = defaultLogLimit
	}
	cmdCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	capture := newLimitedBuffer(limit)
	cmd := r.command(cmdCtx, r.binary, args...)
	cmd.Stdout = capture
	cmd.Stderr = capture
	err := cmd.Run()
	log := capture.Bytes()
	if log == nil {
		log = []byte{}
	}
	truncated := capture.Truncated()
	if err == nil {
		return log, truncated, nil
	}
	if errors.Is(cmdCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
		return log, truncated, fmt.Errorf("%s timed out after %s", what, timeout)
	}
	if ctx.Err() != nil {
		return log, truncated, fmt.Errorf("%s canceled: %w", what, ctx.Err())
	}
	tail := errorTail(log, maxErrorTailBytes)
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		if tail != "" {
			return log, truncated, fmt.Errorf("%s failed (exit %d): %s", what, exitErr.ExitCode(), tail)
		}
		return log, truncated, fmt.Errorf("%s failed (exit %d)", what, exitErr.ExitCode())
	}
	if tail != "" {
		return log, truncated, fmt.Errorf("start docker CLI %q for %s: %v: %s", r.binary, what, err, tail)
	}
	return log, truncated, fmt.Errorf("start docker CLI %q for %s: %v", r.binary, what, err)
}

func errorTail(log []byte, max int) string {
	redacted, _ := redact.Log(log)
	if len(redacted) > max {
		redacted = redacted[len(redacted)-max:]
	}
	return strings.TrimSpace(strings.ToValidUTF8(string(redacted), "\uFFFD"))
}

// limitedBuffer stores at most limit bytes and discards the rest while still
// reporting every byte as written, so os/exec never blocks on a full pipe.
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
	if b.buf.Len() == 0 {
		return []byte{}
	}
	return append([]byte(nil), b.buf.Bytes()...)
}

func (b *limitedBuffer) Truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.truncated
}
