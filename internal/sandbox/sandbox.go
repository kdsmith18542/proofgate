// Package sandbox runs an untrusted reproducer inside an ephemeral, hardened
// Docker container.
//
// It invokes the operator's Docker CLI as argv (never a host shell) and has no
// host-execution fallback. Every container is created with network disabled,
// a read-only root filesystem, a non-root numeric user, all capabilities
// dropped, no-new-privileges, memory/CPU/PID limits, a bounded writable /tmp,
// a read-only bind mount of the commit snapshot, and only fixed environment
// variables. Host environment variables, Docker sockets and credential mounts
// are never passed into the container.
package sandbox

import (
	"context"
	"time"

	"proofgate/internal/model"
)

const (
	defaultDockerBinary = "docker"
	defaultCheckTimeout = 10 * time.Second

	defaultPidsLimit    = 128
	defaultTmpfsMB      = 64
	defaultLogLimitByte = 1 << 20

	maxPidsLimit      = 1_048_576
	maxTmpfsMB        = 65_536
	maxLogLimitBytes  = 64 << 20
	maxCommandArgs    = 1024
	maxArgumentLength = 64 << 10
)

// Info is the Docker server identity returned by Check. It is recorded in the
// bundle as environment.runner (with Version), os and arch.
type Info struct {
	Version string
	OS      string
	Arch    string
}

// Result is one completed or timed-out recipe execution.
type Result struct {
	ExitCode     int
	DurationMS   int64
	TimedOut     bool
	Log          []byte
	LogTruncated bool
	StartedAt    time.Time
}

// RunResult is an alias for Result.
type RunResult = Result

// Spec describes one sandbox execution. ImageRef must be digest-pinned and
// SnapshotDir must be an existing absolute host directory that will be mounted
// read-only at /workspace. Runtime optionally selects a Docker runtime
// registered with the daemon (for example "runsc" for gVisor); empty uses the
// daemon default.
type Spec struct {
	ImageRef      string
	Command       []string
	WorkingDir    string
	SnapshotDir   string
	Runtime       string
	Limits        model.Limits
	PidsLimit     int
	TmpfsMB       int
	LogLimitBytes int
}

// Runner is the boundary the CLI uses to check and execute containers.
type Runner interface {
	Check(ctx context.Context) (Info, error)
	Run(ctx context.Context, spec Spec) (Result, error)
}

// RuntimeChecker is implemented by runners that can verify a requested Docker
// runtime is registered with the daemon before any sandbox run starts.
type RuntimeChecker interface {
	CheckRuntime(ctx context.Context, runtimeName string) error
}

// RootlessChecker is implemented by runners that can verify the Docker daemon
// reports rootless mode before any sandbox run starts.
type RootlessChecker interface {
	CheckRootless(ctx context.Context) error
}
