// Package imagebuild resolves the container image used for verification.
//
// Sources are operator-supplied only: a prebuilt digest-pinned reference
// (optionally pulled explicitly), a Dockerfile and build context, a service in
// a Compose file, or a strict devcontainer.json subset. Report files cannot
// name host paths or trigger a build.
//
// PlanSource validates paths and build definitions without invoking Docker. It
// wraps ErrInvalidSource for malformed, ambiguous or unsupported build
// definitions; filesystem I/O errors are returned as ordinary errors. A
// DockerResolver executes explicit pulls and builds through the Docker CLI as
// argv (never a host shell), with bounded logs, a timeout, network disabled for
// build RUN instructions by default, and no build arguments, secrets or SSH
// forwarding.
package imagebuild

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

	"proofgate/internal/imagepin"
)

// ErrInvalidSource marks an incomplete, malformed or unsupported sandbox image
// definition. Callers can map it to needs_information; filesystem failures
// (for example a missing Dockerfile path) do not wrap it.
var ErrInvalidSource = errors.New("invalid sandbox image source")

// maxDefinitionBytes caps Compose and devcontainer files read into memory.
const maxDefinitionBytes = 1 << 20

// Kind identifies where the sandbox image comes from.
type Kind string

const (
	// KindPrebuilt means an existing local digest-pinned image reference.
	KindPrebuilt Kind = "prebuilt"
	// KindPull means an existing digest-pinned image that is pulled explicitly
	// before use.
	KindPull Kind = "pull"
	// KindDockerfile means a build from an operator-supplied Dockerfile.
	KindDockerfile Kind = "dockerfile"
	// KindCompose means a build or digest-pinned image from a Compose service.
	KindCompose Kind = "compose"
	// KindDevcontainer means a build, Compose service or digest-pinned image
	// from a devcontainer.json subset.
	KindDevcontainer Kind = "devcontainer"
)

var targetRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)

// Request is the raw, operator-supplied image source request. Relative paths
// are resolved against the process working directory.
type Request struct {
	// Image is a digest-pinned image reference (from --image or the report's
	// subject.base_image). Tags and bare repository names are rejected.
	Image string
	// Pull explicitly pulls Image before use. It is valid only for a
	// repository@sha256:... reference, never for a bare local image ID.
	Pull bool
	// Dockerfile builds from this Dockerfile. BuildContext defaults to the
	// Dockerfile's directory when empty.
	Dockerfile   string
	BuildContext string
	// ComposeFile selects a Compose YAML file. ComposeService names the
	// service when the file has more than one; a single service may be
	// selected implicitly.
	ComposeFile    string
	ComposeService string
	// Devcontainer is a devcontainer.json file or a directory containing one.
	Devcontainer string
	// AllowBuildNetwork allows network access during Dockerfile build RUN
	// instructions. The default is disabled (--network=none).
	AllowBuildNetwork bool
}

// Plan is a validated image source ready for Resolver.Resolve.
type Plan struct {
	Kind  Kind
	Image imagepin.Ref
	Pull  bool

	// Build fields (absolute host paths) when IsBuild is true.
	Dockerfile        string
	ContextDir        string
	Target            string
	AllowBuildNetwork bool

	// Description is a human-readable summary for stderr. It includes local
	// paths and must not be placed in an evidence bundle.
	Description string
}

// IsBuild reports whether the plan runs an explicit image build.
func (p Plan) IsBuild() bool {
	return (p.Kind == KindDockerfile || p.Kind == KindCompose || p.Kind == KindDevcontainer) &&
		p.Dockerfile != "" && p.ContextDir != ""
}

// Result is the resolved, runnable image and the optional bounded log from an
// explicit pull or build.
type Result struct {
	// ImageRef is the digest-pinned reference or local image ID passed to the
	// sandbox runner.
	ImageRef imagepin.Ref
	// Digest is recorded as subject.base_image_digest.
	Digest string
	Built  bool
	Pulled bool
	// Log is the bounded output of an explicit pull or build. It is non-nil
	// when Built or Pulled is true, even if the command produced no output.
	Log          []byte
	LogTruncated bool
}

// Resolver executes a Plan. The real implementation is DockerResolver.
type Resolver interface {
	Resolve(ctx context.Context, plan Plan) (Result, error)
}

// PlanSource validates req and returns a Plan without invoking Docker.
func PlanSource(req Request) (Plan, error) {
	buildCount := 0
	if req.Dockerfile != "" {
		buildCount++
	}
	if req.ComposeFile != "" {
		buildCount++
	}
	if req.Devcontainer != "" {
		buildCount++
	}
	if buildCount > 1 {
		return Plan{}, invalid("specify only one of --dockerfile, --compose-file or --devcontainer")
	}
	if req.BuildContext != "" && req.Dockerfile == "" {
		return Plan{}, invalid("--build-context requires --dockerfile")
	}
	if req.ComposeService != "" && req.ComposeFile == "" {
		return Plan{}, invalid("--compose-service requires --compose-file")
	}
	if buildCount > 0 && req.Image != "" {
		return Plan{}, invalid("an image reference cannot be combined with a build source")
	}
	if buildCount > 0 && req.Pull {
		return Plan{}, invalid("--pull applies only to a digest-pinned image, not a build source")
	}

	switch {
	case req.Dockerfile != "":
		return planDockerfile(req)
	case req.ComposeFile != "":
		return planCompose(req)
	case req.Devcontainer != "":
		return planDevcontainer(req)
	case req.Image != "":
		return planPrebuilt(req)
	default:
		return Plan{}, invalid("no sandbox image source; supply a digest-pinned image or a Dockerfile, Compose file or devcontainer")
	}
}

func planPrebuilt(req Request) (Plan, error) {
	ref, err := imagepin.Parse(req.Image)
	if err != nil {
		return Plan{}, invalid("%v", err)
	}
	if req.Pull {
		if ref.Repository == "" {
			return Plan{}, invalid("cannot pull local image ID %q; supply repository@sha256:<64 hex>", ref.Pinned)
		}
		return Plan{
			Kind:        KindPull,
			Image:       ref,
			Pull:        true,
			Description: "pulling digest-pinned image " + ref.Pinned,
		}, nil
	}
	return Plan{
		Kind:        KindPrebuilt,
		Image:       ref,
		Description: "prebuilt digest-pinned image " + ref.Pinned,
	}, nil
}

func planDockerfile(req Request) (Plan, error) {
	dockerfile, err := absExistingFile("Dockerfile", req.Dockerfile)
	if err != nil {
		return Plan{}, err
	}
	contextDir := filepath.Dir(dockerfile)
	if req.BuildContext != "" {
		contextDir, err = absExistingDir("build context", req.BuildContext)
		if err != nil {
			return Plan{}, err
		}
	}
	return newBuildPlan(KindDockerfile, "Dockerfile build", dockerfile, contextDir, "", req.AllowBuildNetwork)
}

func planCompose(req Request) (Plan, error) {
	composePath, err := absExistingFile("Compose file", req.ComposeFile)
	if err != nil {
		return Plan{}, err
	}
	def, err := parseComposeFile(composePath, req.ComposeService)
	if err != nil {
		return Plan{}, err
	}
	if def.IsBuild {
		return newBuildPlan(KindCompose, fmt.Sprintf("Compose build (service %q)", def.Service), def.Dockerfile, def.ContextDir, def.Target, req.AllowBuildNetwork)
	}
	ref, err := imagepin.Parse(def.Image)
	if err != nil {
		return Plan{}, invalid("Compose service %q image: %v", def.Service, err)
	}
	return Plan{
		Kind:        KindCompose,
		Image:       ref,
		Description: fmt.Sprintf("Compose service %q image %s", def.Service, ref.Pinned),
	}, nil
}

func planDevcontainer(req Request) (Plan, error) {
	devcontainerFile, err := resolveDevcontainerPath(req.Devcontainer)
	if err != nil {
		return Plan{}, err
	}
	def, err := parseDevcontainerFile(devcontainerFile)
	if err != nil {
		return Plan{}, err
	}
	if def.IsBuild {
		prefix := "devcontainer build"
		if def.Service != "" {
			prefix = fmt.Sprintf("devcontainer Compose build (service %q)", def.Service)
		}
		return newBuildPlan(KindDevcontainer, prefix, def.Dockerfile, def.ContextDir, def.Target, req.AllowBuildNetwork)
	}
	ref, err := imagepin.Parse(def.Image)
	if err != nil {
		return Plan{}, invalid("devcontainer image: %v", err)
	}
	return Plan{
		Kind:        KindDevcontainer,
		Image:       ref,
		Description: "devcontainer image " + ref.Pinned,
	}, nil
}

func newBuildPlan(kind Kind, label string, dockerfile, contextDir, target string, allowNetwork bool) (Plan, error) {
	if target != "" {
		if err := validateTarget(target); err != nil {
			return Plan{}, err
		}
	}
	dockerfile, err := absExistingFile("Dockerfile", dockerfile)
	if err != nil {
		return Plan{}, err
	}
	contextDir, err = absExistingDir("build context", contextDir)
	if err != nil {
		return Plan{}, err
	}
	network := "build network disabled"
	if allowNetwork {
		network = "build network explicitly enabled"
	}
	return Plan{
		Kind:              kind,
		Dockerfile:        dockerfile,
		ContextDir:        contextDir,
		Target:            target,
		AllowBuildNetwork: allowNetwork,
		Description:       fmt.Sprintf("%s: dockerfile %s, context %s, %s", label, dockerfile, contextDir, network),
	}, nil
}

func validateTarget(target string) error {
	if !utf8.ValidString(target) || strings.ContainsRune(target, 0) || strings.ContainsAny(target, "\r\n") {
		return invalid("build target %q contains invalid characters", target)
	}
	if !targetRE.MatchString(target) {
		return invalid("build target %q is not a valid Docker build stage name", target)
	}
	return nil
}

func validatePathText(label, value string) error {
	if value == "" {
		return invalid("%s is empty", label)
	}
	if strings.TrimSpace(value) == "" {
		return invalid("%s must not be blank", label)
	}
	if !utf8.ValidString(value) {
		return invalid("%s is not valid UTF-8", label)
	}
	for _, r := range value {
		if r == 0 || r == '\r' || r == '\n' {
			return invalid("%s contains a NUL or newline character", label)
		}
		if r < 0x20 || r == 0x7f {
			return invalid("%s contains a control character", label)
		}
	}
	return nil
}

func absPath(label, value string) (string, error) {
	if err := validatePathText(label, value); err != nil {
		return "", err
	}
	abs, err := filepath.Abs(value)
	if err != nil {
		return "", fmt.Errorf("resolve %s %q: %w", label, value, err)
	}
	return abs, nil
}

func absExistingFile(label, value string) (string, error) {
	abs, err := absPath(label, value)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("%s %q: %w", label, value, err)
	}
	if !info.Mode().IsRegular() {
		return "", invalid("%s %q is not a regular file", label, abs)
	}
	return abs, nil
}

func absExistingDir(label, value string) (string, error) {
	abs, err := absPath(label, value)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("%s %q: %w", label, value, err)
	}
	if !info.IsDir() {
		return "", invalid("%s %q is not a directory", label, abs)
	}
	return abs, nil
}

// readDefinitionFile reads a bounded, valid UTF-8 definition file. Missing or
// unreadable files are returned as ordinary I/O errors; content problems wrap
// ErrInvalidSource.
func readDefinitionFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, invalid("%q is not a regular file", path)
	}
	if info.Size() > maxDefinitionBytes {
		return nil, invalid("%q is larger than the %d-byte limit", path, maxDefinitionBytes)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", path, err)
	}
	if len(data) > maxDefinitionBytes {
		return nil, invalid("%q is larger than the %d-byte limit", path, maxDefinitionBytes)
	}
	if !utf8.Valid(data) {
		return nil, invalid("%q is not valid UTF-8", path)
	}
	for _, b := range data {
		if b == 0 {
			return nil, invalid("%q contains a NUL byte", path)
		}
	}
	return data, nil
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidSource, fmt.Sprintf(format, args...))
}
