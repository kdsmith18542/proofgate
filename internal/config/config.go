// Package config loads ProofGate's strict YAML runtime configuration.
//
// A configuration file is optional. Defaults are local-first: the Docker
// runner with no network, a read-only root filesystem, bounded resources and
// per-run timeouts. Unknown keys are rejected so a typo cannot silently weaken
// a limit.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"proofgate/internal/sandbox"
)

// DefaultFileName is the file looked up in the working directory when
// --config is not supplied. DefaultFileNameAlt is accepted as well.
const (
	DefaultFileName    = "proofgate.yml"
	DefaultFileNameAlt = "proofgate.yaml"
)

// Config is the operator-controlled runtime configuration. It never carries
// secrets, host environment variables or container command arguments.
type Config struct {
	Version             int    `yaml:"version"`
	RunsPerPhase        int    `yaml:"runs_per_phase"`
	TimeoutSeconds      int    `yaml:"timeout_seconds"`
	MemoryMB            int    `yaml:"memory_mb"`
	CPUMillis           int    `yaml:"cpu_millis"`
	PidsLimit           int    `yaml:"pids_limit"`
	TmpfsMB             int    `yaml:"tmpfs_mb"`
	LogLimitBytes       int    `yaml:"log_limit_bytes"`
	LogExcerptBytes     int    `yaml:"log_excerpt_bytes"`
	BuildTimeoutSeconds int    `yaml:"build_timeout_seconds"`
	Isolation           string `yaml:"isolation"`
	ContainerRuntime    string `yaml:"container_runtime"`
	OutputDir           string `yaml:"output_dir"`
	HistoryPath         string `yaml:"history_path"`
	RetentionDays       int    `yaml:"retention_days"`
}

// Default returns the safe baseline configuration.
func Default() Config {
	return Config{
		Version:             1,
		RunsPerPhase:        3,
		TimeoutSeconds:      120,
		MemoryMB:            512,
		CPUMillis:           1000,
		PidsLimit:           128,
		TmpfsMB:             64,
		LogLimitBytes:       1 << 20,
		LogExcerptBytes:     4096,
		BuildTimeoutSeconds: 600,
		Isolation:           "docker",
		OutputDir:           filepath.Join(".proofgate", "runs"),
		HistoryPath:         filepath.Join(".proofgate", "history.db"),
		RetentionDays:       90,
	}
}

// Decode parses a YAML document over the defaults. Unknown fields, multiple
// YAML documents, malformed YAML and out-of-range values are errors.
func Decode(data []byte) (Config, error) {
	cfg := Default()
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		if errors.Is(err, io.EOF) {
			// An empty file means "use defaults".
			return cfg, nil
		}
		return Config{}, fmt.Errorf("parse config: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return Config{}, errors.New("parse config: multiple YAML documents are not allowed")
		}
		return Config{}, fmt.Errorf("parse config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// LoadFile reads and validates a YAML configuration file.
func LoadFile(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config %q: %w", path, err)
	}
	cfg, err := Decode(data)
	if err != nil {
		return Config{}, fmt.Errorf("config %q: %w", path, err)
	}
	return cfg, nil
}

// Lookup returns the explicit config path when set, or the first default file
// that exists in dir. found is false when no file applies; callers should use
// Default() in that case. An explicit path that does not exist is an error.
func Lookup(dir, explicit string) (cfg Config, path string, found bool, err error) {
	if explicit != "" {
		cfg, err = LoadFile(explicit)
		if err != nil {
			return Config{}, explicit, false, err
		}
		return cfg, explicit, true, nil
	}
	for _, name := range []string{DefaultFileName, DefaultFileNameAlt} {
		candidate := filepath.Join(dir, name)
		info, statErr := os.Stat(candidate)
		if statErr == nil && !info.IsDir() {
			cfg, err = LoadFile(candidate)
			if err != nil {
				return Config{}, candidate, false, err
			}
			return cfg, candidate, true, nil
		}
		if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
			return Config{}, candidate, false, fmt.Errorf("stat config %q: %w", candidate, statErr)
		}
	}
	return Default(), "", false, nil
}

// Validate enforces sane bounds. The upper bounds are deliberately generous
// but finite so a configuration typo cannot request unbounded resources.
func (c Config) Validate() error {
	switch {
	case c.Version != 1:
		return fmt.Errorf("config: unsupported version %d (want 1)", c.Version)
	case c.RunsPerPhase < 1 || c.RunsPerPhase > 50:
		return fmt.Errorf("config: runs_per_phase must be between 1 and 50, got %d", c.RunsPerPhase)
	case c.TimeoutSeconds < 1 || c.TimeoutSeconds > 86400:
		return fmt.Errorf("config: timeout_seconds must be between 1 and 86400, got %d", c.TimeoutSeconds)
	case c.MemoryMB < 16 || c.MemoryMB > 1048576:
		return fmt.Errorf("config: memory_mb must be between 16 and 1048576, got %d", c.MemoryMB)
	case c.CPUMillis < 1 || c.CPUMillis > 256000:
		return fmt.Errorf("config: cpu_millis must be between 1 and 256000, got %d", c.CPUMillis)
	case c.PidsLimit < 1 || c.PidsLimit > 1048576:
		return fmt.Errorf("config: pids_limit must be between 1 and 1048576, got %d", c.PidsLimit)
	case c.TmpfsMB < 1 || c.TmpfsMB > 65536:
		return fmt.Errorf("config: tmpfs_mb must be between 1 and 65536, got %d", c.TmpfsMB)
	case c.LogLimitBytes < 1 || c.LogLimitBytes > 64<<20:
		return fmt.Errorf("config: log_limit_bytes must be between 1 and 67108864, got %d", c.LogLimitBytes)
	case c.LogExcerptBytes < 1 || c.LogExcerptBytes > c.LogLimitBytes:
		return fmt.Errorf("config: log_excerpt_bytes must be between 1 and log_limit_bytes (%d), got %d", c.LogLimitBytes, c.LogExcerptBytes)
	case c.BuildTimeoutSeconds < 1 || c.BuildTimeoutSeconds > 86400:
		return fmt.Errorf("config: build_timeout_seconds must be between 1 and 86400, got %d", c.BuildTimeoutSeconds)
	case c.Isolation == "":
		return errors.New("config: isolation must not be empty (want \"docker\", \"docker_rootless\", \"gvisor\" or \"other\")")
	case c.OutputDir == "":
		return errors.New("config: output_dir must not be empty")
	case strings.ContainsAny(c.HistoryPath, "\x00\r\n"):
		return errors.New("config: history_path must not contain NUL or newline characters")
	case c.RetentionDays < 0 || c.RetentionDays > 3650:
		return fmt.Errorf("config: retention_days must be between 0 and 3650, got %d", c.RetentionDays)
	}
	switch c.Isolation {
	case "docker", "docker_rootless", "gvisor":
		if c.ContainerRuntime != "" {
			return errors.New("config: container_runtime is only allowed with isolation: other")
		}
	case "other":
		if c.ContainerRuntime == "" {
			return errors.New("config: isolation: other requires a non-empty container_runtime")
		}
		if err := sandbox.ValidateRuntimeName(c.ContainerRuntime); err != nil {
			return fmt.Errorf("config: container_runtime: %w", err)
		}
	default:
		return fmt.Errorf("config: isolation must be \"docker\", \"docker_rootless\", \"gvisor\" or \"other\", got %q", c.Isolation)
	}
	return nil
}
