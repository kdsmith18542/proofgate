package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultsAreSafe(t *testing.T) {
	cfg := Default()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default config invalid: %v", err)
	}
	if cfg.RunsPerPhase != 3 || cfg.TimeoutSeconds != 120 || cfg.MemoryMB != 512 || cfg.CPUMillis != 1000 {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	if cfg.PidsLimit <= 0 || cfg.TmpfsMB <= 0 || cfg.LogLimitBytes <= 0 || cfg.BuildTimeoutSeconds != 600 || cfg.Isolation != "docker" {
		t.Fatalf("missing finite runtime limits: %+v", cfg)
	}
	if cfg.HistoryPath == "" || cfg.RetentionDays != 90 {
		t.Fatalf("unexpected history defaults: path=%q retention=%d", cfg.HistoryPath, cfg.RetentionDays)
	}
}

func TestDecodeOverridesOnlyProvidedFields(t *testing.T) {
	cfg, err := Decode([]byte("timeout_seconds: 30\nruns_per_phase: 2\nbuild_timeout_seconds: 90\nisolation: gvisor\noutput_dir: out\n"))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if cfg.TimeoutSeconds != 30 || cfg.RunsPerPhase != 2 || cfg.BuildTimeoutSeconds != 90 || cfg.Isolation != "gvisor" || cfg.OutputDir != "out" {
		t.Fatalf("overrides not applied: %+v", cfg)
	}
	if cfg.MemoryMB != 512 || cfg.CPUMillis != 1000 || cfg.Version != 1 {
		t.Fatalf("defaults lost: %+v", cfg)
	}
}

func TestDecodeEmptyUsesDefaults(t *testing.T) {
	cfg, err := Decode(nil)
	if err != nil {
		t.Fatalf("Decode(empty): %v", err)
	}
	if cfg != Default() {
		t.Fatalf("empty config != defaults: %+v", cfg)
	}
}

func TestDecodeRejectsUnknownFieldsAndMultipleDocuments(t *testing.T) {
	cases := []string{
		"docker_socket: /var/run/docker.sock\n",
		"runs: 3\n",
		"version: 2\n",
		"runs_per_phase: 0\n",
		"runs_per_phase: 51\n",
		"timeout_seconds: 0\n",
		"memory_mb: 8\n",
		"cpu_millis: 0\n",
		"pids_limit: 0\n",
		"tmpfs_mb: 0\n",
		"log_limit_bytes: 0\n",
		"log_excerpt_bytes: 2097152\n",
		"build_timeout_seconds: 0\n",
		"build_timeout_seconds: 86401\n",
		"isolation: firecracker\n",
		"isolation: \"\"\n",
		"isolation: other\n",
		"isolation: other\ncontainer_runtime: \"\"\n",
		"isolation: other\ncontainer_runtime: \"-bad\"\n",
		"isolation: gvisor\ncontainer_runtime: runsc\n",
		"isolation: docker\ncontainer_runtime: runsc\n",
		"isolation: docker_rootless\ncontainer_runtime: runsc\n",
		"output_dir: \"\"\n",
		"retention_days: -1\n",
		"retention_days: 3651\n",
		"timeout_seconds: 30\n---\ntimeout_seconds: 60\n",
		"timeout_seconds: [\n",
	}
	for _, in := range cases {
		if _, err := Decode([]byte(in)); err == nil {
			t.Errorf("Decode(%q) succeeded; want error", in)
		}
	}
}

func TestDecodeIsolationProfiles(t *testing.T) {
	valid := []struct {
		yaml        string
		isolation   string
		runtimeName string
	}{
		{"isolation: docker\n", "docker", ""},
		{"isolation: docker_rootless\n", "docker_rootless", ""},
		{"isolation: gvisor\n", "gvisor", ""},
		{"isolation: other\ncontainer_runtime: kata-runtime\n", "other", "kata-runtime"},
	}
	for _, tc := range valid {
		cfg, err := Decode([]byte(tc.yaml))
		if err != nil {
			t.Errorf("Decode(%q): %v", tc.yaml, err)
			continue
		}
		if cfg.Isolation != tc.isolation || cfg.ContainerRuntime != tc.runtimeName {
			t.Errorf("Decode(%q) = isolation %q runtime %q", tc.yaml, cfg.Isolation, cfg.ContainerRuntime)
		}
	}
}

func TestDecodeHistoryOverrides(t *testing.T) {
	cfg, err := Decode([]byte("history_path: custom/history.sqlite\nretention_days: 0\n"))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if cfg.HistoryPath != "custom/history.sqlite" || cfg.RetentionDays != 0 {
		t.Fatalf("history overrides not applied: %+v", cfg)
	}
	disabled, err := Decode([]byte("history_path: \"\"\n"))
	if err != nil {
		t.Fatalf("Decode disabled history: %v", err)
	}
	if disabled.HistoryPath != "" {
		t.Fatalf("history_path empty should disable history, got %q", disabled.HistoryPath)
	}
}

func TestLoadFileAndLookup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "proofgate.yml")
	if err := os.WriteFile(path, []byte("timeout_seconds: 45\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	if cfg.TimeoutSeconds != 45 {
		t.Fatalf("timeout = %d, want 45", cfg.TimeoutSeconds)
	}

	got, used, found, err := Lookup(dir, "")
	if err != nil || !found || used != path || got.TimeoutSeconds != 45 {
		t.Fatalf("Lookup default = (%+v, %q, %v, %v)", got, used, found, err)
	}

	if _, _, found, err := Lookup(t.TempDir(), ""); err != nil || found {
		t.Fatalf("Lookup in empty dir = found %v, err %v", found, err)
	}

	if _, _, _, err := Lookup(dir, filepath.Join(dir, "missing.yml")); err == nil {
		t.Fatal("explicit missing config should fail")
	}
}

func TestDecodeErrorMessageIsActionable(t *testing.T) {
	_, err := Decode([]byte("runs_per_phase: 51\n"))
	if err == nil || !strings.Contains(err.Error(), "runs_per_phase") {
		t.Fatalf("error should name the bad key, got %v", err)
	}
}
