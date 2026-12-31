package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"proofgate/internal/evidence"
)

// resolveAssistLogPath chooses the standalone assistant action-log path. An
// explicit --assist-log wins; otherwise the log goes under the output
// directory (--out when set, otherwise config output_dir).
func resolveAssistLogPath(explicit, outDir, cfgOutputDir string) (string, error) {
	path := explicit
	if path == "" {
		base := outDir
		if base == "" {
			base = cfgOutputDir
		}
		if base == "" {
			base = filepath.Join(".proofgate", "runs")
		}
		path = filepath.Join(base, "assist.log")
	}
	if strings.TrimSpace(path) == "" {
		return "", errors.New("assistant log path is empty")
	}
	if !utf8.ValidString(path) {
		return "", errors.New("assistant log path is not valid UTF-8")
	}
	if strings.ContainsAny(path, "\x00\r\n") {
		return "", errors.New("assistant log path must not contain NUL or newline characters")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("resolve assistant log path: %w", err)
	}
	return abs, nil
}

// standaloneAssistLog adds a truncation marker when the bounded action log was
// capped, matching the marker evidence.Build adds to the bundle artifact.
func standaloneAssistLog(log []byte, truncated bool) []byte {
	out := append([]byte(nil), log...)
	if truncated {
		if len(out) > 0 && out[len(out)-1] != '\n' {
			out = append(out, '\n')
		}
		out = append(out, evidence.TruncationMarker...)
		out = append(out, '\n')
	}
	return out
}

// writeAssistLogFile writes the redacted action log with mode 0600 via a
// temporary file and rename, refusing symlink/directory targets.
func writeAssistLogFile(path string, data []byte) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("assistant log path is empty")
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to write assistant log through symlink %q", path)
		}
		if info.IsDir() {
			return fmt.Errorf("assistant log path %q is a directory", path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect assistant log path %q: %w", path, err)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create assistant log directory %q: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".proofgate-assist-*")
	if err != nil {
		return fmt.Errorf("create temporary assistant log: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("write assistant log: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("set assistant log permissions: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync assistant log: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("close assistant log: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("replace assistant log: %w", err)
	}
	return nil
}
