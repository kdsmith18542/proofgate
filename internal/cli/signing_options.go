package cli

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
)

const maxRevocationFileBytes = 1 << 20

var keyIDPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// repeatedStringFlag collects repeatable string flags in order.
type repeatedStringFlag []string

func (r *repeatedStringFlag) String() string { return strings.Join(*r, ",") }

func (r *repeatedStringFlag) Set(value string) error {
	*r = append(*r, value)
	return nil
}

func validateKeyID(label, id string) error {
	if !keyIDPattern.MatchString(id) {
		return fmt.Errorf("%s %q must be 64 lowercase hex characters", label, id)
	}
	return nil
}

// loadRevokedKeysFile reads a plain-text revocation list: one 64 lowercase hex
// key ID per line, with blank lines and lines whose first non-space character
// is '#' ignored. The file is bounded and must be a regular file.
func loadRevokedKeysFile(path string) ([]string, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("revoked keys file path is empty")
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("read revoked keys file %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("revoked keys file %q is not a regular file", path)
	}
	if info.Size() > maxRevocationFileBytes {
		return nil, fmt.Errorf("revoked keys file %q is larger than the %d-byte limit", path, maxRevocationFileBytes)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read revoked keys file %q: %w", path, err)
	}
	if len(data) > maxRevocationFileBytes {
		return nil, fmt.Errorf("revoked keys file %q is larger than the %d-byte limit", path, maxRevocationFileBytes)
	}
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	var ids []string
	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if err := validateKeyID(fmt.Sprintf("revoked keys file %q line %d", path, i+1), line); err != nil {
			return nil, err
		}
		ids = append(ids, line)
	}
	return ids, nil
}

func combineRevokedKeyIDs(flags []string, fileIDs []string) ([]string, error) {
	seen := make(map[string]struct{}, len(flags)+len(fileIDs))
	combined := make([]string, 0, len(flags)+len(fileIDs))
	for _, id := range flags {
		if err := validateKeyID("--revoked-key-id", id); err != nil {
			return nil, err
		}
		if _, duplicate := seen[id]; !duplicate {
			seen[id] = struct{}{}
			combined = append(combined, id)
		}
	}
	for _, id := range fileIDs {
		if _, duplicate := seen[id]; !duplicate {
			seen[id] = struct{}{}
			combined = append(combined, id)
		}
	}
	return combined, nil
}
