package imagebuild

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Supported top-level devcontainer.json fields. Anything else is rejected so
// the file cannot silently imply features, mounts, lifecycle commands or
// runtime overrides that ProofGate does not apply.
var devcontainerTopLevelFields = map[string]struct{}{
	"name":              {},
	"image":             {},
	"build":             {},
	"dockerComposeFile": {},
	"service":           {},
}

var devcontainerBuildFields = map[string]struct{}{
	"dockerfile": {},
	"context":    {},
	"target":     {},
}

// resolveDevcontainerPath accepts a devcontainer.json file or a directory
// containing devcontainer.json or .devcontainer/devcontainer.json.
func resolveDevcontainerPath(raw string) (string, error) {
	abs, err := absPath("devcontainer", raw)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("devcontainer %q: %w", raw, err)
	}
	if info.IsDir() {
		for _, candidate := range []string{
			filepath.Join(abs, "devcontainer.json"),
			filepath.Join(abs, ".devcontainer", "devcontainer.json"),
		} {
			fi, statErr := os.Stat(candidate)
			if statErr == nil && fi.Mode().IsRegular() {
				return candidate, nil
			}
		}
		return "", invalid("directory %q does not contain devcontainer.json or .devcontainer/devcontainer.json", abs)
	}
	if !info.Mode().IsRegular() {
		return "", invalid("devcontainer %q is not a regular file", abs)
	}
	return abs, nil
}

// parseDevcontainerFile parses a strict devcontainer.json subset (with JSONC
// comments and trailing commas accepted). Supported sources are:
//
//   - "image": a digest-pinned image reference
//   - "build": {"dockerfile", "context"?, "target"?}
//   - "dockerComposeFile" (single string) plus "service"
//
// "name" is accepted and ignored. Every other field fails closed.
func parseDevcontainerFile(path string) (resolvedDefinition, error) {
	data, err := readDefinitionFile(path)
	if err != nil {
		return resolvedDefinition{}, err
	}
	cleaned, err := stripJSONC(data)
	if err != nil {
		return resolvedDefinition{}, invalid("parse devcontainer.json %q: %v", path, err)
	}
	if err := checkJSONDuplicates(cleaned); err != nil {
		return resolvedDefinition{}, invalid("parse devcontainer.json %q: %v", path, err)
	}
	dec := json.NewDecoder(bytes.NewReader(cleaned))
	var raw map[string]json.RawMessage
	if err := dec.Decode(&raw); err != nil {
		return resolvedDefinition{}, invalid("parse devcontainer.json %q: %v", path, err)
	}
	if err := ensureJSONEOF(dec); err != nil {
		return resolvedDefinition{}, invalid("parse devcontainer.json %q: %v", path, err)
	}
	if raw == nil {
		return resolvedDefinition{}, invalid("devcontainer.json %q must be a JSON object", path)
	}
	for _, key := range sortedRawKeys(raw) {
		if _, ok := devcontainerTopLevelFields[key]; !ok {
			return resolvedDefinition{}, invalid("devcontainer field %q is not supported (supported fields: build, dockerComposeFile, image, name, service)", key)
		}
	}
	if node, ok := raw["name"]; ok {
		if _, err := decodeJSONString(node, "devcontainer name"); err != nil {
			return resolvedDefinition{}, err
		}
	}
	_, hasImage := raw["image"]
	buildRaw, hasBuild := raw["build"]
	composeRaw, hasCompose := raw["dockerComposeFile"]
	serviceRaw, hasService := raw["service"]
	sources := 0
	if hasImage {
		sources++
	}
	if hasBuild {
		sources++
	}
	if hasCompose {
		sources++
	}
	if sources > 1 {
		return resolvedDefinition{}, invalid("devcontainer.json %q must specify only one of image, build or dockerComposeFile", path)
	}
	if hasService && !hasCompose {
		return resolvedDefinition{}, invalid("devcontainer field %q requires dockerComposeFile", "service")
	}
	if sources == 0 {
		return resolvedDefinition{}, invalid("devcontainer.json %q must specify image, build or dockerComposeFile", path)
	}

	devDir := filepath.Dir(path)
	if hasImage {
		image, err := decodeJSONString(raw["image"], "devcontainer image")
		if err != nil {
			return resolvedDefinition{}, err
		}
		if strings.TrimSpace(image) == "" {
			return resolvedDefinition{}, invalid("devcontainer image must not be empty")
		}
		return resolvedDefinition{Image: image}, nil
	}
	if hasBuild {
		return parseDevcontainerBuild(buildRaw, devDir)
	}

	composeValue, err := decodeJSONString(composeRaw, "devcontainer dockerComposeFile")
	if err != nil {
		return resolvedDefinition{}, err
	}
	if strings.TrimSpace(composeValue) == "" {
		return resolvedDefinition{}, invalid("devcontainer dockerComposeFile must not be empty")
	}
	if !hasService {
		return resolvedDefinition{}, invalid("devcontainer dockerComposeFile requires a service string")
	}
	service, err := decodeJSONString(serviceRaw, "devcontainer service")
	if err != nil {
		return resolvedDefinition{}, err
	}
	if strings.TrimSpace(service) == "" {
		return resolvedDefinition{}, invalid("devcontainer service must not be empty")
	}
	composePath := composeValue
	if !filepath.IsAbs(composePath) {
		composePath = filepath.Join(devDir, composePath)
	}
	composeAbs, err := absExistingFile("devcontainer dockerComposeFile", composePath)
	if err != nil {
		return resolvedDefinition{}, err
	}
	return parseComposeFile(composeAbs, service)
}

func parseDevcontainerBuild(raw json.RawMessage, devDir string) (resolvedDefinition, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return resolvedDefinition{}, invalid("devcontainer build must be an object with dockerfile, context and target fields: %v", err)
	}
	if fields == nil {
		return resolvedDefinition{}, invalid("devcontainer build must be an object, not null")
	}
	for _, key := range sortedRawKeys(fields) {
		if _, ok := devcontainerBuildFields[key]; !ok {
			return resolvedDefinition{}, invalid("devcontainer build field %q is not supported (only context, dockerfile and target are accepted)", key)
		}
	}
	dockerfileRaw := "Dockerfile"
	contextRaw := "."
	target := ""
	var err error
	if node, ok := fields["dockerfile"]; ok {
		dockerfileRaw, err = decodeJSONString(node, "devcontainer build.dockerfile")
		if err != nil {
			return resolvedDefinition{}, err
		}
	}
	if node, ok := fields["context"]; ok {
		contextRaw, err = decodeJSONString(node, "devcontainer build.context")
		if err != nil {
			return resolvedDefinition{}, err
		}
	}
	if node, ok := fields["target"]; ok {
		target, err = decodeJSONString(node, "devcontainer build.target")
		if err != nil {
			return resolvedDefinition{}, err
		}
		if err := validateTarget(target); err != nil {
			return resolvedDefinition{}, err
		}
	}
	contextDir, err := resolveRelativeDir(devDir, contextRaw, "devcontainer build.context")
	if err != nil {
		return resolvedDefinition{}, err
	}
	var dockerfile string
	if filepath.IsAbs(dockerfileRaw) {
		dockerfile, err = absExistingFile("devcontainer build.dockerfile", dockerfileRaw)
	} else {
		dockerfile, err = absExistingFile("devcontainer build.dockerfile", filepath.Join(devDir, dockerfileRaw))
	}
	if err != nil {
		return resolvedDefinition{}, err
	}
	return resolvedDefinition{
		IsBuild:    true,
		ContextDir: contextDir,
		Dockerfile: dockerfile,
		Target:     target,
	}, nil
}

func decodeJSONString(raw json.RawMessage, label string) (string, error) {
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", invalid("%s must be a JSON string", label)
	}
	return value, nil
}

func sortedRawKeys(m map[string]json.RawMessage) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// stripJSONC removes // and /* */ comments and trailing commas outside JSON
// strings. Newlines inside block comments are preserved. Invalid comment
// syntax is an error; other syntax errors are left for the JSON parser.
func stripJSONC(data []byte) ([]byte, error) {
	noComments := make([]byte, 0, len(data))
	inString := false
	escaped := false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if inString {
			noComments = append(noComments, c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		switch c {
		case '"':
			inString = true
			noComments = append(noComments, c)
		case '/':
			if i+1 < len(data) && data[i+1] == '/' {
				noComments = append(noComments, ' ')
				i++
				for i+1 < len(data) && data[i+1] != '\n' {
					i++
				}
			} else if i+1 < len(data) && data[i+1] == '*' {
				noComments = append(noComments, ' ')
				i += 2
				closed := false
				for i < len(data) {
					if data[i] == '*' && i+1 < len(data) && data[i+1] == '/' {
						i++
						closed = true
						break
					}
					if data[i] == '\n' {
						noComments = append(noComments, '\n')
					}
					i++
				}
				if !closed {
					return nil, errors.New("unterminated block comment")
				}
			} else {
				noComments = append(noComments, c)
			}
		default:
			noComments = append(noComments, c)
		}
	}

	out := make([]byte, 0, len(noComments))
	inString = false
	escaped = false
	for i := 0; i < len(noComments); i++ {
		c := noComments[i]
		if inString {
			out = append(out, c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			out = append(out, c)
			continue
		}
		if c == ',' {
			j := i + 1
			for j < len(noComments) && (noComments[j] == ' ' || noComments[j] == '\t' || noComments[j] == '\r' || noComments[j] == '\n') {
				j++
			}
			if j < len(noComments) && (noComments[j] == '}' || noComments[j] == ']') {
				continue
			}
		}
		out = append(out, c)
	}
	return out, nil
}

const maxDevcontainerJSONDepth = 100

func checkJSONDuplicates(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := walkJSONValue(dec, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("unexpected data after the JSON value")
		}
		return err
	}
	return nil
}

func walkJSONValue(dec *json.Decoder, depth int) error {
	if depth > maxDevcontainerJSONDepth {
		return fmt.Errorf("JSON nesting is deeper than the allowed %d levels", maxDevcontainerJSONDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyTok.(string)
			if !ok {
				return errors.New("JSON object key is not a string")
			}
			if _, duplicate := seen[key]; duplicate {
				return fmt.Errorf("duplicate JSON object key %q", key)
			}
			seen[key] = struct{}{}
			if err := walkJSONValue(dec, depth+1); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil {
			return err
		}
		if end != json.Delim('}') {
			return errors.New("malformed JSON object")
		}
		return nil
	case '[':
		for dec.More() {
			if err := walkJSONValue(dec, depth+1); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil {
			return err
		}
		if end != json.Delim(']') {
			return errors.New("malformed JSON array")
		}
		return nil
	default:
		return fmt.Errorf("unexpected JSON delimiter %q", delim)
	}
}

func ensureJSONEOF(dec *json.Decoder) error {
	var extra json.RawMessage
	err := dec.Decode(&extra)
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err != nil {
		return err
	}
	return errors.New("unexpected data after the JSON value")
}
