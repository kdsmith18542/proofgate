package imagebuild

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// resolvedDefinition is the image/build definition extracted from a Compose
// file or devcontainer.json.
type resolvedDefinition struct {
	Service    string
	Image      string // digest-pinned image when IsBuild is false
	IsBuild    bool
	ContextDir string
	Dockerfile string
	Target     string
}

// parseComposeFile reads a Compose YAML file, selects one service and extracts
// only its image or build definition. Runtime settings such as volumes, ports,
// environment, privileged mode and secrets are ignored because ProofGate
// executes its own hardened container instead of running Compose.
//
// Inside the selected service's build mapping only context, dockerfile and
// target are accepted. Anything else (for example args, secrets, ssh,
// additional_contexts, network, cache_from or privileged) fails closed.
func parseComposeFile(path, service string) (resolvedDefinition, error) {
	data, err := readDefinitionFile(path)
	if err != nil {
		return resolvedDefinition{}, err
	}
	var doc yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return resolvedDefinition{}, invalid("Compose file %q is empty", path)
		}
		return resolvedDefinition{}, invalid("parse Compose file %q: %v", path, err)
	}
	var extra yaml.Node
	switch err := dec.Decode(&extra); {
	case err == nil:
		return resolvedDefinition{}, invalid("Compose file %q must contain a single YAML document", path)
	case !errors.Is(err, io.EOF):
		return resolvedDefinition{}, invalid("parse Compose file %q: %v", path, err)
	}
	root, err := documentMapping(&doc, "Compose file")
	if err != nil {
		return resolvedDefinition{}, err
	}
	top, _, err := mappingEntries(root, "Compose file")
	if err != nil {
		return resolvedDefinition{}, err
	}
	servicesNode, ok := top["services"]
	if !ok {
		return resolvedDefinition{}, invalid("Compose file %q has no services mapping", path)
	}
	services, names, err := mappingEntries(servicesNode, "Compose services")
	if err != nil {
		return resolvedDefinition{}, err
	}
	if len(services) == 0 {
		return resolvedDefinition{}, invalid("Compose file %q defines no services", path)
	}
	selected := service
	if selected == "" {
		if len(services) != 1 {
			return resolvedDefinition{}, invalid("Compose file %q defines %d services (%s); specify a service name", path, len(services), strings.Join(names, ", "))
		}
		selected = names[0]
	}
	serviceNode, ok := services[selected]
	if !ok {
		return resolvedDefinition{}, invalid("Compose service %q was not found in %q (available: %s)", selected, path, strings.Join(names, ", "))
	}
	fields, _, err := mappingEntries(serviceNode, fmt.Sprintf("Compose service %q", selected))
	if err != nil {
		return resolvedDefinition{}, err
	}
	if err := rejectAlias(fields["image"], "Compose service image"); err != nil {
		return resolvedDefinition{}, err
	}
	if err := rejectAlias(fields["build"], "Compose service build"); err != nil {
		return resolvedDefinition{}, err
	}
	buildNode, hasBuild := fields["build"]
	if hasBuild {
		return parseComposeBuild(buildNode, path, selected)
	}
	imageNode, hasImage := fields["image"]
	if !hasImage {
		return resolvedDefinition{}, invalid("Compose service %q has neither a build section nor an image", selected)
	}
	image, err := scalarString(imageNode, fmt.Sprintf("Compose service %q image", selected))
	if err != nil {
		return resolvedDefinition{}, err
	}
	return resolvedDefinition{Service: selected, Image: image}, nil
}

func parseComposeBuild(buildNode *yaml.Node, composePath, service string) (resolvedDefinition, error) {
	composeDir := filepath.Dir(composePath)
	contextRaw := "."
	dockerfileRaw := "Dockerfile"
	target := ""
	if buildNode.Kind == yaml.ScalarNode {
		value, err := scalarString(buildNode, fmt.Sprintf("Compose service %q build", service))
		if err != nil {
			return resolvedDefinition{}, err
		}
		contextRaw = value
	} else if buildNode.Kind == yaml.MappingNode {
		fields, _, err := mappingEntries(buildNode, fmt.Sprintf("Compose service %q build", service))
		if err != nil {
			return resolvedDefinition{}, err
		}
		for _, key := range sortedKeys(fields) {
			switch key {
			case "context", "dockerfile", "target":
			default:
				return resolvedDefinition{}, invalid("Compose service %q build field %q is not supported (only context, dockerfile and target are accepted)", service, key)
			}
		}
		if node, ok := fields["context"]; ok {
			contextRaw, err = scalarString(node, fmt.Sprintf("Compose service %q build.context", service))
			if err != nil {
				return resolvedDefinition{}, err
			}
		}
		if node, ok := fields["dockerfile"]; ok {
			dockerfileRaw, err = scalarString(node, fmt.Sprintf("Compose service %q build.dockerfile", service))
			if err != nil {
				return resolvedDefinition{}, err
			}
		}
		if node, ok := fields["target"]; ok {
			target, err = scalarString(node, fmt.Sprintf("Compose service %q build.target", service))
			if err != nil {
				return resolvedDefinition{}, err
			}
			if err := validateTarget(target); err != nil {
				return resolvedDefinition{}, err
			}
		}
	} else {
		return resolvedDefinition{}, invalid("Compose service %q build must be a context path or a mapping", service)
	}

	contextDir, err := resolveRelativeDir(composeDir, contextRaw, fmt.Sprintf("Compose service %q build.context", service))
	if err != nil {
		return resolvedDefinition{}, err
	}
	var dockerfile string
	if filepath.IsAbs(dockerfileRaw) {
		dockerfile, err = absExistingFile(fmt.Sprintf("Compose service %q build.dockerfile", service), dockerfileRaw)
	} else {
		dockerfile, err = absExistingFile(fmt.Sprintf("Compose service %q build.dockerfile", service), filepath.Join(contextDir, dockerfileRaw))
	}
	if err != nil {
		return resolvedDefinition{}, err
	}
	return resolvedDefinition{
		Service:    service,
		IsBuild:    true,
		ContextDir: contextDir,
		Dockerfile: dockerfile,
		Target:     target,
	}, nil
}

// documentMapping unwraps a YAML document and requires its top level to be a
// mapping.
func documentMapping(doc *yaml.Node, label string) (*yaml.Node, error) {
	if doc == nil {
		return nil, invalid("%s is empty", label)
	}
	if doc.Kind == yaml.DocumentNode {
		if len(doc.Content) != 1 {
			return nil, invalid("%s must contain a single YAML mapping", label)
		}
		doc = doc.Content[0]
	}
	if doc.Kind != yaml.MappingNode {
		return nil, invalid("%s must be a YAML mapping", label)
	}
	return doc, nil
}

// mappingEntries returns string-keyed YAML mapping entries, rejecting aliases,
// non-string keys and duplicate keys. names preserves document order.
func mappingEntries(node *yaml.Node, label string) (map[string]*yaml.Node, []string, error) {
	if node == nil {
		return nil, nil, invalid("%s is missing", label)
	}
	if err := rejectAlias(node, label); err != nil {
		return nil, nil, err
	}
	if node.Kind != yaml.MappingNode {
		return nil, nil, invalid("%s must be a YAML mapping", label)
	}
	if len(node.Content)%2 != 0 {
		return nil, nil, invalid("%s is a malformed YAML mapping", label)
	}
	entries := make(map[string]*yaml.Node, len(node.Content)/2)
	names := make([]string, 0, len(node.Content)/2)
	for i := 0; i < len(node.Content); i += 2 {
		keyNode, valueNode := node.Content[i], node.Content[i+1]
		if keyNode.Kind != yaml.ScalarNode || keyNode.Tag != "!!str" {
			return nil, nil, invalid("%s keys must be strings", label)
		}
		key := keyNode.Value
		if key == "" {
			return nil, nil, invalid("%s contains an empty key", label)
		}
		if _, duplicate := entries[key]; duplicate {
			return nil, nil, invalid("%s contains duplicate key %q", label, key)
		}
		if valueNode.Kind == yaml.AliasNode {
			return nil, nil, invalid("%s field %q uses a YAML alias, which is not supported", label, key)
		}
		entries[key] = valueNode
		names = append(names, key)
	}
	return entries, names, nil
}

func scalarString(node *yaml.Node, label string) (string, error) {
	if node == nil {
		return "", invalid("%s is missing", label)
	}
	if err := rejectAlias(node, label); err != nil {
		return "", err
	}
	if node.Kind != yaml.ScalarNode || node.Tag != "!!str" {
		return "", invalid("%s must be a string", label)
	}
	if strings.TrimSpace(node.Value) == "" {
		return "", invalid("%s must not be empty", label)
	}
	return node.Value, nil
}

func rejectAlias(node *yaml.Node, label string) error {
	if node != nil && node.Kind == yaml.AliasNode {
		return invalid("%s uses a YAML alias, which is not supported", label)
	}
	return nil
}

func resolveRelativeDir(baseDir, raw, label string) (string, error) {
	if err := validatePathText(label, raw); err != nil {
		return "", err
	}
	candidate := raw
	if !filepath.IsAbs(candidate) {
		candidate = filepath.Join(baseDir, candidate)
	}
	return absExistingDir(label, candidate)
}

func sortedKeys(m map[string]*yaml.Node) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
