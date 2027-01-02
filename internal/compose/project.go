// Package compose resolves Docker Compose project names so inspect can select
// running containers by their Compose project label.
package compose

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

var projectNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,127}$`)

// ValidProjectName reports whether name is a valid Docker Compose project name.
func ValidProjectName(name string) bool {
	return projectNamePattern.MatchString(name)
}

// ProjectName resolves the Compose project name for a Compose file. The
// precedence follows Docker Compose: environmentName (COMPOSE_PROJECT_NAME),
// the file's top-level name, then the normalized parent directory name.
func ProjectName(filePath, environmentName string) (string, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return "", fmt.Errorf("read compose file: %w", err)
	}
	var document struct {
		Name string `yaml:"name"`
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(&document); err != nil {
		if errors.Is(err, io.EOF) {
			return "", errors.New("compose file is empty")
		}
		return "", fmt.Errorf("parse compose file: %w", err)
	}
	if value := strings.TrimSpace(environmentName); value != "" {
		if !ValidProjectName(value) {
			return "", fmt.Errorf("COMPOSE_PROJECT_NAME %q is not a valid Compose project name", value)
		}
		return value, nil
	}
	if value := strings.TrimSpace(document.Name); value != "" {
		if !ValidProjectName(value) {
			return "", fmt.Errorf("compose project name %q is not valid", value)
		}
		return value, nil
	}
	absolute, err := filepath.Abs(filePath)
	if err != nil {
		return "", fmt.Errorf("resolve compose file path: %w", err)
	}
	directory := filepath.Base(filepath.Dir(absolute))
	name := NormalizeProjectName(directory)
	if !ValidProjectName(name) {
		return "", fmt.Errorf("cannot derive a valid Compose project name from directory %q; use --compose-project", directory)
	}
	return name, nil
}

type composeService struct {
	Image   string    `yaml:"image"`
	Command yaml.Node `yaml:"command"`
}

// ResolveService reads a Compose service's image and command list for a
// CageProof fixture. Build-only services, missing commands and string commands
// are rejected; other Compose settings are ignored because test uses its fixed
// hardened fixture.
func ResolveService(filePath, serviceName string) (string, []string, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return "", nil, fmt.Errorf("read compose file: %w", err)
	}
	var document struct {
		Services map[string]composeService `yaml:"services"`
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(&document); err != nil {
		if errors.Is(err, io.EOF) {
			return "", nil, errors.New("compose file is empty")
		}
		return "", nil, fmt.Errorf("parse compose file: %w", err)
	}
	service, found := document.Services[serviceName]
	if !found {
		return "", nil, fmt.Errorf("service %q not found in compose file", serviceName)
	}
	image := strings.TrimSpace(service.Image)
	if image == "" {
		return "", nil, fmt.Errorf("service %q has no image; build-only services are not supported", serviceName)
	}
	if service.Command.Kind != yaml.SequenceNode {
		return "", nil, fmt.Errorf("service %q command must be a list of strings", serviceName)
	}
	var command []string
	if err := service.Command.Decode(&command); err != nil {
		return "", nil, fmt.Errorf("service %q command must be a list of strings: %w", serviceName, err)
	}
	if len(command) == 0 {
		return "", nil, fmt.Errorf("service %q command must contain at least one argument", serviceName)
	}
	return image, command, nil
}

// NormalizeProjectName converts a directory name to Docker Compose's lowercase
// project-name alphabet by dropping unsupported characters.
func NormalizeProjectName(value string) string {
	var out strings.Builder
	for _, char := range strings.ToLower(value) {
		switch {
		case char >= 'a' && char <= 'z', char >= '0' && char <= '9', char == '-', char == '_':
			if out.Len() == 0 && (char == '-' || char == '_') {
				continue
			}
			out.WriteRune(char)
		}
	}
	return out.String()
}
