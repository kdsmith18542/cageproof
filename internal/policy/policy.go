// Package policy loads and validates CageProof's strict, versioned YAML policy.
package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

const Version = "0.1"

var namePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,79}$`)

// Policy is the complete set of inputs CageProof accepts for a run. Unknown
// YAML keys are rejected by Parse rather than silently ignored.
type Policy struct {
	Version string  `yaml:"version" json:"version"`
	Name    string  `yaml:"name" json:"name"`
	Target  Target  `yaml:"target" json:"target"`
	Network Network `yaml:"network" json:"network"`
}

type Target struct {
	Name    string   `yaml:"name" json:"name"`
	Image   string   `yaml:"image" json:"image"`
	Command []string `yaml:"command" json:"command"`
}

type Network struct {
	Mode string `yaml:"mode" json:"mode"`
}

// ValidName reports whether name is acceptable as a policy or target name.
func ValidName(name string) bool {
	return namePattern.MatchString(name)
}

// Load reads, parses, and validates a policy file.
func Load(path string) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy: %w", err)
	}
	return Parse(data)
}

// Parse strictly decodes a single YAML document and validates it.
func Parse(data []byte) (*Policy, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)

	var p Policy
	if err := decoder.Decode(&p); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("invalid policy: document is empty")
		}
		return nil, fmt.Errorf("parse policy: %w", err)
	}

	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, errors.New("invalid policy: expected a single YAML document")
		}
		return nil, fmt.Errorf("parse policy: %w", err)
	}

	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

// Validate checks all bounds shared with schemas/policy.schema.json.
func (p *Policy) Validate() error {
	if p == nil {
		return errors.New("invalid policy: nil policy")
	}
	var problems []string
	if p.Version != Version {
		problems = append(problems, fmt.Sprintf("version must be %q", Version))
	}
	if !namePattern.MatchString(p.Name) {
		problems = append(problems, "name must match ^[a-z0-9][a-z0-9._-]{0,79}$")
	}
	if !namePattern.MatchString(p.Target.Name) {
		problems = append(problems, "target.name must match ^[a-z0-9][a-z0-9._-]{0,79}$")
	}
	if p.Target.Image == "" || len(p.Target.Image) > 512 || strings.IndexFunc(p.Target.Image, func(r rune) bool {
		return r <= 0x20 || r == 0x7f
	}) >= 0 {
		problems = append(problems, "target.image must be 1-512 non-whitespace characters")
	}
	if len(p.Target.Command) == 0 || len(p.Target.Command) > 16 {
		problems = append(problems, "target.command must contain 1-16 arguments")
	}
	for i, arg := range p.Target.Command {
		if strings.TrimSpace(arg) == "" || len(arg) > 256 {
			problems = append(problems, fmt.Sprintf("target.command[%d] must be 1-256 characters and not blank", i))
		}
	}
	if p.Network.Mode != "isolated" {
		problems = append(problems, `network.mode must be "isolated" in policy version 0.1`)
	}
	if len(problems) > 0 {
		return fmt.Errorf("invalid policy: %s", strings.Join(problems, "; "))
	}
	return nil
}

// Digest returns the lowercase hex SHA-256 of the validated policy's canonical
// JSON encoding. Validation first prevents a digest from blessing bad input.
func (p *Policy) Digest() (string, error) {
	if err := p.Validate(); err != nil {
		return "", err
	}
	canonical, err := json.Marshal(p)
	if err != nil {
		return "", fmt.Errorf("encode canonical policy: %w", err)
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}
