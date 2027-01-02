package policy

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/kdsmith18542/cageproof/schemas"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

const validPolicyYAML = `version: "0.1"
name: default-coding-agent
target:
  name: agent-sandbox-template
  image: alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
  command:
    - sleep
    - "3600"
network:
  mode: isolated
`

func TestParseValidAndDigestIsDeterministic(t *testing.T) {
	first, err := Parse([]byte(validPolicyYAML))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	second, err := Parse([]byte(validPolicyYAML))
	if err != nil {
		t.Fatalf("Parse() second error = %v", err)
	}
	if first.Name != "default-coding-agent" || first.Target.Name != "agent-sandbox-template" {
		t.Fatalf("unexpected parsed policy: %+v", first)
	}
	if len(first.Target.Command) != 2 || first.Target.Command[0] != "sleep" || first.Target.Command[1] != "3600" {
		t.Fatalf("unexpected command: %#v", first.Target.Command)
	}
	digest, err := first.Digest()
	if err != nil {
		t.Fatalf("Digest() error = %v", err)
	}
	secondDigest, err := second.Digest()
	if err != nil {
		t.Fatalf("second Digest() error = %v", err)
	}
	if digest != secondDigest {
		t.Fatalf("digests differ: %q vs %q", digest, secondDigest)
	}
	if !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(digest) {
		t.Fatalf("digest %q is not 64 lowercase hex characters", digest)
	}

	changed := *first
	changed.Target.Image = "alpine:3.22@sha256:" + strings.Repeat("b", 64)
	changedDigest, err := changed.Digest()
	if err != nil {
		t.Fatalf("changed Digest() error = %v", err)
	}
	if changedDigest == digest {
		t.Fatal("changing target.image did not change the policy digest")
	}
}

func TestParseRejectsInvalidPolicies(t *testing.T) {
	tests := []struct {
		name string
		yaml string
		want string
	}{
		{name: "empty", yaml: "", want: "empty"},
		{name: "unknown top-level key", yaml: validPolicyYAML + "unexpected: true\n", want: "field unexpected not found"},
		{name: "unknown nested key", yaml: strings.Replace(validPolicyYAML, "  mode: isolated", "  mode: isolated\n  gateway: host", 1), want: "field gateway not found"},
		{name: "bad version", yaml: strings.Replace(validPolicyYAML, `version: "0.1"`, `version: "0.2"`, 1), want: "version must be"},
		{name: "uppercase name", yaml: strings.Replace(validPolicyYAML, "name: default-coding-agent", "name: Default", 1), want: "name must match"},
		{name: "bad target name", yaml: strings.Replace(validPolicyYAML, "  name: agent-sandbox-template", "  name: ../escape", 1), want: "target.name must match"},
		{name: "empty image", yaml: strings.Replace(validPolicyYAML, "  image: alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f", `  image: ""`, 1), want: "target.image must be"},
		{name: "whitespace image", yaml: strings.Replace(validPolicyYAML, "  image: alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f", `  image: "alpine 3.22"`, 1), want: "target.image must be"},
		{name: "empty command", yaml: strings.Replace(validPolicyYAML, "  command:\n    - sleep\n    - \"3600\"", "  command: []", 1), want: "target.command must contain"},
		{name: "blank command arg", yaml: strings.Replace(validPolicyYAML, `    - "3600"`, `    - "   "`, 1), want: "target.command[1]"},
		{name: "too many command args", yaml: strings.Replace(validPolicyYAML, "  command:\n    - sleep\n    - \"3600\"", "  command:\n"+strings.Repeat("    - arg\n", 17), 1), want: "target.command must contain"},
		{name: "unsupported network mode", yaml: strings.Replace(validPolicyYAML, "  mode: isolated", "  mode: host", 1), want: "network.mode"},
		{name: "multiple documents", yaml: validPolicyYAML + "---\n" + validPolicyYAML, want: "single YAML document"},
		{name: "duplicate key", yaml: strings.Replace(validPolicyYAML, "name: default-coding-agent", "name: default-coding-agent\nname: second-name", 1), want: "parse policy"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			parsed, err := Parse([]byte(test.yaml))
			if err == nil {
				t.Fatalf("Parse() succeeded for invalid policy: %+v", parsed)
			}
			if !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error %q does not contain %q", err.Error(), test.want)
			}
		})
	}
	var nilPolicy *Policy
	if err := nilPolicy.Validate(); err == nil {
		t.Fatal("nil policy validation succeeded")
	}
	if _, err := nilPolicy.Digest(); err == nil {
		t.Fatal("nil policy digest succeeded")
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(validPolicyYAML))
	f.Add([]byte(""))
	f.Add([]byte("version: \"0.1\"\nname: a\ntarget:\n  name: b\n  image: c\n  command: [\"x\"]\nnetwork:\n  mode: isolated\n"))
	f.Add([]byte("version: \"0.1\"\nname: a\nname: b\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		parsed, err := Parse(data)
		if err != nil {
			return
		}
		if err := parsed.Validate(); err != nil {
			t.Fatalf("Parse accepted a policy that Validate rejected: %v", err)
		}
		first, err := parsed.Digest()
		if err != nil || !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(first) {
			t.Fatalf("Digest() = %q, %v", first, err)
		}
		second, err := Parse(data)
		if err != nil {
			t.Fatalf("Parse accepted input then rejected it: %v", err)
		}
		again, err := second.Digest()
		if err != nil || again != first {
			t.Fatalf("Digest() is not deterministic: %q vs %q (%v)", first, again, err)
		}
	})
}

const validFixturePolicyYAML = `version: "0.1"
name: compose-coding-agent
target:
  name: agent-sandbox-template
fixture:
  compose_file: sandbox.compose.yaml
  service: agent
network:
  mode: isolated
`

func TestParseFixturePolicyAndSchema(t *testing.T) {
	parsed, err := Parse([]byte(validFixturePolicyYAML))
	if err != nil {
		t.Fatalf("Parse(fixture) error = %v", err)
	}
	if parsed.Fixture == nil || parsed.Fixture.ComposeFile != "sandbox.compose.yaml" || parsed.Fixture.Service != "agent" ||
		parsed.Target.Image != "" || len(parsed.Target.Command) != 0 {
		t.Fatalf("unexpected fixture policy: %+v", parsed)
	}
	first, err := parsed.Digest()
	if err != nil {
		t.Fatalf("Digest() error = %v", err)
	}
	changed := *parsed
	changed.Fixture = &Fixture{ComposeFile: "other.yaml", Service: "agent"}
	changedDigest, err := changed.Digest()
	if err != nil || changedDigest == first {
		t.Fatalf("changing fixture did not change digest: %q vs %q (%v)", first, changedDigest, err)
	}
	validatePolicySchema(t, validFixturePolicyYAML)
}

func TestParseRejectsInvalidFixturePolicies(t *testing.T) {
	tests := []struct {
		name string
		yaml string
		want string
	}{
		{"combined with image", strings.Replace(validFixturePolicyYAML, "target:\n", "target:\n  image: alpine:3.22\n", 1), "cannot be combined"},
		{"combined with command", strings.Replace(validFixturePolicyYAML, "target:\n", "target:\n  command: [\"sleep\", \"1\"]\n", 1), "cannot be combined"},
		{"missing compose file", strings.Replace(validFixturePolicyYAML, "  compose_file: sandbox.compose.yaml\n", "", 1), "fixture.compose_file must be"},
		{"missing service", strings.Replace(validFixturePolicyYAML, "  service: agent\n", "", 1), "fixture.service must match"},
		{"blank compose file", strings.Replace(validFixturePolicyYAML, "  compose_file: sandbox.compose.yaml", "  compose_file: \"   \"", 1), "fixture.compose_file must be"},
		{"invalid service", strings.Replace(validFixturePolicyYAML, "  service: agent", "  service: ../agent", 1), "fixture.service must match"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if parsed, err := Parse([]byte(test.yaml)); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Parse() = (%+v, %v), want error containing %q", parsed, err, test.want)
			}
		})
	}
}

func validatePolicySchema(t *testing.T, yamlContent string) {
	t.Helper()
	loaded, err := Parse([]byte(yamlContent))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	document, err := jsonschema.UnmarshalJSON(bytes.NewReader(schemas.PolicyV010))
	if err != nil {
		t.Fatalf("decode policy schema: %v", err)
	}
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	const schemaID = "urn:cageproof:schema:policy:0.1.0"
	if err := compiler.AddResource(schemaID, document); err != nil {
		t.Fatalf("add policy schema: %v", err)
	}
	schema, err := compiler.Compile(schemaID)
	if err != nil {
		t.Fatalf("compile policy schema: %v", err)
	}
	encoded, err := json.Marshal(loaded)
	if err != nil {
		t.Fatalf("encode policy: %v", err)
	}
	instance, err := jsonschema.UnmarshalJSON(bytes.NewReader(encoded))
	if err != nil {
		t.Fatalf("decode policy for schema: %v", err)
	}
	if err := schema.Validate(instance); err != nil {
		t.Fatalf("policy does not validate against schema 0.1.0: %v", err)
	}
}

func TestLoadExampleAndValidateAgainstPolicySchema(t *testing.T) {
	loaded, err := Load("../../examples/policy.example.yaml")
	if err != nil {
		t.Fatalf("Load(example) error = %v", err)
	}
	if _, err := loaded.Digest(); err != nil {
		t.Fatalf("example Digest() error = %v", err)
	}

	document, err := jsonschema.UnmarshalJSON(bytes.NewReader(schemas.PolicyV010))
	if err != nil {
		t.Fatalf("decode policy schema: %v", err)
	}
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	const schemaID = "urn:cageproof:schema:policy:0.1.0"
	if err := compiler.AddResource(schemaID, document); err != nil {
		t.Fatalf("add policy schema: %v", err)
	}
	schema, err := compiler.Compile(schemaID)
	if err != nil {
		t.Fatalf("compile policy schema: %v", err)
	}
	encoded, err := json.Marshal(loaded)
	if err != nil {
		t.Fatalf("encode example policy: %v", err)
	}
	instance, err := jsonschema.UnmarshalJSON(bytes.NewReader(encoded))
	if err != nil {
		t.Fatalf("decode example policy: %v", err)
	}
	if err := schema.Validate(instance); err != nil {
		t.Fatalf("example policy does not validate against schema 0.1.0: %v", err)
	}
}
