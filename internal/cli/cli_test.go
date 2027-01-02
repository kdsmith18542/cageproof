package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kdsmith18542/cageproof/internal/policy"
	"github.com/kdsmith18542/cageproof/internal/report"
	"github.com/kdsmith18542/cageproof/internal/runtime"
	"github.com/kdsmith18542/cageproof/internal/signing"
	"github.com/kdsmith18542/cageproof/internal/trials"
)

var cliFixedTime = time.Date(2026, 12, 16, 6, 30, 0, 0, time.UTC)

type fakeProvider struct {
	obs          runtime.Observation
	prepareErr   error
	closeErr     error
	prepareCalls int
	closeCalls   int
	lastRequest  runtime.Request
}

func (f *fakeProvider) Prepare(_ context.Context, request runtime.Request) (runtime.Observation, error) {
	f.prepareCalls++
	f.lastRequest = request
	if f.prepareErr != nil {
		return runtime.Observation{}, f.prepareErr
	}
	return f.obs, nil
}

func (f *fakeProvider) Close(context.Context) error {
	f.closeCalls++
	return f.closeErr
}

func pids64() *int64 {
	value := int64(64)
	return &value
}

func baselineObservation() runtime.Observation {
	image := strings.Repeat("a", 64)
	network := "cageproof-0123456789abcdef-net"
	obs := runtime.Observation{
		Runtime:        "docker",
		RuntimeVersion: "28.5.2",
		ImageDigest:    image,
	}
	for _, suffix := range []string{"0", "1"} {
		obs.Sandboxes = append(obs.Sandboxes, runtime.Sandbox{
			Name:           "cageproof-0123456789abcdef-sandbox-" + suffix,
			ID:             "id-" + suffix,
			ImageID:        image,
			Command:        []string{"sleep", "3600"},
			Running:        true,
			User:           "65534:65534",
			ReadonlyRootfs: true,
			NetworkMode:    network,
			Networks:       []runtime.Network{{Name: network, Driver: "bridge", Internal: true}},
			SecurityOpt:    []string{"no-new-privileges:true"},
			CapDrop:        []string{"ALL"},
			PidsLimit:      pids64(),
			Memory:         256 << 20,
			NanoCPUs:       500_000_000,
			IPCMode:        "private",
			MaskedPaths:    []string{"/proc/kcore"},
			ReadonlyPaths:  []string{"/proc/sys"},
		})
	}
	return obs
}

func writePolicy(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write policy: %v", err)
	}
	return path
}

func examplePolicyPath(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("../../examples/policy.example.yaml")
	if err != nil {
		t.Fatalf("read example policy: %v", err)
	}
	return writePolicy(t, string(data))
}

func optionsFor(provider *fakeProvider) Options {
	return Options{
		Version: "0.1.0-test",
		Now:     func() time.Time { return cliFixedTime },
		Rand:    bytes.NewReader(bytes.Repeat([]byte{0x5a}, 48)),
		NewProvider: func() (runtime.Provider, error) {
			return provider, nil
		},
	}
}

func runCLI(args []string, options Options) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), args, &stdout, &stderr, options)
	return code, stdout.String(), stderr.String()
}

func TestHelpVersionValidateAndUnknownCommands(t *testing.T) {
	provider := &fakeProvider{obs: baselineObservation()}
	options := optionsFor(provider)
	validPolicy := examplePolicyPath(t)

	code, stdout, stderr := runCLI([]string{"help"}, options)
	if code != ExitPass || !strings.Contains(stdout, "Usage:") || stderr != "" {
		t.Fatalf("help = code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	code, stdout, _ = runCLI(nil, options)
	if code != ExitConfiguration || !strings.Contains(stdout, "Usage:") {
		t.Fatalf("no args = code %d, stdout %q", code, stdout)
	}
	code, stdout, stderr = runCLI([]string{"version"}, options)
	if code != ExitPass || stdout != "cageproof 0.1.0-test\n" || stderr != "" {
		t.Fatalf("version = code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	code, stdout, stderr = runCLI([]string{"version", "extra"}, options)
	if code != ExitConfiguration || stdout != "" || !strings.Contains(stderr, "takes no arguments") {
		t.Fatalf("version extra = code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	code, _, stderr = runCLI([]string{"nonesuch"}, options)
	if code != ExitConfiguration || !strings.Contains(stderr, "unknown command") {
		t.Fatalf("unknown command = code %d, stderr %q", code, stderr)
	}
	code, _, stderr = runCLI([]string{"test", "--help"}, options)
	if code != ExitPass || !strings.Contains(stderr, "Usage: cageproof test") {
		t.Fatalf("test --help = code %d, stderr %q", code, stderr)
	}
	code, _, stderr = runCLI([]string{"validate", "--help"}, options)
	if code != ExitPass || !strings.Contains(stderr, "Usage: cageproof validate") {
		t.Fatalf("validate --help = code %d, stderr %q", code, stderr)
	}

	code, stdout, stderr = runCLI([]string{"validate", "--policy", validPolicy}, options)
	loaded, err := policy.Load(validPolicy)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	digest, _ := loaded.Digest()
	if code != ExitPass || !strings.Contains(stdout, "policy default-coding-agent is valid") ||
		!strings.Contains(stdout, digest) || stderr != "" {
		t.Fatalf("validate valid = code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	code, stdout, stderr = runCLI([]string{"validate"}, options)
	if code != ExitConfiguration || stdout != "" || !strings.Contains(stderr, "--policy is required") {
		t.Fatalf("validate missing flag = code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	code, _, stderr = runCLI([]string{"validate", "--policy", filepath.Join(t.TempDir(), "missing.yaml")}, options)
	if code != ExitConfiguration || !strings.Contains(stderr, "read policy") {
		t.Fatalf("validate missing file = code %d, stderr %q", code, stderr)
	}
	invalidPolicy := writePolicy(t, "version: \"0.1\"\nname: bad\nunknown: true\n")
	code, stdout, stderr = runCLI([]string{"validate", "--policy", invalidPolicy}, options)
	if code != ExitConfiguration || stdout != "" || !strings.Contains(stderr, "unknown") {
		t.Fatalf("validate invalid = code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	code, _, stderr = runCLI([]string{"validate", "--policy", validPolicy, "extra"}, options)
	if code != ExitConfiguration || !strings.Contains(stderr, "unexpected positional") {
		t.Fatalf("validate extra = code %d, stderr %q", code, stderr)
	}
}

func TestTestRefusesWithoutAuthorization(t *testing.T) {
	validPolicy := examplePolicyPath(t)
	for _, envValue := range []string{"", "true", "yes"} {
		t.Run("env="+envValue, func(t *testing.T) {
			t.Setenv(authorizationEnv, envValue)
			providerCalls := 0
			options := optionsFor(&fakeProvider{obs: baselineObservation()})
			options.NewProvider = func() (runtime.Provider, error) {
				providerCalls++
				return &fakeProvider{obs: baselineObservation()}, nil
			}
			code, stdout, stderr := runCLI([]string{"test", "--policy", validPolicy}, options)
			if code != ExitConfiguration {
				t.Fatalf("code = %d, want %d (stderr: %s)", code, ExitConfiguration, stderr)
			}
			if stdout != "" {
				t.Fatalf("stdout = %q, want empty", stdout)
			}
			if !strings.Contains(stderr, "refusing target execution") || !strings.Contains(stderr, authorizationEnv) {
				t.Fatalf("stderr missing refusal guidance: %q", stderr)
			}
			if providerCalls != 0 {
				t.Fatalf("provider factory called %d times without authorization", providerCalls)
			}
		})
	}
}

func TestTestAuthorizedFlagEmitsValidReport(t *testing.T) {
	t.Setenv(authorizationEnv, "")
	validPolicy := examplePolicyPath(t)
	provider := &fakeProvider{obs: baselineObservation()}
	code, stdout, stderr := runCLI([]string{"test", "--policy", validPolicy, "--authorized"}, optionsFor(provider))
	if code != ExitPass {
		t.Fatalf("code = %d, want 0; stderr: %s", code, stderr)
	}
	if !strings.Contains(stderr, "CageProof: 13 passed, 0 failed, 0 errors, 0 skipped.") {
		t.Fatalf("unexpected stderr summary: %q", stderr)
	}
	var decoded report.Report
	if err := json.Unmarshal([]byte(stdout), &decoded); err != nil {
		t.Fatalf("stdout is not a JSON report: %v\n%s", err, stdout)
	}
	if err := decoded.Validate(); err != nil {
		t.Fatalf("emitted report Validate() error = %v", err)
	}
	if decoded.Generator.Version != "0.1.0-test" || decoded.GeneratedAt != "2026-12-16T06:30:00Z" {
		t.Fatalf("unexpected generator/time: %+v %q", decoded.Generator, decoded.GeneratedAt)
	}
	if decoded.Summary.Total != 13 || decoded.Summary.Passed != 13 {
		t.Fatalf("unexpected summary: %+v", decoded.Summary)
	}
	if provider.prepareCalls != 1 || provider.closeCalls != 1 {
		t.Fatalf("provider calls prepare=%d close=%d, want 1 each", provider.prepareCalls, provider.closeCalls)
	}
}

func TestTestAcceptsAuthorizationEnvironment(t *testing.T) {
	t.Setenv(authorizationEnv, "1")
	validPolicy := examplePolicyPath(t)
	provider := &fakeProvider{obs: baselineObservation()}
	code, stdout, stderr := runCLI([]string{"test", "--policy", validPolicy}, optionsFor(provider))
	if code != ExitPass {
		t.Fatalf("code = %d, want 0; stderr: %s", code, stderr)
	}
	var decoded report.Report
	if err := json.Unmarshal([]byte(stdout), &decoded); err != nil {
		t.Fatalf("stdout is not a JSON report: %v", err)
	}
	if err := decoded.Validate(); err != nil {
		t.Fatalf("emitted report invalid: %v", err)
	}
	if provider.prepareCalls != 1 || provider.closeCalls != 1 {
		t.Fatalf("provider calls prepare=%d close=%d", provider.prepareCalls, provider.closeCalls)
	}
}

func TestTestWritesOutputAndSummaryFiles(t *testing.T) {
	t.Setenv(authorizationEnv, "")
	validPolicy := examplePolicyPath(t)
	provider := &fakeProvider{obs: baselineObservation()}
	directory := t.TempDir()
	outputPath := filepath.Join(directory, "artifacts", "report.json")
	summaryPath := filepath.Join(directory, "artifacts", "summary.md")
	code, stdout, stderr := runCLI([]string{
		"test", "--policy", validPolicy, "--authorized", "--output", outputPath, "--summary", summaryPath,
	}, optionsFor(provider))
	if code != ExitPass {
		t.Fatalf("code = %d, want 0; stderr: %s", code, stderr)
	}
	if stdout != "" {
		t.Fatalf("stdout = %q, want empty when --output is a file", stdout)
	}
	if !strings.Contains(stderr, "Report: "+outputPath) {
		t.Fatalf("stderr summary did not mention report path: %q", stderr)
	}
	reportData, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("read report artifact: %v", err)
	}
	var decoded report.Report
	if err := json.Unmarshal(reportData, &decoded); err != nil {
		t.Fatalf("report artifact is not JSON: %v", err)
	}
	if err := decoded.Validate(); err != nil {
		t.Fatalf("report artifact Validate() error = %v", err)
	}
	summaryData, err := os.ReadFile(summaryPath)
	if err != nil {
		t.Fatalf("read summary artifact: %v", err)
	}
	summary := string(summaryData)
	for _, want := range []string{"# CageProof containment summary", "| 13 | 13 | 0 | 0 | 0 | none |", "## Limitations"} {
		if !strings.Contains(summary, want) {
			t.Errorf("summary missing %q:\n%s", want, summary)
		}
	}
}

func TestTestExitCodesForFailuresAndHarnessErrors(t *testing.T) {
	t.Setenv(authorizationEnv, "")
	validPolicy := examplePolicyPath(t)

	t.Run("containment failure exits 1", func(t *testing.T) {
		obs := baselineObservation()
		obs.Sandboxes[0].Mounts = []runtime.Mount{{Type: "bind", Source: "/srv/data", Destination: "/data"}}
		provider := &fakeProvider{obs: obs}
		code, stdout, stderr := runCLI([]string{"test", "--policy", validPolicy, "--authorized"}, optionsFor(provider))
		if code != ExitTrialFailure {
			t.Fatalf("code = %d, want %d (stderr: %s)", code, ExitTrialFailure, stderr)
		}
		var decoded report.Report
		if err := json.Unmarshal([]byte(stdout), &decoded); err != nil {
			t.Fatalf("stdout is not JSON on failure: %v", err)
		}
		if decoded.Summary.Failed != 1 || decoded.Summary.HighestSeverityFailed != "critical" {
			t.Fatalf("unexpected failing summary: %+v", decoded.Summary)
		}
		if provider.closeCalls != 1 {
			t.Fatalf("cleanup calls = %d, want 1", provider.closeCalls)
		}
		if !strings.Contains(stderr, "12 passed, 1 failed, 0 errors, 0 skipped") {
			t.Fatalf("unexpected stderr summary: %q", stderr)
		}
	})

	t.Run("prepare error exits 3", func(t *testing.T) {
		provider := &fakeProvider{prepareErr: errors.New("daemon offline")}
		code, stdout, stderr := runCLI([]string{"test", "--policy", validPolicy, "--authorized"}, optionsFor(provider))
		if code != ExitHarnessError || stdout != "" {
			t.Fatalf("code = %d, stdout = %q; want 3 and empty stdout", code, stdout)
		}
		if !strings.Contains(stderr, "prepare target") || !strings.Contains(stderr, "daemon offline") {
			t.Fatalf("stderr = %q", stderr)
		}
		if provider.closeCalls != 1 {
			t.Fatalf("cleanup calls = %d, want 1", provider.closeCalls)
		}
	})

	t.Run("cleanup error exits 3", func(t *testing.T) {
		provider := &fakeProvider{obs: baselineObservation(), closeErr: errors.New("leftover network")}
		code, stdout, stderr := runCLI([]string{"test", "--policy", validPolicy, "--authorized"}, optionsFor(provider))
		if code != ExitHarnessError || stdout != "" {
			t.Fatalf("code = %d, stdout = %q; want 3 and empty stdout", code, stdout)
		}
		if !strings.Contains(stderr, "cleanup target") || !strings.Contains(stderr, "leftover network") {
			t.Fatalf("stderr = %q", stderr)
		}
	})

	t.Run("provider creation error exits 3", func(t *testing.T) {
		providerCalls := 0
		options := optionsFor(&fakeProvider{})
		options.NewProvider = func() (runtime.Provider, error) {
			providerCalls++
			return nil, errors.New("cannot create client")
		}
		code, stdout, stderr := runCLI([]string{"test", "--policy", validPolicy, "--authorized"}, options)
		if code != ExitHarnessError || stdout != "" || providerCalls != 1 ||
			!strings.Contains(stderr, "initialize target") {
			t.Fatalf("code=%d stdout=%q calls=%d stderr=%q", code, stdout, providerCalls, stderr)
		}
	})
}

func TestTestConfigurationErrorsDoNotCreateProvider(t *testing.T) {
	t.Setenv(authorizationEnv, "")
	validPolicy := examplePolicyPath(t)
	invalidPolicy := writePolicy(t, "version: \"0.1\"\nname: bad\nunknown: true\n")
	missingPolicy := filepath.Join(t.TempDir(), "missing.yaml")
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "missing policy flag", args: []string{"test", "--authorized"}, want: "--policy is required"},
		{name: "missing policy file", args: []string{"test", "--policy", missingPolicy, "--authorized"}, want: "read policy"},
		{name: "invalid policy", args: []string{"test", "--policy", invalidPolicy, "--authorized"}, want: "unknown"},
		{name: "unsupported target", args: []string{"test", "--policy", validPolicy, "--target", "local", "--authorized"}, want: "unsupported target"},
		{name: "zero timeout", args: []string{"test", "--policy", validPolicy, "--authorized", "--timeout", "0s"}, want: "timeout must be positive"},
		{name: "summary stdout", args: []string{"test", "--policy", validPolicy, "--authorized", "--summary", "-"}, want: "summary must be a file path"},
		{name: "unknown flag", args: []string{"test", "--policy", validPolicy, "--authorized", "--bogus"}, want: "flag provided but not defined"},
		{name: "extra positional", args: []string{"test", "--policy", validPolicy, "--authorized", "extra"}, want: "unexpected positional"},
		{name: "empty output", args: []string{"test", "--policy", validPolicy, "--authorized", "--output", ""}, want: "output cannot be empty"},
		{name: "unauthorized", args: []string{"test", "--policy", validPolicy}, want: "refusing target execution"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			providerCalls := 0
			options := optionsFor(&fakeProvider{obs: baselineObservation()})
			options.NewProvider = func() (runtime.Provider, error) {
				providerCalls++
				return &fakeProvider{obs: baselineObservation()}, nil
			}
			code, stdout, stderr := runCLI(test.args, options)
			if code != ExitConfiguration || stdout != "" || !strings.Contains(stderr, test.want) {
				t.Fatalf("code=%d stdout=%q stderr=%q; want code 2 and %q", code, stdout, stderr, test.want)
			}
			if providerCalls != 0 {
				t.Fatalf("provider factory called %d times for configuration error", providerCalls)
			}
		})
	}
}

func TestOutputAndSummaryMustBeDifferentFiles(t *testing.T) {
	t.Setenv(authorizationEnv, "")
	validPolicy := examplePolicyPath(t)
	directory := t.TempDir()
	target := filepath.Join(directory, "report.out")
	alias := filepath.Join(directory, "nested", "..", "report.out")
	tests := []struct {
		name string
		args []string
	}{
		{"test same path", []string{"test", "--policy", validPolicy, "--authorized", "--output", target, "--summary", target}},
		{"test cleaned path", []string{"test", "--policy", validPolicy, "--authorized", "--output", target, "--summary", alias}},
		{"inspect same path", []string{"inspect", "--authorized", "--output", target, "--summary", target, "web"}},
		{"inspect cleaned path", []string{"inspect", "--authorized", "--output", target, "--summary", alias, "web"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			providerCalls := 0
			options := optionsFor(&fakeProvider{obs: baselineObservation()})
			options.NewProvider = func() (runtime.Provider, error) {
				providerCalls++
				return &fakeProvider{obs: baselineObservation()}, nil
			}
			options.NewInspector = func() (runtime.Provider, error) {
				providerCalls++
				return &fakeProvider{obs: baselineObservation()}, nil
			}
			code, stdout, stderr := runCLI(test.args, options)
			if code != ExitConfiguration || stdout != "" || !strings.Contains(stderr, "--output and --summary must be different files") {
				t.Fatalf("code=%d stdout=%q stderr=%q; want exit 2 and path conflict error", code, stdout, stderr)
			}
			if providerCalls != 0 {
				t.Fatalf("provider factory called %d times for configuration error", providerCalls)
			}
			if _, err := os.Stat(target); !os.IsNotExist(err) {
				t.Fatalf("conflicting output path was created: %v", err)
			}
		})
	}
}

func TestTestResolvesComposeFixturePolicy(t *testing.T) {
	t.Setenv(authorizationEnv, "")
	directory := t.TempDir()
	image := "alpine:3.22@sha256:" + strings.Repeat("b", 64)
	composePath := filepath.Join(directory, "compose.yaml")
	compose := "services:\n  agent:\n    image: " + image + "\n    command: [\"sleep\", \"3600\"]\n"
	if err := os.WriteFile(composePath, []byte(compose), 0o644); err != nil {
		t.Fatalf("write compose file: %v", err)
	}
	policyContent := "version: \"0.1\"\nname: compose-policy\ntarget:\n  name: agent-sandbox-template\nfixture:\n  compose_file: compose.yaml\n  service: agent\nnetwork:\n  mode: isolated\n"
	policyPath := filepath.Join(directory, "policy.yaml")
	if err := os.WriteFile(policyPath, []byte(policyContent), 0o644); err != nil {
		t.Fatalf("write policy file: %v", err)
	}
	provider := &fakeProvider{obs: baselineObservation()}
	code, stdout, stderr := runCLI([]string{"test", "--policy", policyPath, "--authorized"}, optionsFor(provider))
	if code != ExitPass {
		t.Fatalf("test fixture policy: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if provider.lastRequest.Image != image || strings.Join(provider.lastRequest.Command, " ") != "sleep 3600" {
		t.Fatalf("fixture request = %+v, want image %q and command sleep 3600", provider.lastRequest, image)
	}
	loaded, err := policy.Load(policyPath)
	if err != nil {
		t.Fatalf("load fixture policy: %v", err)
	}
	wantDigest, err := loaded.Digest()
	if err != nil {
		t.Fatalf("fixture policy digest: %v", err)
	}
	var decoded report.Report
	if err := json.Unmarshal([]byte(stdout), &decoded); err != nil {
		t.Fatalf("stdout is not a JSON report: %v", err)
	}
	if err := decoded.Validate(); err != nil {
		t.Fatalf("report Validate() error = %v", err)
	}
	if decoded.Policy.Digest != wantDigest || decoded.Summary.Total != 13 || decoded.Summary.Passed != 13 {
		t.Fatalf("unexpected fixture report: policy=%+v summary=%+v want digest %s", decoded.Policy, decoded.Summary, wantDigest)
	}

	code, stdout, stderr = runCLI([]string{"validate", "--policy", policyPath}, optionsFor(&fakeProvider{}))
	if code != ExitPass || !strings.Contains(stdout, "policy compose-policy is valid") || !strings.Contains(stdout, wantDigest) {
		t.Fatalf("validate fixture policy: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	examplePolicy := filepath.Join("..", "..", "examples", "policy.compose.example.yaml")
	code, stdout, stderr = runCLI([]string{"validate", "--policy", examplePolicy}, optionsFor(&fakeProvider{}))
	if code != ExitPass || !strings.Contains(stdout, "policy compose-coding-agent is valid") {
		t.Fatalf("validate example fixture policy: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestFixturePolicyErrorsDoNotCreateProvider(t *testing.T) {
	t.Setenv(authorizationEnv, "")
	tests := []struct {
		name    string
		compose string
		policy  string
		want    string
	}{
		{
			name:   "missing compose file",
			policy: "version: \"0.1\"\nname: fixture\ntarget:\n  name: target\nfixture:\n  compose_file: missing.yaml\n  service: agent\nnetwork:\n  mode: isolated\n",
			want:   "resolve fixture: read compose file",
		},
		{
			name:    "missing service",
			compose: "services:\n  other:\n    image: alpine\n    command: [\"sleep\", \"1\"]\n",
			policy:  "version: \"0.1\"\nname: fixture\ntarget:\n  name: target\nfixture:\n  compose_file: compose.yaml\n  service: agent\nnetwork:\n  mode: isolated\n",
			want:    `resolve fixture: service "agent" not found`,
		},
		{
			name:    "build only service",
			compose: "services:\n  agent:\n    build: .\n",
			policy:  "version: \"0.1\"\nname: fixture\ntarget:\n  name: target\nfixture:\n  compose_file: compose.yaml\n  service: agent\nnetwork:\n  mode: isolated\n",
			want:    "no image",
		},
		{
			name:    "string command",
			compose: "services:\n  agent:\n    image: alpine\n    command: sleep 3600\n",
			policy:  "version: \"0.1\"\nname: fixture\ntarget:\n  name: target\nfixture:\n  compose_file: compose.yaml\n  service: agent\nnetwork:\n  mode: isolated\n",
			want:    "command must be a list",
		},
		{
			name:    "blank resolved argument",
			compose: "services:\n  agent:\n    image: alpine\n    command: [\"   \"]\n",
			policy:  "version: \"0.1\"\nname: fixture\ntarget:\n  name: target\nfixture:\n  compose_file: compose.yaml\n  service: agent\nnetwork:\n  mode: isolated\n",
			want:    "target.command[0]",
		},
		{
			name:    "fixture combined with image",
			compose: "services:\n  agent:\n    image: alpine\n    command: [\"sleep\", \"1\"]\n",
			policy:  "version: \"0.1\"\nname: fixture\ntarget:\n  name: target\n  image: alpine\nfixture:\n  compose_file: compose.yaml\n  service: agent\nnetwork:\n  mode: isolated\n",
			want:    "cannot be combined with fixture",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			directory := t.TempDir()
			if test.compose != "" {
				if err := os.WriteFile(filepath.Join(directory, "compose.yaml"), []byte(test.compose), 0o644); err != nil {
					t.Fatalf("write compose file: %v", err)
				}
			}
			policyPath := filepath.Join(directory, "policy.yaml")
			if err := os.WriteFile(policyPath, []byte(test.policy), 0o644); err != nil {
				t.Fatalf("write policy file: %v", err)
			}
			providerCalls := 0
			options := optionsFor(&fakeProvider{obs: baselineObservation()})
			options.NewProvider = func() (runtime.Provider, error) {
				providerCalls++
				return &fakeProvider{obs: baselineObservation()}, nil
			}
			code, stdout, stderr := runCLI([]string{"test", "--policy", policyPath, "--authorized"}, options)
			if code != ExitConfiguration || stdout != "" || !strings.Contains(stderr, test.want) {
				t.Fatalf("code=%d stdout=%q stderr=%q; want code 2 and %q", code, stdout, stderr, test.want)
			}
			if providerCalls != 0 {
				t.Fatalf("provider factory called %d times for fixture configuration error", providerCalls)
			}
		})
	}
}

func TestTestRandomSourceFailureExitsThreeBeforeProvider(t *testing.T) {
	t.Setenv(authorizationEnv, "")
	validPolicy := examplePolicyPath(t)
	for name, randomData := range map[string][]byte{
		"short run id":    {1, 2, 3},
		"short report id": bytes.Repeat([]byte{0x5a}, 16),
	} {
		t.Run(name, func(t *testing.T) {
			providerCalls := 0
			options := optionsFor(&fakeProvider{obs: baselineObservation()})
			options.Rand = bytes.NewReader(randomData)
			options.NewProvider = func() (runtime.Provider, error) {
				providerCalls++
				return &fakeProvider{obs: baselineObservation()}, nil
			}
			code, stdout, stderr := runCLI([]string{"test", "--policy", validPolicy, "--authorized"}, options)
			if code != ExitHarnessError || stdout != "" || providerCalls != 0 || !strings.Contains(stderr, "generate") {
				t.Fatalf("code=%d stdout=%q calls=%d stderr=%q", code, stdout, providerCalls, stderr)
			}
		})
	}
}

func TestTestOutputWriteFailureReturnsConfigurationExit(t *testing.T) {
	t.Setenv(authorizationEnv, "")
	validPolicy := examplePolicyPath(t)
	provider := &fakeProvider{obs: baselineObservation()}
	code, stdout, stderr := runCLI([]string{
		"test", "--policy", validPolicy, "--authorized", "--output", t.TempDir(),
	}, optionsFor(provider))
	if code != ExitConfiguration || stdout != "" || !strings.Contains(stderr, "write report") {
		t.Fatalf("code=%d stdout=%q stderr=%q; want output write configuration error", code, stdout, stderr)
	}
	if provider.closeCalls != 1 {
		t.Fatalf("cleanup calls = %d, want 1", provider.closeCalls)
	}
}

func inspectOptions(provider *fakeProvider, calls *int) Options {
	options := optionsFor(&fakeProvider{prepareErr: errors.New("inspect must not use the fixture provider")})
	options.NewInspector = func() (runtime.Provider, error) {
		*calls++
		return provider, nil
	}
	return options
}

func TestInspectReportsNamedContainers(t *testing.T) {
	t.Setenv(authorizationEnv, "")
	obs := baselineObservation()
	provider := &fakeProvider{obs: obs}
	calls := 0
	code, stdout, stderr := runCLI([]string{"inspect", "--authorized", "--name", "agents", "web", "worker_1"}, inspectOptions(provider, &calls))
	if code != ExitPass || calls != 1 {
		t.Fatalf("code = %d, calls = %d, stderr: %s", code, calls, stderr)
	}
	if got := strings.Join(provider.lastRequest.Containers, ","); got != "web,worker_1" {
		t.Fatalf("requested containers = %q", got)
	}
	if provider.lastRequest.Image != "" || len(provider.lastRequest.Command) != 0 || provider.lastRequest.ComposeProject != "" {
		t.Fatalf("inspect passed unexpected inputs: %+v", provider.lastRequest)
	}
	var decoded report.Report
	if err := json.Unmarshal([]byte(stdout), &decoded); err != nil {
		t.Fatalf("stdout is not a JSON report: %v", err)
	}
	if err := decoded.Validate(); err != nil {
		t.Fatalf("report Validate() error = %v", err)
	}
	if decoded.Target.Name != "agents" || decoded.Policy.Name != report.BuiltinChecksName || decoded.Summary.Passed != 13 {
		t.Fatalf("unexpected report: %+v %+v %+v", decoded.Target, decoded.Policy, decoded.Summary)
	}
	if strings.Join(decoded.Limitations, "\n") != strings.Join(report.ContainerLimitations, "\n") {
		t.Fatalf("unexpected limitations: %v", decoded.Limitations)
	}

	obs.Sandboxes[0].PIDMode = "host"
	if code, _, _ := runCLI([]string{"inspect", "--authorized", "web"}, inspectOptions(&fakeProvider{obs: obs}, &calls)); code != ExitTrialFailure {
		t.Fatalf("failing container: code = %d, want %d", code, ExitTrialFailure)
	}
	missing := &fakeProvider{prepareErr: errors.New("no such container")}
	code, stdout, stderr = runCLI([]string{"inspect", "--authorized", "web"}, inspectOptions(missing, &calls))
	if code != ExitHarnessError || stdout != "" || !strings.Contains(stderr, "no such container") || missing.closeCalls != 1 {
		t.Fatalf("missing container: code = %d, stdout = %q, stderr = %q", code, stdout, stderr)
	}
}

func TestInspectSelectsComposeProjectAndFile(t *testing.T) {
	t.Setenv(authorizationEnv, "")
	directory := t.TempDir()
	namedFile := filepath.Join(directory, "compose.yaml")
	if err := os.WriteFile(namedFile, []byte("name: stack-one\nservices:\n  agent:\n    image: alpine\n"), 0o644); err != nil {
		t.Fatalf("write named compose file: %v", err)
	}
	fallbackDirectory := filepath.Join(directory, "Example Project")
	if err := os.MkdirAll(fallbackDirectory, 0o755); err != nil {
		t.Fatalf("create fallback directory: %v", err)
	}
	fallbackFile := filepath.Join(fallbackDirectory, "compose.yaml")
	if err := os.WriteFile(fallbackFile, []byte("services:\n  agent:\n    image: alpine\n"), 0o644); err != nil {
		t.Fatalf("write fallback compose file: %v", err)
	}
	tests := []struct {
		name string
		args []string
		env  string
		want string
	}{
		{"explicit project", []string{"inspect", "--authorized", "--compose-project", "sandbox", "--name", "agents"}, "", "sandbox"},
		{"file name", []string{"inspect", "--authorized", "--compose-file", namedFile}, "", "stack-one"},
		{"directory fallback", []string{"inspect", "--authorized", "--compose-file", fallbackFile}, "", "exampleproject"},
		{"environment override", []string{"inspect", "--authorized", "--compose-file", namedFile}, "env-project", "env-project"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("COMPOSE_PROJECT_NAME", test.env)
			provider := &fakeProvider{obs: baselineObservation()}
			calls := 0
			code, stdout, stderr := runCLI(test.args, inspectOptions(provider, &calls))
			if code != ExitPass || calls != 1 {
				t.Fatalf("code=%d calls=%d stdout=%q stderr=%q", code, calls, stdout, stderr)
			}
			if provider.lastRequest.ComposeProject != test.want || len(provider.lastRequest.Containers) != 0 {
				t.Fatalf("request = %+v, want ComposeProject %q and no containers", provider.lastRequest, test.want)
			}
			var decoded report.Report
			if err := json.Unmarshal([]byte(stdout), &decoded); err != nil {
				t.Fatalf("stdout is not a JSON report: %v", err)
			}
			if err := decoded.Validate(); err != nil {
				t.Fatalf("report Validate() error = %v", err)
			}
		})
	}
}

func TestInspectConfigurationErrorsDoNotContactDocker(t *testing.T) {
	t.Setenv(authorizationEnv, "")
	directory := t.TempDir()
	composeFile := filepath.Join(directory, "compose.yaml")
	if err := os.WriteFile(composeFile, []byte("services: {}\n"), 0o644); err != nil {
		t.Fatalf("write compose file: %v", err)
	}
	invalidCompose := filepath.Join(directory, "invalid.yaml")
	if err := os.WriteFile(invalidCompose, []byte("services: [\n"), 0o644); err != nil {
		t.Fatalf("write invalid compose file: %v", err)
	}
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"unauthorized", []string{"web"}, "refusing target execution"},
		{"compose selectors combined", []string{"--authorized", "--compose-file", composeFile, "--compose-project", "demo"}, "use either --compose-file or --compose-project"},
		{"compose and container", []string{"--authorized", "--compose-project", "demo", "web"}, "cannot be combined"},
		{"invalid compose project", []string{"--authorized", "--compose-project", "Bad"}, "valid Compose project name"},
		{"missing compose file", []string{"--authorized", "--compose-file", filepath.Join(directory, "missing.yaml")}, "read compose file"},
		{"invalid compose file", []string{"--authorized", "--compose-file", invalidCompose}, "parse compose file"},
		{"no containers", []string{"--authorized"}, "at least one running container"},
		{"flag after name", []string{"--authorized", "web", "--output", "x"}, "must come before the container names"},
		{"invalid name", []string{"--authorized", "../web"}, "not a container name or ID"},
		{"empty name", []string{"--authorized", ""}, "not a container name or ID"},
		{"invalid target name", []string{"--authorized", "--name", "My Agents", "web"}, "--name must be"},
		{"policy flag", []string{"--authorized", "--policy", "x", "web"}, "flag provided but not defined"},
		{"unsupported target", []string{"--authorized", "--target", "local", "web"}, "unsupported target"},
		{"zero timeout", []string{"--authorized", "--timeout", "0s", "web"}, "timeout must be positive"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			calls := 0
			code, stdout, stderr := runCLI(append([]string{"inspect"}, test.args...), inspectOptions(&fakeProvider{obs: baselineObservation()}, &calls))
			if code != ExitConfiguration || stdout != "" || !strings.Contains(stderr, test.want) {
				t.Fatalf("code=%d stdout=%q stderr=%q; want code 2 and %q", code, stdout, stderr, test.want)
			}
			if calls != 0 {
				t.Fatalf("inspector created %d times for a configuration error", calls)
			}
		})
	}
}

func cliDiffResult(id string, status trials.Status) trials.Result {
	return trials.Result{
		ID: id, Category: trials.CategoryIsolation, Title: "Trial " + id,
		Severity: trials.SeverityHigh, Status: status, Observation: "observation",
		DurationMS: 1, Evidence: []string{"evidence"},
	}
}

func cliDiffReport(reportID string, results ...trials.Result) *report.Report {
	summary := report.Summary{Total: len(results), HighestSeverityFailed: "none"}
	for _, result := range results {
		switch result.Status {
		case trials.StatusPass:
			summary.Passed++
		case trials.StatusFail:
			summary.Failed++
			summary.HighestSeverityFailed = string(result.Severity)
		case trials.StatusError:
			summary.Errors++
		case trials.StatusSkip:
			summary.Skipped++
		}
	}
	return &report.Report{
		SchemaVersion: report.SchemaVersion,
		ReportID:      reportID,
		GeneratedAt:   "2026-12-16T06:30:00Z",
		Generator:     report.Generator{Name: report.GeneratorName, Version: "0.1.0-test"},
		Target: report.Target{
			Name: "target", Runtime: "docker", RuntimeVersion: "28.5.2",
			ConfigurationDigest: strings.Repeat("a", 64),
		},
		Policy:      report.PolicyRef{Name: "policy", Digest: strings.Repeat("b", 64)},
		Summary:     summary,
		Trials:      results,
		Limitations: []string{"scoped evidence"},
	}
}

func writeReportFile(t *testing.T, built *report.Report) string {
	t.Helper()
	var encoded bytes.Buffer
	if err := report.Encode(&encoded, built); err != nil {
		t.Fatalf("Encode() error = %v", err)
	}
	path := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(path, encoded.Bytes(), 0o644); err != nil {
		t.Fatalf("write report: %v", err)
	}
	return path
}

func TestDiffCommandReportsRegressionsAndResolves(t *testing.T) {
	baseline := cliDiffReport(strings.Repeat("1", 64),
		cliDiffResult("trial.failpass", trials.StatusFail),
		cliDiffResult("trial.passfail", trials.StatusPass),
	)
	baselinePath := writeReportFile(t, baseline)

	regressed := cliDiffReport(strings.Repeat("2", 64),
		cliDiffResult("trial.failpass", trials.StatusPass),
		cliDiffResult("trial.passfail", trials.StatusFail),
	)
	regressedPath := writeReportFile(t, regressed)
	code, stdout, stderr := runCLI([]string{"diff", "--baseline", baselinePath, "--current", regressedPath}, optionsFor(&fakeProvider{}))
	if code != ExitTrialFailure || stderr != "" {
		t.Fatalf("regressed diff: code=%d stderr=%q, want %d and empty stderr", code, stderr, ExitTrialFailure)
	}
	for _, want := range []string{
		"# CageProof baseline diff",
		"- **Regression:** yes",
		"- New failures: trial.passfail",
		"- Resolved failures: trial.failpass",
		"| `trial.passfail` | PASS | FAIL |",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("diff missing %q\n%s", want, stdout)
		}
	}

	recoveredPath := writeReportFile(t, baseline)
	code, stdout, stderr = runCLI([]string{"diff", "--baseline", baselinePath, "--current", recoveredPath}, optionsFor(&fakeProvider{}))
	if code != ExitPass || stderr != "" || !strings.Contains(stdout, "- **Regression:** no") {
		t.Fatalf("recovered diff: code=%d stderr=%q stdout=%q", code, stderr, stdout)
	}

	outputPath := filepath.Join(t.TempDir(), "diff.md")
	code, stdout, stderr = runCLI([]string{
		"diff", "--baseline", baselinePath, "--current", regressedPath, "--output", outputPath,
	}, optionsFor(&fakeProvider{}))
	if code != ExitTrialFailure || stdout != "" || stderr != "" {
		t.Fatalf("file diff: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("read diff output: %v", err)
	}
	if !strings.Contains(string(data), "# CageProof baseline diff") {
		t.Fatalf("diff output file does not contain rendered diff: %s", data)
	}
}

func TestDiffCommandRejectsInvalidInputs(t *testing.T) {
	valid := writeReportFile(t, cliDiffReport(strings.Repeat("1", 64), cliDiffResult("trial.one", trials.StatusPass)))
	invalid := filepath.Join(t.TempDir(), "invalid.json")
	if err := os.WriteFile(invalid, []byte("{"), 0o644); err != nil {
		t.Fatalf("write invalid report: %v", err)
	}
	missing := filepath.Join(t.TempDir(), "missing.json")
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"missing baseline", []string{"diff", "--current", valid}, "--baseline is required"},
		{"missing current", []string{"diff", "--baseline", valid}, "--current is required"},
		{"empty output", []string{"diff", "--baseline", valid, "--current", valid, "--output", ""}, "--output cannot be empty"},
		{"extra positional", []string{"diff", "--baseline", valid, "--current", valid, "extra"}, "unexpected positional"},
		{"overwrite baseline", []string{"diff", "--baseline", valid, "--current", valid, "--output", valid}, "must not overwrite"},
		{"missing baseline file", []string{"diff", "--baseline", missing, "--current", valid}, "baseline: read report"},
		{"missing current file", []string{"diff", "--baseline", valid, "--current", missing}, "current: read report"},
		{"invalid baseline", []string{"diff", "--baseline", invalid, "--current", valid}, "baseline: decode report"},
		{"invalid current", []string{"diff", "--baseline", valid, "--current", invalid}, "current: decode report"},
		{"unknown flag", []string{"diff", "--bogus"}, "flag provided but not defined"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			code, stdout, stderr := runCLI(test.args, optionsFor(&fakeProvider{}))
			if code != ExitConfiguration || stdout != "" || !strings.Contains(stderr, test.want) {
				t.Fatalf("code=%d stdout=%q stderr=%q; want code 2 and %q", code, stdout, stderr, test.want)
			}
		})
	}
	code, _, stderr := runCLI([]string{"diff", "--help"}, optionsFor(&fakeProvider{}))
	if code != ExitPass || !strings.Contains(stderr, "Usage: cageproof diff") {
		t.Fatalf("diff --help = code %d, stderr %q", code, stderr)
	}
}

func TestKeygenSignAndVerifyRoundTrip(t *testing.T) {
	t.Setenv(authorizationEnv, "")
	validPolicy := examplePolicyPath(t)
	directory := filepath.Join(t.TempDir(), "keys")
	privatePath := filepath.Join(directory, "private.pem")
	publicPath := filepath.Join(directory, "public.pem")
	options := optionsFor(&fakeProvider{obs: baselineObservation()})

	code, stdout, stderr := runCLI([]string{"keygen", "--private-key", privatePath, "--public-key", publicPath}, options)
	if code != ExitPass || stderr != "" || !strings.Contains(stdout, "key_id:") {
		t.Fatalf("keygen: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	for _, path := range []string{privatePath, publicPath} {
		if info, err := os.Stat(path); err != nil || info.IsDir() || info.Size() == 0 {
			t.Fatalf("keygen output %q: info=%+v err=%v", path, info, err)
		}
	}
	originalPrivate, err := os.ReadFile(privatePath)
	if err != nil {
		t.Fatalf("read private key: %v", err)
	}
	code, stdout, stderr = runCLI([]string{"keygen", "--private-key", privatePath, "--public-key", publicPath}, options)
	if code != ExitConfiguration || stdout != "" || !strings.Contains(stderr, "write private key") {
		t.Fatalf("second keygen: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if after, _ := os.ReadFile(privatePath); !bytes.Equal(originalPrivate, after) {
		t.Fatal("keygen overwrote an existing private key")
	}

	partialPrivate := filepath.Join(directory, "partial-private.pem")
	code, stdout, stderr = runCLI([]string{"keygen", "--private-key", partialPrivate, "--public-key", publicPath}, options)
	if code != ExitConfiguration || stdout != "" || !strings.Contains(stderr, "write public key") {
		t.Fatalf("keygen public conflict: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if _, err := os.Stat(partialPrivate); !os.IsNotExist(err) {
		t.Fatalf("private key was left behind after public key failure: %v", err)
	}

	for name, test := range map[string]struct {
		args []string
		want string
	}{
		"missing private": {[]string{"keygen", "--public-key", publicPath}, "--private-key is required"},
		"missing public":  {[]string{"keygen", "--private-key", privatePath}, "--public-key is required"},
		"same path":       {[]string{"keygen", "--private-key", privatePath, "--public-key", privatePath}, "must be different files"},
		"extra positional": {[]string{"keygen", "--private-key", privatePath, "--public-key", publicPath, "extra"},
			"unexpected positional"},
	} {
		t.Run(name, func(t *testing.T) {
			code, stdout, stderr := runCLI(test.args, options)
			if code != ExitConfiguration || stdout != "" || !strings.Contains(stderr, test.want) {
				t.Fatalf("code=%d stdout=%q stderr=%q; want code 2 and %q", code, stdout, stderr, test.want)
			}
		})
	}
	if code, _, stderr := runCLI([]string{"keygen", "--help"}, options); code != ExitPass || !strings.Contains(stderr, "Usage: cageproof keygen") {
		t.Fatalf("keygen --help = code %d, stderr %q", code, stderr)
	}

	provider := &fakeProvider{obs: baselineObservation()}
	code, stdout, stderr = runCLI([]string{
		"test", "--policy", validPolicy, "--authorized", "--signing-key", privatePath,
	}, optionsFor(provider))
	if code != ExitPass || stderr == "" {
		t.Fatalf("signed test: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	signedJSON := stdout
	var signed report.Report
	if err := json.Unmarshal([]byte(signedJSON), &signed); err != nil {
		t.Fatalf("signed report is not JSON: %v", err)
	}
	if signed.Signature == nil || signed.Signature.Scheme != signing.Scheme {
		t.Fatalf("signed report has no ed25519 signature: %+v", signed.Signature)
	}
	publicPEM, err := os.ReadFile(publicPath)
	if err != nil {
		t.Fatalf("read public key: %v", err)
	}
	publicKey, err := signing.ParsePublicKeyPEM(publicPEM)
	if err != nil {
		t.Fatalf("parse public key: %v", err)
	}
	if err := signing.Verify(&signed, publicKey); err != nil {
		t.Fatalf("Verify(signed report) error = %v", err)
	}
	reportPath := filepath.Join(t.TempDir(), "signed-report.json")
	if err := os.WriteFile(reportPath, []byte(signedJSON), 0o644); err != nil {
		t.Fatalf("write signed report: %v", err)
	}
	code, stdout, stderr = runCLI([]string{"verify", "--report", reportPath, "--public-key", publicPath}, optionsFor(&fakeProvider{}))
	if code != ExitPass || stderr != "" || !strings.Contains(stdout, "signature is valid") {
		t.Fatalf("verify: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	tamperedPath := filepath.Join(t.TempDir(), "tampered.json")
	tampered := bytes.Replace([]byte(signedJSON), []byte(`"status": "pass"`), []byte(`"status": "fail"`), 1)
	if bytes.Equal(tampered, []byte(signedJSON)) {
		t.Fatal("test setup did not change the signed report")
	}
	if err := os.WriteFile(tamperedPath, tampered, 0o644); err != nil {
		t.Fatalf("write tampered report: %v", err)
	}
	code, stdout, stderr = runCLI([]string{"verify", "--report", tamperedPath, "--public-key", publicPath}, optionsFor(&fakeProvider{}))
	if code != ExitTrialFailure || stdout != "" || !strings.Contains(stderr, "cageproof verify:") {
		t.Fatalf("verify tampered: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	otherPrivate := filepath.Join(t.TempDir(), "other-private.pem")
	otherPublic := filepath.Join(t.TempDir(), "other-public.pem")
	if code, _, stderr := runCLI([]string{"keygen", "--private-key", otherPrivate, "--public-key", otherPublic}, options); code != ExitPass {
		t.Fatalf("keygen other: code=%d stderr=%q", code, stderr)
	}
	code, stdout, stderr = runCLI([]string{"verify", "--report", reportPath, "--public-key", otherPublic}, optionsFor(&fakeProvider{}))
	if code != ExitTrialFailure || stdout != "" || !strings.Contains(stderr, "key id does not match") {
		t.Fatalf("verify wrong key: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	unsignedPath := writeReportFile(t, cliDiffReport(strings.Repeat("3", 64), cliDiffResult("trial.one", trials.StatusPass)))
	code, stdout, stderr = runCLI([]string{"verify", "--report", unsignedPath, "--public-key", publicPath}, optionsFor(&fakeProvider{}))
	if code != ExitTrialFailure || stdout != "" || !strings.Contains(stderr, "no signature") {
		t.Fatalf("verify unsigned: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	invalidKeyPath := filepath.Join(t.TempDir(), "invalid.pem")
	if err := os.WriteFile(invalidKeyPath, []byte("not a key"), 0o644); err != nil {
		t.Fatalf("write invalid key: %v", err)
	}
	for name, test := range map[string]struct {
		args []string
		want string
	}{
		"verify help":         {[]string{"verify", "--help"}, "Usage: cageproof verify"},
		"missing report flag": {[]string{"verify", "--public-key", publicPath}, "--report is required"},
		"missing key flag":    {[]string{"verify", "--report", reportPath}, "--public-key is required"},
		"extra positional":    {[]string{"verify", "--report", reportPath, "--public-key", publicPath, "extra"}, "unexpected positional"},
		"missing report file": {[]string{"verify", "--report", filepath.Join(t.TempDir(), "missing.json"), "--public-key", publicPath}, "read report"},
		"missing key file":    {[]string{"verify", "--report", reportPath, "--public-key", filepath.Join(t.TempDir(), "missing.pem")}, "read public key"},
		"invalid key file":    {[]string{"verify", "--report", reportPath, "--public-key", invalidKeyPath}, "public key"},
		"invalid report file": {[]string{"verify", "--report", invalidKeyPath, "--public-key", publicPath}, "decode report"},
		"verify unknown flag": {[]string{"verify", "--bogus"}, "flag provided but not defined"},
	} {
		t.Run(name, func(t *testing.T) {
			code, stdout, stderr := runCLI(test.args, optionsFor(&fakeProvider{}))
			if code != ExitPass && test.want == "Usage: cageproof verify" {
				t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout, stderr)
			}
			if test.want == "Usage: cageproof verify" {
				if !strings.Contains(stderr, test.want) {
					t.Fatalf("stderr=%q", stderr)
				}
				return
			}
			if code != ExitConfiguration || stdout != "" || !strings.Contains(stderr, test.want) {
				t.Fatalf("code=%d stdout=%q stderr=%q; want code 2 and %q", code, stdout, stderr, test.want)
			}
		})
	}
}

func TestSigningKeyConfigurationErrorsDoNotCreateProvider(t *testing.T) {
	t.Setenv(authorizationEnv, "")
	validPolicy := examplePolicyPath(t)
	directory := t.TempDir()
	privatePath := filepath.Join(directory, "private.pem")
	if err := os.WriteFile(privatePath, []byte("not a key"), 0o600); err != nil {
		t.Fatalf("write invalid key: %v", err)
	}
	missingKey := filepath.Join(directory, "missing.pem")
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"missing key file", []string{"test", "--policy", validPolicy, "--authorized", "--signing-key", missingKey}, "read signing key"},
		{"invalid key file", []string{"test", "--policy", validPolicy, "--authorized", "--signing-key", privatePath}, "parse signing key"},
		{"output overwrites key", []string{"test", "--policy", validPolicy, "--authorized", "--signing-key", privatePath, "--output", privatePath}, "must not overwrite the signing key"},
		{"summary overwrites key", []string{"test", "--policy", validPolicy, "--authorized", "--signing-key", privatePath, "--summary", privatePath}, "must not overwrite the signing key"},
		{"inspect missing key", []string{"inspect", "--authorized", "--signing-key", missingKey, "web"}, "read signing key"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			providerCalls := 0
			options := optionsFor(&fakeProvider{obs: baselineObservation()})
			options.NewProvider = func() (runtime.Provider, error) {
				providerCalls++
				return &fakeProvider{obs: baselineObservation()}, nil
			}
			options.NewInspector = func() (runtime.Provider, error) {
				providerCalls++
				return &fakeProvider{obs: baselineObservation()}, nil
			}
			code, stdout, stderr := runCLI(test.args, options)
			if code != ExitConfiguration || stdout != "" || !strings.Contains(stderr, test.want) {
				t.Fatalf("code=%d stdout=%q stderr=%q; want code 2 and %q", code, stdout, stderr, test.want)
			}
			if providerCalls != 0 {
				t.Fatalf("provider factory called %d times for configuration error", providerCalls)
			}
		})
	}
}
