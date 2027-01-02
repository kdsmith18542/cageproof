package runner

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/kdsmith18542/cageproof/internal/policy"
	"github.com/kdsmith18542/cageproof/internal/report"
	"github.com/kdsmith18542/cageproof/internal/runtime"
)

type fakeProvider struct {
	obs              runtime.Observation
	prepareErr       error
	closeErr         error
	prepareCalls     int
	closeCalls       int
	lastRequest      runtime.Request
	closeHadDeadline bool
	closeContextErr  error
}

func (f *fakeProvider) Prepare(_ context.Context, req runtime.Request) (runtime.Observation, error) {
	f.prepareCalls++
	f.lastRequest = req
	if f.prepareErr != nil {
		return runtime.Observation{}, f.prepareErr
	}
	return f.obs, nil
}

func (f *fakeProvider) Close(ctx context.Context) error {
	f.closeCalls++
	_, f.closeHadDeadline = ctx.Deadline()
	f.closeContextErr = ctx.Err()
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

func examplePolicy(t *testing.T) *policy.Policy {
	t.Helper()
	loaded, err := policy.Load("../../examples/policy.example.yaml")
	if err != nil {
		t.Fatalf("load example policy: %v", err)
	}
	return loaded
}

func validConfig(t *testing.T, provider runtime.Provider) Config {
	t.Helper()
	return Config{
		Policy:           examplePolicy(t),
		Provider:         provider,
		GeneratorVersion: "0.1.0-test",
		RunID:            "0123456789abcdef",
		ReportID:         strings.Repeat("c", 64),
		Now:              time.Date(2026, 12, 16, 6, 30, 0, 0, time.UTC),
	}
}

func TestRunBuildsReportAndAlwaysCloses(t *testing.T) {
	provider := &fakeProvider{obs: baselineObservation()}
	cfg := validConfig(t, provider)
	built, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if provider.prepareCalls != 1 || provider.closeCalls != 1 {
		t.Fatalf("calls prepare=%d close=%d, want 1 and 1", provider.prepareCalls, provider.closeCalls)
	}
	if !provider.closeHadDeadline || provider.closeContextErr != nil {
		t.Fatalf("cleanup context deadline=%t err=%v, want live bounded context", provider.closeHadDeadline, provider.closeContextErr)
	}
	if provider.lastRequest.RunID != cfg.RunID || provider.lastRequest.Image != cfg.Policy.Target.Image ||
		provider.lastRequest.TargetName != cfg.Policy.Target.Name || provider.lastRequest.PolicyName != cfg.Policy.Name ||
		provider.lastRequest.SandboxCount != runtime.DefaultSandboxCount {
		t.Fatalf("unexpected prepare request: %+v", provider.lastRequest)
	}
	if err := built.Validate(); err != nil {
		t.Fatalf("report Validate() error = %v", err)
	}
	if built.Summary.Total != 13 || built.Summary.Passed != 13 || built.Summary.Errors != 0 {
		t.Fatalf("unexpected summary: %+v", built.Summary)
	}
	if built.Target.ConfigurationDigest == "" || len(built.Target.ConfigurationDigest) != 64 {
		t.Fatalf("configuration digest = %q", built.Target.ConfigurationDigest)
	}
	if report.ExitCode(built) != 0 {
		t.Fatalf("ExitCode = %d, want 0", report.ExitCode(built))
	}
}

func TestRunUsesResolvedFixtureTarget(t *testing.T) {
	loaded := examplePolicy(t)
	fixture := *loaded
	fixture.Target.Image = ""
	fixture.Target.Command = nil
	fixture.Fixture = &policy.Fixture{ComposeFile: "compose.yaml", Service: "agent"}
	fixtureDigest, err := fixture.Digest()
	if err != nil {
		t.Fatalf("fixture Digest() error = %v", err)
	}
	provider := &fakeProvider{obs: baselineObservation()}
	cfg := Config{
		Policy: &fixture, Provider: provider,
		GeneratorVersion: "0.1.0-test", RunID: "0123456789abcdef",
		ReportID:      strings.Repeat("c", 64),
		Now:           time.Date(2026, 12, 16, 6, 30, 0, 0, time.UTC),
		ResolvedImage: "alpine:3.22", ResolvedCommand: []string{"sleep", "900"},
	}
	built, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if provider.lastRequest.Image != "alpine:3.22" || strings.Join(provider.lastRequest.Command, " ") != "sleep 900" {
		t.Fatalf("unexpected fixture request: %+v", provider.lastRequest)
	}
	if built.Policy.Digest != fixtureDigest || built.Summary.Total != 13 || built.Summary.Passed != 13 {
		t.Fatalf("unexpected report policy/summary: %+v %+v", built.Policy, built.Summary)
	}
	if provider.closeCalls != 1 {
		t.Fatalf("close calls = %d, want 1", provider.closeCalls)
	}
}

func TestRunCleansUpAfterPrepareFailure(t *testing.T) {
	sentinel := errors.New("prepare failed")
	provider := &fakeProvider{prepareErr: sentinel}
	built, err := Run(context.Background(), validConfig(t, provider))
	if err == nil {
		t.Fatal("Run() succeeded after prepare failure")
	}
	if built != nil {
		t.Fatalf("Run() returned non-nil report after prepare failure: %+v", built)
	}
	if !errors.Is(err, sentinel) || !strings.Contains(err.Error(), "prepare target") {
		t.Fatalf("error = %v, want wrapped prepare failure", err)
	}
	if provider.prepareCalls != 1 || provider.closeCalls != 1 {
		t.Fatalf("calls prepare=%d close=%d, want 1 and 1", provider.prepareCalls, provider.closeCalls)
	}
	if !provider.closeHadDeadline || provider.closeContextErr != nil {
		t.Fatalf("cleanup did not use a live bounded context: %+v", provider)
	}
}

func TestRunJoinsPrepareAndCloseErrors(t *testing.T) {
	prepareErr := errors.New("prepare failed")
	closeErr := errors.New("close failed")
	provider := &fakeProvider{prepareErr: prepareErr, closeErr: closeErr}
	_, err := Run(context.Background(), validConfig(t, provider))
	if !errors.Is(err, prepareErr) || !errors.Is(err, closeErr) {
		t.Fatalf("Run() error = %v, want both prepare and close errors", err)
	}
	if provider.closeCalls != 1 {
		t.Fatalf("close calls = %d, want 1", provider.closeCalls)
	}
}

func TestRunReportsCleanupFailureAsHarnessError(t *testing.T) {
	closeErr := errors.New("cleanup failed")
	provider := &fakeProvider{obs: baselineObservation(), closeErr: closeErr}
	built, err := Run(context.Background(), validConfig(t, provider))
	if built != nil {
		t.Fatalf("Run() returned a report despite cleanup failure: %+v", built)
	}
	if !errors.Is(err, closeErr) || !strings.Contains(err.Error(), "cleanup target") {
		t.Fatalf("Run() error = %v, want wrapped cleanup failure", err)
	}
	if provider.prepareCalls != 1 || provider.closeCalls != 1 {
		t.Fatalf("calls prepare=%d close=%d, want 1 and 1", provider.prepareCalls, provider.closeCalls)
	}
}

func TestRunRejectsIncompleteObservationAndStillCloses(t *testing.T) {
	obs := baselineObservation()
	obs.Sandboxes = nil
	provider := &fakeProvider{obs: obs}
	built, err := Run(context.Background(), validConfig(t, provider))
	if err == nil || built != nil {
		t.Fatalf("Run() = (%+v, %v), want nil report and observation error", built, err)
	}
	if provider.prepareCalls != 1 || provider.closeCalls != 1 {
		t.Fatalf("calls prepare=%d close=%d, want 1 and 1", provider.prepareCalls, provider.closeCalls)
	}
}

func TestRunCancelledContextBecomesTrialErrorsNotFailure(t *testing.T) {
	provider := &fakeProvider{obs: baselineObservation()}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	built, err := Run(ctx, validConfig(t, provider))
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if built.Summary.Errors != 13 || built.Summary.Failed != 0 || built.Summary.Passed != 0 {
		t.Fatalf("unexpected summary after cancellation: %+v", built.Summary)
	}
	if report.ExitCode(built) != 3 {
		t.Fatalf("ExitCode = %d, want 3", report.ExitCode(built))
	}
	if provider.closeCalls != 1 || !provider.closeHadDeadline || provider.closeContextErr != nil {
		t.Fatalf("cleanup context should be independent and bounded: %+v", provider)
	}
}

func TestRunValidatesConfigurationBeforePreparing(t *testing.T) {
	tests := map[string]func(*Config){
		"nil policy": func(c *Config) { c.Policy = nil },
		"invalid policy": func(c *Config) {
			bad := *c.Policy
			bad.Network.Mode = "host"
			c.Policy = &bad
		},
		"nil provider":      func(c *Config) { c.Provider = nil },
		"short run id":      func(c *Config) { c.RunID = "abc" },
		"non-hex run id":    func(c *Config) { c.RunID = strings.Repeat("z", 16) },
		"invalid report id": func(c *Config) { c.ReportID = "bad" },
		"empty generator":   func(c *Config) { c.GeneratorVersion = "" },
		"override without fixture": func(c *Config) {
			c.ResolvedImage = "alpine:3.22"
			c.ResolvedCommand = []string{"sleep", "1"}
		},
		"fixture without resolved target": func(c *Config) {
			fixture := *c.Policy
			fixture.Target.Image = ""
			fixture.Target.Command = nil
			fixture.Fixture = &policy.Fixture{ComposeFile: "compose.yaml", Service: "agent"}
			c.Policy = &fixture
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			provider := &fakeProvider{obs: baselineObservation()}
			cfg := validConfig(t, provider)
			mutate(&cfg)
			if built, err := Run(context.Background(), cfg); err == nil || built != nil {
				t.Fatalf("Run() = (%+v, %v), want validation error", built, err)
			}
			if provider.prepareCalls != 0 || provider.closeCalls != 0 {
				t.Fatalf("provider was called during validation: prepare=%d close=%d", provider.prepareCalls, provider.closeCalls)
			}
		})
	}
}

func TestNewRunID(t *testing.T) {
	input := make([]byte, 16)
	for i := range input {
		input[i] = byte(i)
	}
	id, err := NewRunID(bytes.NewReader(input))
	if err != nil {
		t.Fatalf("NewRunID() error = %v", err)
	}
	if want := hex.EncodeToString(input); id != want {
		t.Fatalf("NewRunID() = %q, want %q", id, want)
	}
	if _, err := NewRunID(bytes.NewReader([]byte{1, 2})); err == nil {
		t.Fatal("NewRunID(short reader) succeeded")
	}
	if id, err := NewRunID(nil); err != nil || !runIDPattern.MatchString(id) {
		t.Fatalf("NewRunID(nil) = %q, %v", id, err)
	}
}

func TestInspectAcceptsComposeProject(t *testing.T) {
	provider := &fakeProvider{obs: baselineObservation()}
	cfg := Config{
		Provider: provider, TargetName: "agents", ComposeProject: "sandbox",
		GeneratorVersion: "0.1.0-test", ReportID: strings.Repeat("c", 64),
	}
	built, err := Inspect(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Inspect() error = %v", err)
	}
	if provider.lastRequest.ComposeProject != "sandbox" || len(provider.lastRequest.Containers) != 0 {
		t.Fatalf("unexpected inspect request: %+v", provider.lastRequest)
	}
	if built.Target.Name != "agents" || provider.closeCalls != 1 {
		t.Fatalf("unexpected report/close: %+v close=%d", built.Target, provider.closeCalls)
	}
}

func TestInspectValidatesConfigurationBeforePreparing(t *testing.T) {
	valid := func(provider runtime.Provider) Config {
		return Config{
			Provider: provider, TargetName: "agents", Containers: []string{"web"},
			GeneratorVersion: "0.1.0-test", ReportID: strings.Repeat("c", 64),
		}
	}
	provider := &fakeProvider{obs: baselineObservation()}
	if built, err := Inspect(context.Background(), valid(provider)); err != nil || built.Target.Name != "agents" || provider.closeCalls != 1 {
		t.Fatalf("Inspect() = (%+v, %v), close calls = %d", built, err, provider.closeCalls)
	}
	for name, mutate := range map[string]func(*Config){
		"policy":            func(c *Config) { c.Policy = examplePolicy(t) },
		"no containers":     func(c *Config) { c.Containers = nil },
		"no target name":    func(c *Config) { c.TargetName = "" },
		"invalid report id": func(c *Config) { c.ReportID = "bad" },
		"both selectors":    func(c *Config) { c.Containers = []string{"web"}; c.ComposeProject = "sandbox" },
	} {
		t.Run(name, func(t *testing.T) {
			provider := &fakeProvider{obs: baselineObservation()}
			cfg := valid(provider)
			mutate(&cfg)
			if built, err := Inspect(context.Background(), cfg); err == nil || built != nil || provider.prepareCalls != 0 {
				t.Fatalf("Inspect() = (%+v, %v), prepare calls = %d; want a validation error", built, err, provider.prepareCalls)
			}
		})
	}
}
