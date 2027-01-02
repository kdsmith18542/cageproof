// Package runner orchestrates target preparation, trial execution, guaranteed
// cleanup, and report construction.
package runner

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/kdsmith18542/cageproof/internal/policy"
	"github.com/kdsmith18542/cageproof/internal/report"
	"github.com/kdsmith18542/cageproof/internal/runtime"
	"github.com/kdsmith18542/cageproof/internal/trials"
)

const DefaultCleanupTimeout = 30 * time.Second

var (
	runIDPattern    = regexp.MustCompile(`^[a-f0-9]{16,64}$`)
	reportIDPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

type Config struct {
	Policy           *policy.Policy
	Provider         runtime.Provider
	Suite            []trials.Trial
	GeneratorVersion string
	RunID            string
	ReportID         string
	Now              time.Time
	CleanupTimeout   time.Duration

	// ResolvedImage and ResolvedCommand carry the Compose fixture target
	// resolved by the CLI for policies with Fixture set.
	ResolvedImage   string
	ResolvedCommand []string

	// TargetName, Containers and ComposeProject are used by Inspect only.
	TargetName     string
	Containers     []string
	ComposeProject string
}

// NewRunID returns 16 random bytes as lowercase hex for unique fixture names.
func NewRunID(reader io.Reader) (string, error) {
	if reader == nil {
		reader = rand.Reader
	}
	var id [16]byte
	if _, err := io.ReadFull(reader, id[:]); err != nil {
		return "", fmt.Errorf("generate run id: %w", err)
	}
	return hex.EncodeToString(id[:]), nil
}

// Run provisions the policy's fixture, applies the suite, and builds a report.
// It always closes the provider after Prepare is attempted.
func Run(ctx context.Context, cfg Config) (*report.Report, error) {
	if cfg.Policy == nil {
		return nil, errors.New("run: policy is required")
	}
	if err := cfg.Policy.Validate(); err != nil {
		return nil, fmt.Errorf("run: %w", err)
	}
	if !runIDPattern.MatchString(cfg.RunID) {
		return nil, errors.New("run: run_id must be 16-64 lowercase hexadecimal characters")
	}
	if err := cfg.complete(); err != nil {
		return nil, err
	}
	policyDigest, err := cfg.Policy.Digest()
	if err != nil {
		return nil, fmt.Errorf("run: %w", err)
	}
	target := cfg.Policy.Target
	if cfg.Policy.Fixture != nil {
		target.Image = cfg.ResolvedImage
		target.Command = append([]string(nil), cfg.ResolvedCommand...)
		if err := target.Validate(); err != nil {
			return nil, fmt.Errorf("run: resolved fixture target: %w", err)
		}
	} else if cfg.ResolvedImage != "" || len(cfg.ResolvedCommand) > 0 {
		return nil, errors.New("run: resolved target override requires a fixture policy")
	}
	obs, results, err := observe(ctx, cfg, runtime.Request{
		RunID:        cfg.RunID,
		PolicyName:   cfg.Policy.Name,
		TargetName:   target.Name,
		Image:        target.Image,
		Command:      append([]string(nil), target.Command...),
		SandboxCount: runtime.DefaultSandboxCount,
	})
	if err != nil {
		return nil, err
	}
	built, err := report.Build(report.BuildInput{
		Policy:           cfg.Policy,
		PolicyDigest:     policyDigest,
		Observation:      obs,
		Results:          results,
		GeneratorVersion: cfg.GeneratorVersion,
		ReportID:         cfg.ReportID,
		GeneratedAt:      cfg.Now,
	})
	if err != nil {
		return nil, fmt.Errorf("run: %w", err)
	}
	return built, nil
}

// Inspect applies the suite to the existing containers named in cfg.Containers
// and builds a report. Policy and RunID do not apply.
func Inspect(ctx context.Context, cfg Config) (*report.Report, error) {
	if cfg.Policy != nil {
		return nil, errors.New("inspect: a policy does not apply to existing containers")
	}
	if len(cfg.Containers) == 0 && strings.TrimSpace(cfg.ComposeProject) == "" {
		return nil, errors.New("inspect: at least one container or Compose project is required")
	}
	if len(cfg.Containers) > 0 && strings.TrimSpace(cfg.ComposeProject) != "" {
		return nil, errors.New("inspect: containers and Compose project are mutually exclusive")
	}
	if cfg.TargetName == "" {
		return nil, errors.New("inspect: target name is required")
	}
	if err := cfg.complete(); err != nil {
		return nil, err
	}
	obs, results, err := observe(ctx, cfg, runtime.Request{
		TargetName:     cfg.TargetName,
		Containers:     append([]string(nil), cfg.Containers...),
		ComposeProject: strings.TrimSpace(cfg.ComposeProject),
	})
	if err != nil {
		return nil, err
	}
	built, err := report.BuildContainers(report.BuildInput{
		Observation:      obs,
		Results:          results,
		GeneratorVersion: cfg.GeneratorVersion,
		ReportID:         cfg.ReportID,
		GeneratedAt:      cfg.Now,
	}, cfg.TargetName, cfg.Suite)
	if err != nil {
		return nil, fmt.Errorf("inspect: %w", err)
	}
	return built, nil
}

// complete validates the settings Run and Inspect share and fills in defaults.
func (cfg *Config) complete() error {
	if cfg.Provider == nil {
		return errors.New("run: target provider is required")
	}
	if !reportIDPattern.MatchString(cfg.ReportID) {
		return errors.New("run: report_id must be 64 lowercase hexadecimal characters")
	}
	if cfg.GeneratorVersion == "" {
		return errors.New("run: generator version is required")
	}
	if cfg.Now.IsZero() {
		cfg.Now = time.Now()
	}
	if cfg.Suite == nil {
		cfg.Suite = trials.DefaultSuite()
	}
	if cfg.CleanupTimeout <= 0 {
		cfg.CleanupTimeout = DefaultCleanupTimeout
	}
	return nil
}

// observe prepares the target, runs the suite, and always closes the provider,
// using a fresh bounded context so cancellation of the test itself cannot skip
// cleanup.
func observe(ctx context.Context, cfg Config, request runtime.Request) (runtime.Observation, []trials.Result, error) {
	cleanup := func() error {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), cfg.CleanupTimeout)
		defer cancel()
		if err := cfg.Provider.Close(cleanupCtx); err != nil {
			return fmt.Errorf("cleanup target: %w", err)
		}
		return nil
	}
	obs, err := cfg.Provider.Prepare(ctx, request)
	if err != nil {
		return obs, nil, errors.Join(fmt.Errorf("prepare target: %w", err), cleanup())
	}
	configurationDigest, err := runtime.ComputeConfigurationDigest(obs)
	if err != nil {
		return obs, nil, errors.Join(fmt.Errorf("normalize target observation: %w", err), cleanup())
	}
	obs.ConfigurationDigest = configurationDigest
	results := trials.Run(ctx, cfg.Suite, obs)
	if err := cleanup(); err != nil {
		return obs, nil, err
	}
	return obs, results, nil
}
