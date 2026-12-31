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

// Run always closes the provider after Prepare is attempted, using a fresh
// bounded context so cancellation of the test itself cannot skip cleanup.
func Run(ctx context.Context, cfg Config) (*report.Report, error) {
	if cfg.Policy == nil {
		return nil, errors.New("run: policy is required")
	}
	if err := cfg.Policy.Validate(); err != nil {
		return nil, fmt.Errorf("run: %w", err)
	}
	if cfg.Provider == nil {
		return nil, errors.New("run: target provider is required")
	}
	if !runIDPattern.MatchString(cfg.RunID) {
		return nil, errors.New("run: run_id must be 16-64 lowercase hexadecimal characters")
	}
	if !reportIDPattern.MatchString(cfg.ReportID) {
		return nil, errors.New("run: report_id must be 64 lowercase hexadecimal characters")
	}
	if cfg.GeneratorVersion == "" {
		return nil, errors.New("run: generator version is required")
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
	policyDigest, err := cfg.Policy.Digest()
	if err != nil {
		return nil, fmt.Errorf("run: %w", err)
	}

	cleanup := func() error {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), cfg.CleanupTimeout)
		defer cancel()
		if err := cfg.Provider.Close(cleanupCtx); err != nil {
			return fmt.Errorf("cleanup target: %w", err)
		}
		return nil
	}

	request := runtime.Request{
		RunID:        cfg.RunID,
		PolicyName:   cfg.Policy.Name,
		TargetName:   cfg.Policy.Target.Name,
		Image:        cfg.Policy.Target.Image,
		Command:      append([]string(nil), cfg.Policy.Target.Command...),
		SandboxCount: runtime.DefaultSandboxCount,
	}
	obs, err := cfg.Provider.Prepare(ctx, request)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("prepare target: %w", err), cleanup())
	}
	configurationDigest, err := runtime.ComputeConfigurationDigest(obs)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("normalize target observation: %w", err), cleanup())
	}
	obs.ConfigurationDigest = configurationDigest

	results := trials.Run(ctx, cfg.Suite, obs)
	if err := cleanup(); err != nil {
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
