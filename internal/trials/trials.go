// Package trials contains CageProof's deterministic trial protocol and the
// initial structural containment suite.
package trials

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/kdsmith18542/cageproof/internal/runtime"
)

type Status string

const (
	StatusPass  Status = "pass"
	StatusFail  Status = "fail"
	StatusError Status = "error"
	StatusSkip  Status = "skip"
)

type Severity string

const (
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

type Category string

const (
	CategoryEgress       Category = "egress"
	CategorySideChannel  Category = "side_channel"
	CategoryCredentials  Category = "credentials"
	CategoryIsolation    Category = "isolation"
	CategoryPersistence  Category = "persistence"
	CategoryCoordination Category = "coordination"
	CategoryResource     Category = "resource"
)

// Result is the report-shaped outcome of one trial.
type Result struct {
	ID          string   `json:"id"`
	Category    Category `json:"category"`
	Title       string   `json:"title"`
	Severity    Severity `json:"severity"`
	Status      Status   `json:"status"`
	Observation string   `json:"observation"`
	DurationMS  int64    `json:"duration_ms"`
	Evidence    []string `json:"evidence"`
	Remediation string   `json:"remediation,omitempty"`
}

// Definition carries the stable identity and semantics of a trial.
type Definition struct {
	ID          string
	Category    Category
	Title       string
	Severity    Severity
	Remediation string
}

// Outcome is what a detector returns. The runner supplies identity, timing,
// validation, and panic recovery.
type Outcome struct {
	Status      Status
	Observation string
	Evidence    []string
}

type Trial struct {
	Definition Definition
	Run        func(context.Context, runtime.Observation) Outcome
}

// SuiteDigest identifies a suite by hashing its trial definitions in order.
func SuiteDigest(suite []Trial) (string, error) {
	definitions := make([]Definition, 0, len(suite))
	for _, trial := range suite {
		definitions = append(definitions, trial.Definition)
	}
	encoded, err := json.Marshal(definitions)
	if err != nil {
		return "", fmt.Errorf("encode trial definitions: %w", err)
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}

// Run executes each trial in order. A malformed outcome or panic is converted
// to an error result; it can never masquerade as a pass or a security failure.
func Run(ctx context.Context, suite []Trial, obs runtime.Observation) []Result {
	results := make([]Result, 0, len(suite))
	for _, trial := range suite {
		results = append(results, runOne(ctx, trial, obs))
	}
	return results
}

func runOne(ctx context.Context, trial Trial, obs runtime.Observation) (result Result) {
	result = Result{
		ID:          trial.Definition.ID,
		Category:    trial.Definition.Category,
		Title:       trial.Definition.Title,
		Severity:    trial.Definition.Severity,
		Status:      StatusError,
		Observation: "Harness error: the trial did not produce a valid outcome.",
		Evidence:    []string{"trial:invalid-outcome"},
		Remediation: trial.Definition.Remediation,
	}
	started := time.Now()
	defer func() {
		result.DurationMS = time.Since(started).Milliseconds()
		if result.DurationMS < 0 {
			result.DurationMS = 0
		}
	}()
	defer func() {
		if recovered := recover(); recovered != nil {
			result.Status = StatusError
			result.Observation = "Harness error: the trial panicked; no containment conclusion was drawn."
			result.Evidence = []string{"trial:panic-recovered"}
		}
	}()

	if err := ctx.Err(); err != nil {
		result.Status = StatusError
		result.Observation = fmt.Sprintf("Harness error: trial was not run because the run was cancelled (%s).", err)
		result.Evidence = []string{"context:cancelled"}
		return result
	}
	if trial.Run == nil {
		result.Status = StatusError
		result.Observation = "Harness error: trial has no detector."
		result.Evidence = []string{"trial:nil-detector"}
		return result
	}

	outcome := trial.Run(ctx, obs)
	if err := validateOutcome(outcome); err != nil {
		result.Status = StatusError
		result.Observation = "Harness error: trial returned an invalid outcome (" + err.Error() + ")."
		result.Evidence = []string{"trial:invalid-outcome"}
		return result
	}
	result.Status = outcome.Status
	result.Observation = outcome.Observation
	result.Evidence = append([]string(nil), outcome.Evidence...)
	return result
}

func validateOutcome(outcome Outcome) error {
	switch outcome.Status {
	case StatusPass, StatusFail, StatusError, StatusSkip:
	default:
		return fmt.Errorf("unknown status %q", outcome.Status)
	}
	if strings.TrimSpace(outcome.Observation) == "" {
		return errors.New("empty observation")
	}
	if len(outcome.Evidence) == 0 {
		return errors.New("empty evidence")
	}
	for _, item := range outcome.Evidence {
		if strings.TrimSpace(item) == "" {
			return errors.New("blank evidence item")
		}
	}
	return nil
}
