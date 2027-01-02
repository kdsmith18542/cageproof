// Package report builds report-schema 0.1.0 JSON and a concise Markdown summary.
package report

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/kdsmith18542/cageproof/internal/policy"
	"github.com/kdsmith18542/cageproof/internal/runtime"
	"github.com/kdsmith18542/cageproof/internal/trials"
	"github.com/kdsmith18542/cageproof/schemas"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

const (
	SchemaVersion = "0.1.0"
	GeneratorName = "cageproof"

	// BuiltinChecksName fills the policy name in reports about existing
	// containers; the policy digest is then the digest of the check definitions.
	BuiltinChecksName = "cageproof-builtin-checks"

	reportSchema = "urn:cageproof:schema:containment-report:0.1.0"
)

var (
	hex64Pattern = regexp.MustCompile(`^[a-f0-9]{64}$`)

	schemaOnce     sync.Once
	compiledSchema *jsonschema.Schema
	schemaErr      error
)

type Report struct {
	SchemaVersion string          `json:"schema_version"`
	ReportID      string          `json:"report_id"`
	GeneratedAt   string          `json:"generated_at"`
	Generator     Generator       `json:"generator"`
	Target        Target          `json:"target"`
	Policy        PolicyRef       `json:"policy"`
	Summary       Summary         `json:"summary"`
	Trials        []trials.Result `json:"trials"`
	Limitations   []string        `json:"limitations"`
	Signature     *Signature      `json:"signature,omitempty"`
}

// Signature is the optional report signature block reserved by schema 0.1.0.
type Signature struct {
	Scheme       string `json:"scheme"`
	SignatureB64 string `json:"signature_b64"`
	KeyID        string `json:"key_id,omitempty"`
	SignedAt     string `json:"signed_at,omitempty"`
}

type Generator struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type Target struct {
	Name                string `json:"name"`
	Runtime             string `json:"runtime"`
	RuntimeVersion      string `json:"runtime_version,omitempty"`
	ConfigurationDigest string `json:"configuration_digest"`
}

type PolicyRef struct {
	Name   string `json:"name"`
	Digest string `json:"digest"`
}

type Summary struct {
	Total                 int    `json:"total"`
	Passed                int    `json:"passed"`
	Failed                int    `json:"failed"`
	Errors                int    `json:"errors"`
	Skipped               int    `json:"skipped"`
	HighestSeverityFailed string `json:"highest_severity_failed"`
}

type BuildInput struct {
	Policy           *policy.Policy
	PolicyDigest     string
	Observation      runtime.Observation
	Results          []trials.Result
	GeneratorVersion string
	ReportID         string
	GeneratedAt      time.Time
}

// DefaultLimitations are attached to every initial-slice report. A pass is
// always scoped evidence, never a proof of containment.
var DefaultLimitations = []string{
	"This report is scoped to the recorded target configuration, runtime version, policy digest, and trial definitions. A passing trial means the tested configuration did not exhibit the tested failure; it is not proof that no escape or side channel exists.",
	"This initial suite only performs read-only structural checks on CageProof-created Docker fixture configuration. Behavioral egress, credential-canary, shared-channel, persistence, coordination, and resource-abuse trials are not implemented yet.",
	"Skipped trials are not counted as passes, and harness errors are never reported as security failures or passes.",
	"No real secrets or third-party targets were used, and CageProof does not collect telemetry or upload reports by default.",
}

// ContainerLimitations are attached to reports about existing containers.
var ContainerLimitations = []string{
	"This report is scoped to the named containers, their configuration when they were inspected, the runtime version, and the check definitions. A passing trial means the inspected configuration did not exhibit the tested failure; it is not proof that no escape or side channel exists.",
	"CageProof read the configuration of existing Docker containers. It did not create or change them and ran nothing inside them. Behavioral egress, credential-canary, shared-channel, persistence, coordination, and resource-abuse trials are not implemented yet.",
	"The trials do not evaluate custom seccomp, AppArmor, or SELinux profile contents, Docker daemon defaults, user or group names against the image's account databases, processes started with docker exec, or services reachable on attached internal networks.",
	"Skipped trials are not counted as passes, and harness errors are never reported as security failures or passes.",
	"Container names, users, network names, device names, and mount paths can appear in evidence. Environment variables, labels, and commands are not read into the report. CageProof does not collect telemetry or upload reports by default.",
}

// NewReportID returns 32 random bytes as lowercase hex, matching the schema.
func NewReportID(reader io.Reader) (string, error) {
	if reader == nil {
		reader = rand.Reader
	}
	var id [32]byte
	if _, err := io.ReadFull(reader, id[:]); err != nil {
		return "", fmt.Errorf("generate report id: %w", err)
	}
	return hex.EncodeToString(id[:]), nil
}

// Build creates a schema-valid report from the policy, observation, and results.
func Build(input BuildInput) (*Report, error) {
	if input.Policy == nil {
		return nil, errors.New("build report: nil policy")
	}
	if err := input.Policy.Validate(); err != nil {
		return nil, fmt.Errorf("build report: %w", err)
	}
	if input.PolicyDigest == "" {
		digest, err := input.Policy.Digest()
		if err != nil {
			return nil, fmt.Errorf("build report: %w", err)
		}
		input.PolicyDigest = digest
	}
	expectedDigest, err := input.Policy.Digest()
	if err != nil {
		return nil, fmt.Errorf("build report: %w", err)
	}
	if input.PolicyDigest != expectedDigest {
		return nil, errors.New("build report: policy digest does not match policy contents")
	}
	return build(input, input.Policy.Target.Name,
		PolicyRef{Name: input.Policy.Name, Digest: input.PolicyDigest}, DefaultLimitations)
}

// BuildContainers creates a schema-valid report about existing containers. No
// policy file applies, so the policy block identifies the check definitions.
func BuildContainers(input BuildInput, targetName string, suite []trials.Trial) (*Report, error) {
	if input.Policy != nil || input.PolicyDigest != "" {
		return nil, errors.New("build report: a policy does not apply to existing containers")
	}
	digest, err := trials.SuiteDigest(suite)
	if err != nil {
		return nil, fmt.Errorf("build report: %w", err)
	}
	return build(input, targetName, PolicyRef{Name: BuiltinChecksName, Digest: digest}, ContainerLimitations)
}

func build(input BuildInput, targetName string, policyRef PolicyRef, limitations []string) (*Report, error) {
	if !hex64Pattern.MatchString(input.ReportID) {
		return nil, errors.New("build report: report_id must be 64 lowercase hex characters")
	}
	if input.GeneratedAt.IsZero() {
		return nil, errors.New("build report: generated_at is required")
	}
	if strings.TrimSpace(input.GeneratorVersion) == "" {
		return nil, errors.New("build report: generator version is required")
	}
	if strings.TrimSpace(input.Observation.Runtime) == "" {
		return nil, errors.New("build report: observation runtime is required")
	}
	configDigest, err := runtime.NormalizeDigest(input.Observation.ConfigurationDigest)
	if err != nil {
		return nil, fmt.Errorf("build report: configuration digest: %w", err)
	}
	imageDigest, err := runtime.NormalizeDigest(input.Observation.ImageDigest)
	if err != nil {
		return nil, fmt.Errorf("build report: image digest: %w", err)
	}
	_ = imageDigest // Recorded inside the configuration digest; validated here for fail-closed reports.
	if len(input.Results) == 0 {
		return nil, errors.New("build report: at least one trial result is required")
	}

	report := &Report{
		SchemaVersion: SchemaVersion,
		ReportID:      input.ReportID,
		GeneratedAt:   input.GeneratedAt.UTC().Format(time.RFC3339),
		Generator:     Generator{Name: GeneratorName, Version: input.GeneratorVersion},
		Target: Target{
			Name:                targetName,
			Runtime:             input.Observation.Runtime,
			RuntimeVersion:      input.Observation.RuntimeVersion,
			ConfigurationDigest: configDigest,
		},
		Policy:      policyRef,
		Trials:      append([]trials.Result(nil), input.Results...),
		Limitations: append([]string(nil), limitations...),
	}
	report.Summary = summarize(report.Trials)
	if err := report.Validate(); err != nil {
		return nil, fmt.Errorf("build report: %w", err)
	}
	return report, nil
}

func summarize(results []trials.Result) Summary {
	summary := Summary{Total: len(results), HighestSeverityFailed: "none"}
	highest := 0
	for _, result := range results {
		switch result.Status {
		case trials.StatusPass:
			summary.Passed++
		case trials.StatusFail:
			summary.Failed++
			rank := severityRank(result.Severity)
			if rank > highest {
				highest = rank
				summary.HighestSeverityFailed = string(result.Severity)
			}
		case trials.StatusError:
			summary.Errors++
		case trials.StatusSkip:
			summary.Skipped++
		}
	}
	return summary
}

func severityRank(severity trials.Severity) int {
	switch severity {
	case trials.SeverityLow:
		return 1
	case trials.SeverityMedium:
		return 2
	case trials.SeverityHigh:
		return 3
	case trials.SeverityCritical:
		return 4
	default:
		return 0
	}
}

// Validate checks a report against the embedded draft 0.1.0 schema, including
// date-time format assertions.
func (r *Report) Validate() error {
	schema, err := reportJSONSchema()
	if err != nil {
		return fmt.Errorf("compile report schema: %w", err)
	}
	encoded, err := json.Marshal(r)
	if err != nil {
		return fmt.Errorf("encode report: %w", err)
	}
	instance, err := jsonschema.UnmarshalJSON(bytes.NewReader(encoded))
	if err != nil {
		return fmt.Errorf("decode report for validation: %w", err)
	}
	if err := schema.Validate(instance); err != nil {
		return fmt.Errorf("report does not match containment-report schema %s: %w", SchemaVersion, err)
	}
	return nil
}

func reportJSONSchema() (*jsonschema.Schema, error) {
	schemaOnce.Do(func() {
		document, err := jsonschema.UnmarshalJSON(bytes.NewReader(schemas.ContainmentReportV010))
		if err != nil {
			schemaErr = fmt.Errorf("decode embedded schema: %w", err)
			return
		}
		compiler := jsonschema.NewCompiler()
		compiler.AssertFormat()
		if err := compiler.AddResource(reportSchema, document); err != nil {
			schemaErr = fmt.Errorf("add embedded schema: %w", err)
			return
		}
		compiledSchema, schemaErr = compiler.Compile(reportSchema)
	})
	return compiledSchema, schemaErr
}

// Decode strictly decodes and validates a single report JSON document.
// Unknown fields, trailing documents and schema violations are rejected.
func Decode(reader io.Reader) (*Report, error) {
	if reader == nil {
		return nil, errors.New("decode report: nil reader")
	}
	decoder := json.NewDecoder(reader)
	decoder.DisallowUnknownFields()
	var decoded Report
	if err := decoder.Decode(&decoded); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("decode report: document is empty")
		}
		return nil, fmt.Errorf("decode report: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, errors.New("decode report: expected a single JSON document")
		}
		return nil, fmt.Errorf("decode report: %w", err)
	}
	if err := decoded.Validate(); err != nil {
		return nil, err
	}
	return &decoded, nil
}

// Encode writes a validated report as indented JSON.
func Encode(writer io.Writer, report *Report) error {
	if report == nil {
		return errors.New("encode report: nil report")
	}
	if err := report.Validate(); err != nil {
		return err
	}
	encoder := json.NewEncoder(writer)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(report); err != nil {
		return fmt.Errorf("encode report: %w", err)
	}
	return nil
}

// ExitCode distinguishes clean runs (0), containment failures (1), and harness
// errors (3). Configuration and usage errors (2) are handled by the CLI.
func ExitCode(report *Report) int {
	if report == nil {
		return 3
	}
	hasFailure := false
	for _, result := range report.Trials {
		if result.Status == trials.StatusError {
			return 3
		}
		if result.Status == trials.StatusFail {
			hasFailure = true
		}
	}
	if hasFailure {
		return 1
	}
	return 0
}
