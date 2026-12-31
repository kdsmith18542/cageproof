// Package cli implements the CageProof command-line interface with explicit
// exit codes and testable dependencies.
package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/kdsmith18542/cageproof/internal/policy"
	"github.com/kdsmith18542/cageproof/internal/report"
	"github.com/kdsmith18542/cageproof/internal/runner"
	"github.com/kdsmith18542/cageproof/internal/runtime"
	dockerruntime "github.com/kdsmith18542/cageproof/internal/runtime/docker"
)

const (
	ExitPass          = 0
	ExitTrialFailure  = 1
	ExitConfiguration = 2
	ExitHarnessError  = 3

	authorizationEnv = "CAGEPROOF_AUTHORIZED"
)

// Options injects process-level dependencies for deterministic tests.
type Options struct {
	Version     string
	Now         func() time.Time
	Rand        io.Reader
	NewProvider func() (runtime.Provider, error)
}

// Run executes one CLI command and returns its process exit code.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer, options Options) int {
	if options.Version == "" {
		options.Version = "0.1.0-dev"
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	if options.Rand == nil {
		options.Rand = rand.Reader
	}
	if options.NewProvider == nil {
		options.NewProvider = func() (runtime.Provider, error) { return dockerruntime.New() }
	}
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}

	if len(args) == 0 {
		printUsage(stdout)
		return ExitConfiguration
	}
	switch args[0] {
	case "help", "-h", "--help":
		printUsage(stdout)
		return ExitPass
	case "version", "--version":
		if len(args) > 1 {
			fmt.Fprintln(stderr, "cageproof: version takes no arguments")
			return ExitConfiguration
		}
		fmt.Fprintf(stdout, "cageproof %s\n", options.Version)
		return ExitPass
	case "validate":
		return runValidate(args[1:], stdout, stderr)
	case "test":
		return runTest(ctx, args[1:], stdout, stderr, options)
	default:
		fmt.Fprintf(stderr, "cageproof: unknown command %q\n\n", args[0])
		printUsage(stderr)
		return ExitConfiguration
	}
}

func printUsage(writer io.Writer) {
	fmt.Fprint(writer, `CageProof — deterministic containment regression tests for agent sandboxes

Usage:
  cageproof test --policy <file> [--target docker] --authorized [--output <file>]
  cageproof validate --policy <file>
  cageproof version
  cageproof help

Commands:
  test       Prepare an isolated fixture, run the containment suite, and emit a
             containment-report 0.1.0 JSON document (stdout unless --output is set).
  validate   Strictly validate a policy YAML file and print its SHA-256 digest.
  version    Print the CageProof version.

Authorization:
  Docker target execution requires explicit confirmation that you own or are
  authorized to test the target. Pass --authorized or set CAGEPROOF_AUTHORIZED=1.
  CageProof refuses to create a provider without that confirmation.

Exit codes:
  0  Completed with no failed or errored trials (passes and skips only)
  1  One or more containment trials failed
  2  Invalid command, flags, policy, missing authorization, or output error
  3  Harness, runtime, cleanup, or trial error (not a containment failure)

Run "cageproof test --help" or "cageproof validate --help" for command flags.
`)
}

func runValidate(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("validate", flag.ContinueOnError)
	flags.SetOutput(stderr)
	policyPath := flags.String("policy", "", "path to the policy YAML file")
	flags.Usage = func() {
		fmt.Fprintln(stderr, "Usage: cageproof validate --policy <file>")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitPass
		}
		return ExitConfiguration
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "cageproof validate: unexpected positional arguments")
		return ExitConfiguration
	}
	if strings.TrimSpace(*policyPath) == "" {
		fmt.Fprintln(stderr, "cageproof validate: --policy is required")
		return ExitConfiguration
	}
	loaded, err := policy.Load(*policyPath)
	if err != nil {
		fmt.Fprintf(stderr, "cageproof validate: %v\n", err)
		return ExitConfiguration
	}
	digest, err := loaded.Digest()
	if err != nil {
		fmt.Fprintf(stderr, "cageproof validate: %v\n", err)
		return ExitConfiguration
	}
	fmt.Fprintf(stdout, "policy %s is valid\ndigest: %s\n", loaded.Name, digest)
	return ExitPass
}

func runTest(ctx context.Context, args []string, stdout, stderr io.Writer, options Options) int {
	flags := flag.NewFlagSet("test", flag.ContinueOnError)
	flags.SetOutput(stderr)
	policyPath := flags.String("policy", "", "path to the policy YAML file")
	target := flags.String("target", "docker", "target runtime adapter (supported: docker)")
	authorized := flags.Bool("authorized", false, "confirm you own or are explicitly authorized to test the target")
	outputPath := flags.String("output", "-", "report JSON path, or - for stdout")
	summaryPath := flags.String("summary", "", "optional path for the Markdown summary")
	timeout := flags.Duration("timeout", 2*time.Minute, "bounded timeout for preparation and trials")
	flags.Usage = func() {
		fmt.Fprintln(stderr, "Usage: cageproof test --policy <file> [--target docker] --authorized [--output <file>] [--summary <file>] [--timeout 2m]")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitPass
		}
		return ExitConfiguration
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "cageproof test: unexpected positional arguments")
		return ExitConfiguration
	}
	if strings.TrimSpace(*policyPath) == "" {
		fmt.Fprintln(stderr, "cageproof test: --policy is required")
		return ExitConfiguration
	}
	if *target != "docker" {
		fmt.Fprintf(stderr, "cageproof test: unsupported target %q (supported: docker)\n", *target)
		return ExitConfiguration
	}
	if *timeout <= 0 {
		fmt.Fprintln(stderr, "cageproof test: --timeout must be positive")
		return ExitConfiguration
	}
	if *outputPath == "" {
		fmt.Fprintln(stderr, "cageproof test: --output cannot be empty")
		return ExitConfiguration
	}
	if *summaryPath == "-" {
		fmt.Fprintln(stderr, "cageproof test: --summary must be a file path, not stdout")
		return ExitConfiguration
	}

	loaded, err := policy.Load(*policyPath)
	if err != nil {
		fmt.Fprintf(stderr, "cageproof test: %v\n", err)
		return ExitConfiguration
	}
	if !*authorized && os.Getenv(authorizationEnv) != "1" {
		fmt.Fprintf(stderr, "cageproof test: refusing target execution without authorization confirmation.\nPass --authorized or set %s=1 only if you own or are explicitly authorized to test this environment.\n", authorizationEnv)
		return ExitConfiguration
	}

	runID, err := runner.NewRunID(options.Rand)
	if err != nil {
		fmt.Fprintf(stderr, "cageproof test: %v\n", err)
		return ExitHarnessError
	}
	reportID, err := report.NewReportID(options.Rand)
	if err != nil {
		fmt.Fprintf(stderr, "cageproof test: %v\n", err)
		return ExitHarnessError
	}
	provider, err := options.NewProvider()
	if err != nil {
		fmt.Fprintf(stderr, "cageproof test: initialize target: %v\n", err)
		return ExitHarnessError
	}
	if provider == nil {
		fmt.Fprintln(stderr, "cageproof test: initialize target: provider is nil")
		return ExitHarnessError
	}

	runCtx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	built, err := runner.Run(runCtx, runner.Config{
		Policy:           loaded,
		Provider:         provider,
		GeneratorVersion: options.Version,
		RunID:            runID,
		ReportID:         reportID,
		Now:              options.Now(),
	})
	if err != nil {
		fmt.Fprintf(stderr, "cageproof test: %v\n", err)
		return ExitHarnessError
	}

	var encoded bytes.Buffer
	if err := report.Encode(&encoded, built); err != nil {
		fmt.Fprintf(stderr, "cageproof test: %v\n", err)
		return ExitHarnessError
	}
	reportDestination := *outputPath
	if *outputPath == "-" {
		if _, err := stdout.Write(encoded.Bytes()); err != nil {
			fmt.Fprintf(stderr, "cageproof test: write report to stdout: %v\n", err)
			return ExitConfiguration
		}
		reportDestination = "stdout"
	} else if err := writeFile(*outputPath, encoded.Bytes()); err != nil {
		fmt.Fprintf(stderr, "cageproof test: write report: %v\n", err)
		return ExitConfiguration
	}
	if *summaryPath != "" {
		if err := writeFile(*summaryPath, []byte(report.Markdown(built))); err != nil {
			fmt.Fprintf(stderr, "cageproof test: write summary: %v\n", err)
			return ExitConfiguration
		}
	}

	fmt.Fprintf(stderr, "CageProof: %d passed, %d failed, %d errors, %d skipped. Report: %s\n",
		built.Summary.Passed, built.Summary.Failed, built.Summary.Errors, built.Summary.Skipped, reportDestination)
	return report.ExitCode(built)
}

func writeFile(path string, data []byte) error {
	directory := filepath.Dir(path)
	if directory != "." {
		if err := os.MkdirAll(directory, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, data, 0o644)
}
