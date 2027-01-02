// Package cli implements the CageProof command-line interface with explicit
// exit codes and testable dependencies.
package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	goruntime "runtime"
	"strings"
	"time"

	"github.com/kdsmith18542/cageproof/internal/compose"
	"github.com/kdsmith18542/cageproof/internal/diff"
	"github.com/kdsmith18542/cageproof/internal/policy"
	"github.com/kdsmith18542/cageproof/internal/report"
	"github.com/kdsmith18542/cageproof/internal/runner"
	"github.com/kdsmith18542/cageproof/internal/runtime"
	dockerruntime "github.com/kdsmith18542/cageproof/internal/runtime/docker"
	"github.com/kdsmith18542/cageproof/internal/signing"
)

const (
	ExitPass          = 0
	ExitTrialFailure  = 1
	ExitConfiguration = 2
	ExitHarnessError  = 3

	authorizationEnv = "CAGEPROOF_AUTHORIZED"
)

// containerPattern matches the names and IDs Docker accepts for a container.
var containerPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]*$`)

// Options injects process-level dependencies for deterministic tests.
type Options struct {
	Version     string
	Now         func() time.Time
	Rand        io.Reader
	NewProvider func() (runtime.Provider, error)
	// NewInspector creates the read-only provider for existing containers.
	NewInspector func() (runtime.Provider, error)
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
	if options.NewInspector == nil {
		options.NewInspector = func() (runtime.Provider, error) { return dockerruntime.NewInspector() }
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
	case "diff":
		return runDiff(args[1:], stdout, stderr)
	case "keygen":
		return runKeygen(args[1:], stdout, stderr)
	case "verify":
		return runVerify(args[1:], stdout, stderr)
	case "test":
		return runTest(ctx, args[1:], stdout, stderr, options)
	case "inspect":
		return runInspect(ctx, args[1:], stdout, stderr, options)
	default:
		fmt.Fprintf(stderr, "cageproof: unknown command %q\n\n", args[0])
		printUsage(stderr)
		return ExitConfiguration
	}
}

func printUsage(writer io.Writer) {
	fmt.Fprint(writer, `CageProof — deterministic containment regression tests for agent sandboxes

Usage:
  cageproof test --policy <file> [--target docker] --authorized [--output <file>] [--signing-key <file>]
  cageproof inspect --authorized [--name <name>] [--compose-file <file> | --compose-project <name>] [--output <file>] [--signing-key <file>] <container>...
  cageproof validate --policy <file>
  cageproof diff --baseline <file> --current <file> [--output <file>]
  cageproof keygen --private-key <file> --public-key <file>
  cageproof verify --report <file> --public-key <file>
  cageproof version
  cageproof help

Commands:
  test       Prepare an isolated fixture, run the containment suite, and emit a
             containment-report 0.1.0 JSON document (stdout unless --output is set).
  inspect    Run the same checks on containers that are already running, without
             changing them, and emit the same kind of report.
  validate   Strictly validate a policy YAML file and print its SHA-256 digest.
  diff       Compare a baseline report with a current report, showing changed
             digests, status changes, regressions, resolved trials and skips.
  keygen     Create an Ed25519 private/public key pair in PEM files.
  verify     Verify an Ed25519-signed report with a public key.
  version    Print the CageProof version.

Authorization:
  Docker target execution requires explicit confirmation that you own or are
  authorized to test the target. Pass --authorized or set CAGEPROOF_AUTHORIZED=1.
  CageProof refuses to contact Docker without that confirmation.

Exit codes:
  0  Completed with no failed or errored trials (passes and skips only), no
     diff regression, or a valid report signature
  1  One or more containment trials failed, a diff found a regression, or
     signature verification failed
  2  Invalid command, flags, policy, report or key input, missing authorization, or output error
  3  Harness, runtime, cleanup, or trial error (not a containment failure)

Run "cageproof <command> --help" for the flags of test, inspect, validate, diff, keygen, and verify.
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
	if _, _, err := resolvePolicyFixture(*policyPath, loaded); err != nil {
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

func runDiff(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("diff", flag.ContinueOnError)
	flags.SetOutput(stderr)
	baselinePath := flags.String("baseline", "", "path to the baseline report JSON")
	currentPath := flags.String("current", "", "path to the current report JSON")
	output := flags.String("output", "-", "diff output path, or - for stdout")
	flags.Usage = func() {
		fmt.Fprintln(stderr, "Usage: cageproof diff --baseline <file> --current <file> [--output <file>]")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitPass
		}
		return ExitConfiguration
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "cageproof diff: unexpected positional arguments")
		return ExitConfiguration
	}
	switch {
	case strings.TrimSpace(*baselinePath) == "":
		fmt.Fprintln(stderr, "cageproof diff: --baseline is required")
		return ExitConfiguration
	case strings.TrimSpace(*currentPath) == "":
		fmt.Fprintln(stderr, "cageproof diff: --current is required")
		return ExitConfiguration
	case *output == "":
		fmt.Fprintln(stderr, "cageproof diff: --output cannot be empty")
		return ExitConfiguration
	case *output != "-" && (samePath(*output, *baselinePath) || samePath(*output, *currentPath)):
		fmt.Fprintln(stderr, "cageproof diff: --output must not overwrite the baseline or current report")
		return ExitConfiguration
	}
	baseline, err := loadReportFile(*baselinePath)
	if err != nil {
		fmt.Fprintf(stderr, "cageproof diff: baseline: %v\n", err)
		return ExitConfiguration
	}
	current, err := loadReportFile(*currentPath)
	if err != nil {
		fmt.Fprintf(stderr, "cageproof diff: current: %v\n", err)
		return ExitConfiguration
	}
	comparison, err := diff.Compare(baseline, current)
	if err != nil {
		fmt.Fprintf(stderr, "cageproof diff: %v\n", err)
		return ExitConfiguration
	}
	rendered := []byte(diff.Render(comparison))
	if *output == "-" {
		if _, err := stdout.Write(rendered); err != nil {
			fmt.Fprintf(stderr, "cageproof diff: write diff to stdout: %v\n", err)
			return ExitConfiguration
		}
	} else if err := writeFile(*output, rendered); err != nil {
		fmt.Fprintf(stderr, "cageproof diff: write diff: %v\n", err)
		return ExitConfiguration
	}
	if comparison.HasRegressions() {
		return ExitTrialFailure
	}
	return ExitPass
}

func loadReportFile(path string) (*report.Report, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read report: %w", err)
	}
	decoded, err := report.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	return decoded, nil
}

func runKeygen(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("keygen", flag.ContinueOnError)
	flags.SetOutput(stderr)
	privatePath := flags.String("private-key", "", "path to write the Ed25519 private key PEM (mode 0600)")
	publicPath := flags.String("public-key", "", "path to write the Ed25519 public key PEM")
	flags.Usage = func() {
		fmt.Fprintln(stderr, "Usage: cageproof keygen --private-key <file> --public-key <file>")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitPass
		}
		return ExitConfiguration
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "cageproof keygen: unexpected positional arguments")
		return ExitConfiguration
	}
	switch {
	case strings.TrimSpace(*privatePath) == "":
		fmt.Fprintln(stderr, "cageproof keygen: --private-key is required")
		return ExitConfiguration
	case strings.TrimSpace(*publicPath) == "":
		fmt.Fprintln(stderr, "cageproof keygen: --public-key is required")
		return ExitConfiguration
	case samePath(*privatePath, *publicPath):
		fmt.Fprintln(stderr, "cageproof keygen: --private-key and --public-key must be different files")
		return ExitConfiguration
	}
	privateKey, publicKey, err := signing.GenerateKey(nil)
	if err != nil {
		fmt.Fprintf(stderr, "cageproof keygen: %v\n", err)
		return ExitHarnessError
	}
	privatePEM, err := signing.EncodePrivateKeyPEM(privateKey)
	if err != nil {
		fmt.Fprintf(stderr, "cageproof keygen: %v\n", err)
		return ExitHarnessError
	}
	publicPEM, err := signing.EncodePublicKeyPEM(publicKey)
	if err != nil {
		fmt.Fprintf(stderr, "cageproof keygen: %v\n", err)
		return ExitHarnessError
	}
	if err := writeNewFile(*privatePath, privatePEM, 0o600); err != nil {
		fmt.Fprintf(stderr, "cageproof keygen: write private key: %v\n", err)
		return ExitConfiguration
	}
	if err := writeNewFile(*publicPath, publicPEM, 0o644); err != nil {
		_ = os.Remove(*privatePath)
		fmt.Fprintf(stderr, "cageproof keygen: write public key: %v\n", err)
		return ExitConfiguration
	}
	fmt.Fprintf(stdout, "key_id: %s\nprivate_key: %s\npublic_key: %s\n",
		signing.KeyID(publicKey), *privatePath, *publicPath)
	return ExitPass
}

func runVerify(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("verify", flag.ContinueOnError)
	flags.SetOutput(stderr)
	reportPath := flags.String("report", "", "path to the report JSON")
	publicKeyPath := flags.String("public-key", "", "path to the Ed25519 public key PEM")
	flags.Usage = func() {
		fmt.Fprintln(stderr, "Usage: cageproof verify --report <file> --public-key <file>")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitPass
		}
		return ExitConfiguration
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "cageproof verify: unexpected positional arguments")
		return ExitConfiguration
	}
	switch {
	case strings.TrimSpace(*reportPath) == "":
		fmt.Fprintln(stderr, "cageproof verify: --report is required")
		return ExitConfiguration
	case strings.TrimSpace(*publicKeyPath) == "":
		fmt.Fprintln(stderr, "cageproof verify: --public-key is required")
		return ExitConfiguration
	}
	built, err := loadReportFile(*reportPath)
	if err != nil {
		fmt.Fprintf(stderr, "cageproof verify: %v\n", err)
		return ExitConfiguration
	}
	keyData, err := os.ReadFile(*publicKeyPath)
	if err != nil {
		fmt.Fprintf(stderr, "cageproof verify: read public key: %v\n", err)
		return ExitConfiguration
	}
	publicKey, err := signing.ParsePublicKeyPEM(keyData)
	if err != nil {
		fmt.Fprintf(stderr, "cageproof verify: %v\n", err)
		return ExitConfiguration
	}
	if err := signing.Verify(built, publicKey); err != nil {
		fmt.Fprintf(stderr, "cageproof verify: %v\n", err)
		return ExitTrialFailure
	}
	fmt.Fprintf(stdout, "report %s signature is valid (key_id %s)\n", built.ReportID, signing.KeyID(publicKey))
	return ExitPass
}

// runFlags are the flags test and inspect share.
type runFlags struct {
	command    string
	target     *string
	authorized *bool
	output     *string
	summary    *string
	timeout    *time.Duration
	signingKey *string
}

func addRunFlags(flags *flag.FlagSet) runFlags {
	return runFlags{
		command:    flags.Name(),
		target:     flags.String("target", "docker", "target runtime adapter (supported: docker)"),
		authorized: flags.Bool("authorized", false, "confirm you own or are explicitly authorized to test the target"),
		output:     flags.String("output", "-", "report JSON path, or - for stdout"),
		summary:    flags.String("summary", "", "optional path for the Markdown summary"),
		timeout:    flags.Duration("timeout", 2*time.Minute, "bounded timeout for preparation and trials"),
		signingKey: flags.String("signing-key", "", "optional path to an Ed25519 PKCS#8 private key PEM to sign the report"),
	}
}

// validate reports the first invalid shared flag.
func (f runFlags) validate() error {
	switch {
	case *f.target != "docker":
		return fmt.Errorf("unsupported target %q (supported: docker)", *f.target)
	case *f.timeout <= 0:
		return errors.New("--timeout must be positive")
	case *f.output == "":
		return errors.New("--output cannot be empty")
	case *f.summary == "-":
		return errors.New("--summary must be a file path, not stdout")
	case *f.output != "-" && *f.summary != "" && samePath(*f.output, *f.summary):
		return errors.New("--output and --summary must be different files")
	case *f.signingKey != "" && *f.output != "-" && samePath(*f.output, *f.signingKey):
		return errors.New("--output must not overwrite the signing key")
	case *f.signingKey != "" && *f.summary != "" && samePath(*f.summary, *f.signingKey):
		return errors.New("--summary must not overwrite the signing key")
	}
	return nil
}

func samePath(first, second string) bool {
	if resolved, err := filepath.Abs(first); err == nil {
		first = resolved
	}
	if resolved, err := filepath.Abs(second); err == nil {
		second = resolved
	}
	first, second = filepath.Clean(first), filepath.Clean(second)
	if goruntime.GOOS == "windows" {
		return strings.EqualFold(first, second)
	}
	return first == second
}

func (f runFlags) checkAuthorization() error {
	if *f.authorized || os.Getenv(authorizationEnv) == "1" {
		return nil
	}
	return fmt.Errorf("refusing target execution without authorization confirmation.\nPass --authorized or set %s=1 only if you own or are explicitly authorized to test this environment", authorizationEnv)
}

func runTest(ctx context.Context, args []string, stdout, stderr io.Writer, options Options) int {
	flags := flag.NewFlagSet("test", flag.ContinueOnError)
	flags.SetOutput(stderr)
	policyPath := flags.String("policy", "", "path to the policy YAML file")
	shared := addRunFlags(flags)
	flags.Usage = func() {
		fmt.Fprintln(stderr, "Usage: cageproof test --policy <file> [--target docker] --authorized [--output <file>] [--summary <file>] [--timeout 2m] [--signing-key <file>]")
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
	if err := shared.validate(); err != nil {
		fmt.Fprintf(stderr, "cageproof test: %v\n", err)
		return ExitConfiguration
	}
	loaded, err := policy.Load(*policyPath)
	if err != nil {
		fmt.Fprintf(stderr, "cageproof test: %v\n", err)
		return ExitConfiguration
	}
	resolvedImage, resolvedCommand, err := resolvePolicyFixture(*policyPath, loaded)
	if err != nil {
		fmt.Fprintf(stderr, "cageproof test: %v\n", err)
		return ExitConfiguration
	}
	if err := shared.checkAuthorization(); err != nil {
		fmt.Fprintf(stderr, "cageproof test: %v\n", err)
		return ExitConfiguration
	}
	runID, err := runner.NewRunID(options.Rand)
	if err != nil {
		fmt.Fprintf(stderr, "cageproof test: %v\n", err)
		return ExitHarnessError
	}
	return execute(ctx, shared, runner.Config{
		Policy: loaded, RunID: runID,
		ResolvedImage: resolvedImage, ResolvedCommand: resolvedCommand,
	}, options.NewProvider, runner.Run, stdout, stderr, options)
}

func resolvePolicyFixture(policyPath string, loaded *policy.Policy) (string, []string, error) {
	if loaded == nil || loaded.Fixture == nil {
		return "", nil, nil
	}
	composePath := loaded.Fixture.ComposeFile
	if !filepath.IsAbs(composePath) {
		composePath = filepath.Join(filepath.Dir(policyPath), composePath)
	}
	image, command, err := compose.ResolveService(composePath, loaded.Fixture.Service)
	if err != nil {
		return "", nil, fmt.Errorf("resolve fixture: %w", err)
	}
	target := loaded.Target
	target.Image = image
	target.Command = command
	if err := target.Validate(); err != nil {
		return "", nil, fmt.Errorf("resolve fixture: %w", err)
	}
	return image, command, nil
}

func runInspect(ctx context.Context, args []string, stdout, stderr io.Writer, options Options) int {
	flags := flag.NewFlagSet("inspect", flag.ContinueOnError)
	flags.SetOutput(stderr)
	name := flags.String("name", "existing-containers", "target name recorded in the report")
	composeFile := flags.String("compose-file", "", "inspect running containers in the Compose project described by this file")
	composeProjectFlag := flags.String("compose-project", "", "inspect running containers in this Docker Compose project")
	shared := addRunFlags(flags)
	flags.Usage = func() {
		fmt.Fprintln(stderr, "Usage: cageproof inspect --authorized [--name <name>] [--compose-file <file> | --compose-project <name>] [--target docker] [--output <file>] [--summary <file>] [--timeout 2m] [--signing-key <file>] <container>...")
		fmt.Fprintln(stderr, "Containers are names or IDs of running containers, or select a Compose project. Flags come first.")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitPass
		}
		return ExitConfiguration
	}
	if err := shared.validate(); err != nil {
		fmt.Fprintf(stderr, "cageproof inspect: %v\n", err)
		return ExitConfiguration
	}
	if !policy.ValidName(*name) {
		fmt.Fprintln(stderr, "cageproof inspect: --name must be 1-80 lowercase letters, digits, dots, underscores, or hyphens, starting with a letter or digit")
		return ExitConfiguration
	}
	composeFileValue := strings.TrimSpace(*composeFile)
	composeProjectValue := strings.TrimSpace(*composeProjectFlag)
	if composeFileValue != "" && composeProjectValue != "" {
		fmt.Fprintln(stderr, "cageproof inspect: use either --compose-file or --compose-project, not both")
		return ExitConfiguration
	}
	composeSelected := composeFileValue != "" || composeProjectValue != ""
	if composeSelected && flags.NArg() > 0 {
		fmt.Fprintln(stderr, "cageproof inspect: container arguments cannot be combined with --compose-file or --compose-project")
		return ExitConfiguration
	}
	if !composeSelected && flags.NArg() == 0 {
		fmt.Fprintln(stderr, "cageproof inspect: name at least one running container or select a Compose project")
		return ExitConfiguration
	}
	var composeProject string
	if composeFileValue != "" {
		resolved, err := compose.ProjectName(composeFileValue, os.Getenv("COMPOSE_PROJECT_NAME"))
		if err != nil {
			fmt.Fprintf(stderr, "cageproof inspect: %v\n", err)
			return ExitConfiguration
		}
		composeProject = resolved
	} else if composeProjectValue != "" {
		if !compose.ValidProjectName(composeProjectValue) {
			fmt.Fprintln(stderr, "cageproof inspect: --compose-project must be a valid Compose project name (lowercase letters, digits, dashes, underscores; starting with a letter or digit)")
			return ExitConfiguration
		}
		composeProject = composeProjectValue
	}
	for _, container := range flags.Args() {
		if strings.HasPrefix(container, "-") {
			fmt.Fprintf(stderr, "cageproof inspect: flag %q must come before the container names\n", container)
			return ExitConfiguration
		}
		if !containerPattern.MatchString(container) {
			fmt.Fprintf(stderr, "cageproof inspect: %q is not a container name or ID\n", container)
			return ExitConfiguration
		}
	}
	if err := shared.checkAuthorization(); err != nil {
		fmt.Fprintf(stderr, "cageproof inspect: %v\n", err)
		return ExitConfiguration
	}
	return execute(ctx, shared, runner.Config{
		TargetName: *name, Containers: flags.Args(), ComposeProject: composeProject,
	}, options.NewInspector, runner.Inspect, stdout, stderr, options)
}

// execute runs a validated, authorized command and writes its report.
func execute(ctx context.Context, shared runFlags, cfg runner.Config, newProvider func() (runtime.Provider, error),
	run func(context.Context, runner.Config) (*report.Report, error), stdout, stderr io.Writer, options Options) int {
	fail := func(code int, format string, args ...any) int {
		fmt.Fprintf(stderr, "cageproof "+shared.command+": "+format+"\n", args...)
		return code
	}
	reportID, err := report.NewReportID(options.Rand)
	if err != nil {
		return fail(ExitHarnessError, "%v", err)
	}
	var signingKey ed25519.PrivateKey
	if *shared.signingKey != "" {
		keyData, err := os.ReadFile(*shared.signingKey)
		if err != nil {
			return fail(ExitConfiguration, "read signing key: %v", err)
		}
		signingKey, err = signing.ParsePrivateKeyPEM(keyData)
		if err != nil {
			return fail(ExitConfiguration, "parse signing key: %v", err)
		}
	}
	provider, err := newProvider()
	if err != nil {
		return fail(ExitHarnessError, "initialize target: %v", err)
	}
	if provider == nil {
		return fail(ExitHarnessError, "initialize target: provider is nil")
	}

	runCtx, cancel := context.WithTimeout(ctx, *shared.timeout)
	defer cancel()
	cfg.Provider = provider
	cfg.GeneratorVersion = options.Version
	cfg.ReportID = reportID
	cfg.Now = options.Now()
	built, err := run(runCtx, cfg)
	if err != nil {
		return fail(ExitHarnessError, "%v", err)
	}
	if signingKey != nil {
		if err := signing.Sign(built, signingKey, options.Now()); err != nil {
			return fail(ExitHarnessError, "sign report: %v", err)
		}
	}

	var encoded bytes.Buffer
	if err := report.Encode(&encoded, built); err != nil {
		return fail(ExitHarnessError, "%v", err)
	}
	reportDestination := *shared.output
	if *shared.output == "-" {
		if _, err := stdout.Write(encoded.Bytes()); err != nil {
			return fail(ExitConfiguration, "write report to stdout: %v", err)
		}
		reportDestination = "stdout"
	} else if err := writeFile(*shared.output, encoded.Bytes()); err != nil {
		return fail(ExitConfiguration, "write report: %v", err)
	}
	if *shared.summary != "" {
		if err := writeFile(*shared.summary, []byte(report.Markdown(built))); err != nil {
			return fail(ExitConfiguration, "write summary: %v", err)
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

func writeNewFile(path string, data []byte, mode os.FileMode) error {
	directory := filepath.Dir(path)
	if directory != "." {
		if err := os.MkdirAll(directory, 0o755); err != nil {
			return err
		}
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}
