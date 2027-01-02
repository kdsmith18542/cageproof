package diff

import (
	"strings"
	"testing"

	"github.com/kdsmith18542/cageproof/internal/report"
	"github.com/kdsmith18542/cageproof/internal/trials"
)

const (
	testReportIDA = "1111111111111111111111111111111111111111111111111111111111111111"
	testReportIDB = "2222222222222222222222222222222222222222222222222222222222222222"
	testPolicyA   = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testPolicyB   = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	testConfigA   = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	testConfigB   = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
)

func testResult(id string, status trials.Status) trials.Result {
	return trials.Result{
		ID: id, Category: trials.CategoryIsolation, Title: "Trial " + id,
		Severity: trials.SeverityHigh, Status: status, Observation: "observation",
		DurationMS: 1, Evidence: []string{"evidence"}, Remediation: "remediation",
	}
}

func testReport(reportID, policyDigest, configDigest, runtimeVersion string, results ...trials.Result) *report.Report {
	summary := report.Summary{Total: len(results), HighestSeverityFailed: "none"}
	highest := 0
	for _, result := range results {
		switch result.Status {
		case trials.StatusPass:
			summary.Passed++
		case trials.StatusFail:
			summary.Failed++
			rank := map[trials.Severity]int{
				trials.SeverityLow: 1, trials.SeverityMedium: 2,
				trials.SeverityHigh: 3, trials.SeverityCritical: 4,
			}[result.Severity]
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
	return &report.Report{
		SchemaVersion: report.SchemaVersion,
		ReportID:      reportID,
		GeneratedAt:   "2026-12-16T06:30:00Z",
		Generator:     report.Generator{Name: report.GeneratorName, Version: "0.1.0-test"},
		Target: report.Target{
			Name: "target", Runtime: "docker", RuntimeVersion: runtimeVersion,
			ConfigurationDigest: configDigest,
		},
		Policy:      report.PolicyRef{Name: "policy", Digest: policyDigest},
		Summary:     summary,
		Trials:      results,
		Limitations: []string{"scoped evidence"},
	}
}

func TestCompareIdenticalReportsHasNoChanges(t *testing.T) {
	baseline := testReport(testReportIDA, testPolicyA, testConfigA, "28.5.2",
		testResult("trial.pass", trials.StatusPass),
		testResult("trial.fail", trials.StatusFail),
		testResult("trial.skip", trials.StatusSkip),
	)
	current := testReport(testReportIDB, testPolicyA, testConfigA, "28.5.2",
		testResult("trial.pass", trials.StatusPass),
		testResult("trial.fail", trials.StatusFail),
		testResult("trial.skip", trials.StatusSkip),
	)
	comparison, err := Compare(baseline, current)
	if err != nil {
		t.Fatalf("Compare() error = %v", err)
	}
	if comparison.HasRegressions() || comparison.PolicyChanged || comparison.ConfigurationChanged || comparison.RuntimeChanged {
		t.Fatalf("unexpected changes: %+v", comparison)
	}
	if len(comparison.StatusChanges) != 0 || len(comparison.NewFailures) != 0 || len(comparison.ResolvedFailures) != 0 ||
		len(comparison.NewErrors) != 0 || len(comparison.ResolvedErrors) != 0 || len(comparison.AddedTrials) != 0 || len(comparison.RemovedTrials) != 0 {
		t.Fatalf("unexpected trial changes: %+v", comparison)
	}
	if strings.Join(comparison.Skipped, ",") != "trial.skip" {
		t.Fatalf("Skipped = %v, want trial.skip", comparison.Skipped)
	}
	rendered := Render(comparison)
	if rendered != Render(comparison) {
		t.Fatal("Render is not deterministic")
	}
	for _, want := range []string{
		"# CageProof baseline diff",
		"- **Regression:** no",
		"- **Policy digest:** unchanged (`" + testPolicyA + "`)",
		"- **Configuration digest:** unchanged (`" + testConfigA + "`)",
		"- **Runtime:** unchanged (docker 28.5.2)",
		"No trial status changed.",
		"- Skipped in current: trial.skip",
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("Render() missing %q\n%s", want, rendered)
		}
	}
}

func TestCompareClassifiesRegressionsAndResolutions(t *testing.T) {
	baseline := testReport(testReportIDA, testPolicyA, testConfigA, "28.5.2",
		testResult("trial.passfail", trials.StatusPass),
		testResult("trial.failpass", trials.StatusFail),
		testResult("trial.passerror", trials.StatusPass),
		testResult("trial.errorpass", trials.StatusError),
		testResult("trial.failerror", trials.StatusFail),
		testResult("trial.passskip", trials.StatusPass),
		testResult("trial.removed", trials.StatusPass),
		testResult("trial.samefail", trials.StatusFail),
	)
	current := testReport(testReportIDB, testPolicyB, testConfigB, "29.1.0",
		testResult("trial.passfail", trials.StatusFail),
		testResult("trial.failpass", trials.StatusPass),
		testResult("trial.passerror", trials.StatusError),
		testResult("trial.errorpass", trials.StatusPass),
		testResult("trial.failerror", trials.StatusError),
		testResult("trial.passskip", trials.StatusSkip),
		testResult("trial.samefail", trials.StatusFail),
		testResult("trial.addedfail", trials.StatusFail),
		testResult("trial.addedpass", trials.StatusPass),
		testResult("trial.addedskip", trials.StatusSkip),
	)
	comparison, err := Compare(baseline, current)
	if err != nil {
		t.Fatalf("Compare() error = %v", err)
	}
	assertList := func(name string, got []string, want string) {
		t.Helper()
		if joined := strings.Join(got, ","); joined != want {
			t.Errorf("%s = %q, want %q", name, joined, want)
		}
	}
	assertList("NewFailures", comparison.NewFailures, "trial.addedfail,trial.passfail")
	assertList("ResolvedFailures", comparison.ResolvedFailures, "trial.failpass")
	assertList("NewErrors", comparison.NewErrors, "trial.failerror,trial.passerror")
	assertList("ResolvedErrors", comparison.ResolvedErrors, "trial.errorpass")
	assertList("RemovedTrials", comparison.RemovedTrials, "trial.removed")
	assertList("AddedTrials", comparison.AddedTrials, "trial.addedfail,trial.addedpass,trial.addedskip")
	assertList("Skipped", comparison.Skipped, "trial.addedskip,trial.passskip")
	if !comparison.HasRegressions() {
		t.Fatal("HasRegressions() = false, want true")
	}
	if !comparison.PolicyChanged || comparison.PolicyBaseline != testPolicyA || comparison.PolicyCurrent != testPolicyB {
		t.Errorf("unexpected policy change: %+v", comparison)
	}
	if !comparison.ConfigurationChanged || comparison.ConfigurationBaseline != testConfigA || comparison.ConfigurationCurrent != testConfigB {
		t.Errorf("unexpected configuration change: %+v", comparison)
	}
	if !comparison.RuntimeChanged || comparison.RuntimeBaseline != "docker 28.5.2" || comparison.RuntimeCurrent != "docker 29.1.0" {
		t.Errorf("unexpected runtime change: %+v", comparison)
	}
	if len(comparison.StatusChanges) != 6 {
		t.Fatalf("StatusChanges = %+v, want 6", comparison.StatusChanges)
	}
	rendered := Render(comparison)
	for _, want := range []string{
		"- **Regression:** yes",
		"- **Policy digest:** changed (`" + testPolicyA + "` -> `" + testPolicyB + "`)",
		"- **Configuration digest:** changed (`" + testConfigA + "` -> `" + testConfigB + "`)",
		"- **Runtime:** changed (docker 28.5.2 -> docker 29.1.0)",
		"- New failures: trial.addedfail, trial.passfail",
		"- New errors: trial.failerror, trial.passerror",
		"- Missing baseline trials: trial.removed",
		"- Resolved failures: trial.failpass",
		"- Resolved errors: trial.errorpass",
		"| `trial.failerror` | FAIL | ERROR |",
		"- Added trials: trial.addedfail, trial.addedpass, trial.addedskip",
		"- Skipped in current: trial.addedskip, trial.passskip",
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("Render() missing %q\n%s", want, rendered)
		}
	}
}

func TestCompareNoRegressionsDespiteResolvedAndAddedTrials(t *testing.T) {
	baseline := testReport(testReportIDA, testPolicyA, testConfigA, "28.5.2",
		testResult("trial.failpass", trials.StatusFail),
		testResult("trial.passskip", trials.StatusPass),
	)
	current := testReport(testReportIDB, testPolicyB, testConfigB, "29.1.0",
		testResult("trial.failpass", trials.StatusPass),
		testResult("trial.passskip", trials.StatusSkip),
		testResult("trial.addedpass", trials.StatusPass),
	)
	comparison, err := Compare(baseline, current)
	if err != nil {
		t.Fatalf("Compare() error = %v", err)
	}
	if comparison.HasRegressions() {
		t.Fatalf("HasRegressions() = true, want false: %+v", comparison)
	}
	if !strings.Contains(Render(comparison), "- **Regression:** no") {
		t.Errorf("Render() did not mark no regression:\n%s", Render(comparison))
	}
}

func TestCompareRejectsInvalidAndDuplicateReports(t *testing.T) {
	valid := testReport(testReportIDA, testPolicyA, testConfigA, "28.5.2", testResult("trial.pass", trials.StatusPass))
	if _, err := Compare(nil, valid); err == nil {
		t.Fatal("Compare(nil, valid) succeeded")
	}
	if _, err := Compare(valid, nil); err == nil {
		t.Fatal("Compare(valid, nil) succeeded")
	}
	invalid := testReport(testReportIDA, testPolicyA, testConfigA, "28.5.2", testResult("trial.pass", trials.StatusPass))
	invalid.ReportID = "bad"
	if _, err := Compare(invalid, valid); err == nil || !strings.Contains(err.Error(), "baseline report invalid") {
		t.Fatalf("Compare(invalid, valid) error = %v", err)
	}
	duplicate := testReport(testReportIDA, testPolicyA, testConfigA, "28.5.2",
		testResult("trial.same", trials.StatusPass), testResult("trial.same", trials.StatusFail))
	if _, err := Compare(valid, duplicate); err == nil || !strings.Contains(err.Error(), `current report has duplicate trial id "trial.same"`) {
		t.Fatalf("Compare(valid, duplicate) error = %v", err)
	}
}

func TestRenderEscapesRuntimeMetadata(t *testing.T) {
	baseline := testReport(testReportIDA, testPolicyA, testConfigA, "28.5.2", testResult("trial.pass", trials.StatusPass))
	current := testReport(testReportIDB, testPolicyB, testConfigB, "29.1.0\n## Injected <x>", testResult("trial.pass", trials.StatusPass))
	comparison, err := Compare(baseline, current)
	if err != nil {
		t.Fatalf("Compare() error = %v", err)
	}
	rendered := Render(comparison)
	if strings.Contains(rendered, "\n## Injected") {
		t.Fatalf("Render() allowed metadata to inject a heading:\n%s", rendered)
	}
	if !strings.Contains(rendered, "29.1.0 ## Injected &lt;x&gt;") {
		t.Fatalf("Render() did not escape runtime metadata:\n%s", rendered)
	}
}
