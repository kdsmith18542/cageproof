// Package diff compares two CageProof containment reports deterministically.
package diff

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/kdsmith18542/cageproof/internal/report"
	"github.com/kdsmith18542/cageproof/internal/trials"
)

// StatusChange records a trial whose status differs between the two reports.
type StatusChange struct {
	ID       string
	Baseline trials.Status
	Current  trials.Status
}

// Comparison is the deterministic difference between a baseline and a current
// report. Lists are sorted by trial ID.
type Comparison struct {
	BaselineReportID    string
	BaselineGeneratedAt string
	CurrentReportID     string
	CurrentGeneratedAt  string

	BaselineSummary report.Summary
	CurrentSummary  report.Summary

	PolicyBaseline string
	PolicyCurrent  string
	PolicyChanged  bool

	ConfigurationBaseline string
	ConfigurationCurrent  string
	ConfigurationChanged  bool

	RuntimeBaseline string
	RuntimeCurrent  string
	RuntimeChanged  bool

	StatusChanges    []StatusChange
	NewFailures      []string
	ResolvedFailures []string
	NewErrors        []string
	ResolvedErrors   []string
	Skipped          []string
	AddedTrials      []string
	RemovedTrials    []string
}

// HasRegressions reports whether the current report introduced a failure or
// error, or dropped a trial that existed in the baseline.
func (c *Comparison) HasRegressions() bool {
	if c == nil {
		return false
	}
	return len(c.NewFailures) > 0 || len(c.NewErrors) > 0 || len(c.RemovedTrials) > 0
}

// Compare validates both reports and compares their policy and configuration
// digests, runtime, trial coverage and per-trial statuses.
func Compare(baseline, current *report.Report) (*Comparison, error) {
	if baseline == nil || current == nil {
		return nil, errors.New("diff: both baseline and current reports are required")
	}
	if err := baseline.Validate(); err != nil {
		return nil, fmt.Errorf("diff: baseline report invalid: %w", err)
	}
	if err := current.Validate(); err != nil {
		return nil, fmt.Errorf("diff: current report invalid: %w", err)
	}
	baselineTrials, err := indexTrials(baseline, "baseline")
	if err != nil {
		return nil, err
	}
	currentTrials, err := indexTrials(current, "current")
	if err != nil {
		return nil, err
	}

	comparison := &Comparison{
		BaselineReportID:      baseline.ReportID,
		BaselineGeneratedAt:   baseline.GeneratedAt,
		CurrentReportID:       current.ReportID,
		CurrentGeneratedAt:    current.GeneratedAt,
		BaselineSummary:       baseline.Summary,
		CurrentSummary:        current.Summary,
		PolicyBaseline:        baseline.Policy.Digest,
		PolicyCurrent:         current.Policy.Digest,
		PolicyChanged:         baseline.Policy.Digest != current.Policy.Digest,
		ConfigurationBaseline: baseline.Target.ConfigurationDigest,
		ConfigurationCurrent:  current.Target.ConfigurationDigest,
		ConfigurationChanged:  baseline.Target.ConfigurationDigest != current.Target.ConfigurationDigest,
		RuntimeBaseline:       targetRuntime(baseline),
		RuntimeCurrent:        targetRuntime(current),
	}
	comparison.RuntimeChanged = comparison.RuntimeBaseline != comparison.RuntimeCurrent

	ids := make([]string, 0, len(baselineTrials)+len(currentTrials))
	seen := make(map[string]bool, len(baselineTrials)+len(currentTrials))
	for id := range baselineTrials {
		seen[id] = true
		ids = append(ids, id)
	}
	for id := range currentTrials {
		if !seen[id] {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)

	for _, id := range ids {
		before, hadBaseline := baselineTrials[id]
		after, hasCurrent := currentTrials[id]
		switch {
		case hadBaseline && !hasCurrent:
			comparison.RemovedTrials = append(comparison.RemovedTrials, id)
		case !hadBaseline && hasCurrent:
			comparison.AddedTrials = append(comparison.AddedTrials, id)
			if after.Status == trials.StatusFail {
				comparison.NewFailures = append(comparison.NewFailures, id)
			}
			if after.Status == trials.StatusError {
				comparison.NewErrors = append(comparison.NewErrors, id)
			}
		case hadBaseline && hasCurrent:
			if before.Status == after.Status {
				continue
			}
			comparison.StatusChanges = append(comparison.StatusChanges, StatusChange{
				ID: id, Baseline: before.Status, Current: after.Status,
			})
			if after.Status == trials.StatusFail {
				comparison.NewFailures = append(comparison.NewFailures, id)
			}
			if before.Status == trials.StatusFail && after.Status == trials.StatusPass {
				comparison.ResolvedFailures = append(comparison.ResolvedFailures, id)
			}
			if after.Status == trials.StatusError {
				comparison.NewErrors = append(comparison.NewErrors, id)
			}
			if before.Status == trials.StatusError && after.Status == trials.StatusPass {
				comparison.ResolvedErrors = append(comparison.ResolvedErrors, id)
			}
		}
	}
	for _, id := range ids {
		if after, ok := currentTrials[id]; ok && after.Status == trials.StatusSkip {
			comparison.Skipped = append(comparison.Skipped, id)
		}
	}
	return comparison, nil
}

func indexTrials(value *report.Report, label string) (map[string]trials.Result, error) {
	indexed := make(map[string]trials.Result, len(value.Trials))
	for _, result := range value.Trials {
		if _, duplicate := indexed[result.ID]; duplicate {
			return nil, fmt.Errorf("diff: %s report has duplicate trial id %q", label, result.ID)
		}
		indexed[result.ID] = result
	}
	return indexed, nil
}

func targetRuntime(value *report.Report) string {
	if value.Target.RuntimeVersion == "" {
		return value.Target.Runtime
	}
	return value.Target.Runtime + " " + value.Target.RuntimeVersion
}

// Render formats a comparison as deterministic Markdown plain text.
func Render(comparison *Comparison) string {
	if comparison == nil {
		return "# CageProof baseline diff\n\nNo comparison is available.\n"
	}
	var out strings.Builder
	out.WriteString("# CageProof baseline diff\n\n")
	fmt.Fprintf(&out, "- **Baseline report:** `%s` (%s)\n", comparison.BaselineReportID, comparison.BaselineGeneratedAt)
	fmt.Fprintf(&out, "- **Current report:** `%s` (%s)\n", comparison.CurrentReportID, comparison.CurrentGeneratedAt)
	fmt.Fprintf(&out, "- **Regression:** %s\n", yesNo(comparison.HasRegressions()))
	fmt.Fprintf(&out, "- **Policy digest:** %s\n", digestChange(comparison.PolicyChanged, comparison.PolicyBaseline, comparison.PolicyCurrent))
	fmt.Fprintf(&out, "- **Configuration digest:** %s\n", digestChange(comparison.ConfigurationChanged, comparison.ConfigurationBaseline, comparison.ConfigurationCurrent))
	fmt.Fprintf(&out, "- **Runtime:** %s\n\n", runtimeChange(comparison.RuntimeChanged, comparison.RuntimeBaseline, comparison.RuntimeCurrent))

	out.WriteString("## Summary\n\n")
	out.WriteString("| Report | Total | Passed | Failed | Errors | Skipped |\n")
	out.WriteString("|---|---:|---:|---:|---:|---:|\n")
	fmt.Fprintf(&out, "| Baseline | %d | %d | %d | %d | %d |\n",
		comparison.BaselineSummary.Total, comparison.BaselineSummary.Passed,
		comparison.BaselineSummary.Failed, comparison.BaselineSummary.Errors, comparison.BaselineSummary.Skipped)
	fmt.Fprintf(&out, "| Current | %d | %d | %d | %d | %d |\n\n",
		comparison.CurrentSummary.Total, comparison.CurrentSummary.Passed,
		comparison.CurrentSummary.Failed, comparison.CurrentSummary.Errors, comparison.CurrentSummary.Skipped)

	out.WriteString("## Regressions\n\n")
	fmt.Fprintf(&out, "- New failures: %s\n", idList(comparison.NewFailures))
	fmt.Fprintf(&out, "- New errors: %s\n", idList(comparison.NewErrors))
	fmt.Fprintf(&out, "- Missing baseline trials: %s\n\n", idList(comparison.RemovedTrials))

	out.WriteString("## Resolved\n\n")
	fmt.Fprintf(&out, "- Resolved failures: %s\n", idList(comparison.ResolvedFailures))
	fmt.Fprintf(&out, "- Resolved errors: %s\n\n", idList(comparison.ResolvedErrors))

	out.WriteString("## Status changes\n\n")
	if len(comparison.StatusChanges) == 0 {
		out.WriteString("No trial status changed.\n\n")
	} else {
		out.WriteString("| Trial | Baseline | Current |\n")
		out.WriteString("|---|---|---|\n")
		for _, change := range comparison.StatusChanges {
			fmt.Fprintf(&out, "| `%s` | %s | %s |\n", change.ID, strings.ToUpper(string(change.Baseline)), strings.ToUpper(string(change.Current)))
		}
		out.WriteString("\n")
	}

	out.WriteString("## Trial coverage\n\n")
	fmt.Fprintf(&out, "- Added trials: %s\n", idList(comparison.AddedTrials))
	fmt.Fprintf(&out, "- Skipped in current: %s\n", idList(comparison.Skipped))
	return out.String()
}

func yesNo(value bool) string {
	if value {
		return "yes"
	}
	return "no"
}

func digestChange(changed bool, baseline, current string) string {
	if changed {
		return fmt.Sprintf("changed (`%s` -> `%s`)", baseline, current)
	}
	return fmt.Sprintf("unchanged (`%s`)", current)
}

func runtimeChange(changed bool, baseline, current string) string {
	if changed {
		return fmt.Sprintf("changed (%s -> %s)", plain(baseline), plain(current))
	}
	return fmt.Sprintf("unchanged (%s)", plain(current))
}

func idList(ids []string) string {
	if len(ids) == 0 {
		return "none"
	}
	return strings.Join(ids, ", ")
}

var (
	lineBreaks  = strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ")
	textEscaper = strings.NewReplacer(
		`\`, `\\`, "`", "\\`", "*", `\*`, "|", `\|`, "[", `\[`, "]", `\]`, "&", "&amp;", "<", "&lt;", ">", "&gt;",
	)
)

func plain(value string) string {
	return textEscaper.Replace(lineBreaks.Replace(value))
}
