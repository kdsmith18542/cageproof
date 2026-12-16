package report

import (
	"fmt"
	"strings"

	"github.com/kdsmith18542/cageproof/internal/trials"
)

// Markdown renders a concise human-readable summary. The JSON report remains
// the authoritative evidence artifact.
func Markdown(report *Report) string {
	var out strings.Builder
	fmt.Fprintln(&out, "# CageProof containment summary")
	fmt.Fprintln(&out)
	fmt.Fprintf(&out, "- **Report ID:** `%s`\n", report.ReportID)
	fmt.Fprintf(&out, "- **Generated:** %s\n", report.GeneratedAt)
	fmt.Fprintf(&out, "- **Generator:** %s %s\n", report.Generator.Name, report.Generator.Version)
	fmt.Fprintf(&out, "- **Target:** %s (`%s`", report.Target.Name, report.Target.Runtime)
	if report.Target.RuntimeVersion != "" {
		fmt.Fprintf(&out, " %s", report.Target.RuntimeVersion)
	}
	fmt.Fprintf(&out, ")\n- **Configuration digest:** `%s`\n", report.Target.ConfigurationDigest)
	fmt.Fprintf(&out, "- **Policy:** %s (`%s`)\n", report.Policy.Name, report.Policy.Digest)
	fmt.Fprintln(&out)

	fmt.Fprintln(&out, "## Result")
	fmt.Fprintln(&out)
	fmt.Fprintln(&out, "| Total | Passed | Failed | Errors | Skipped | Highest severity failed |")
	fmt.Fprintln(&out, "|---:|---:|---:|---:|---:|---|")
	fmt.Fprintf(&out, "| %d | %d | %d | %d | %d | %s |\n",
		report.Summary.Total, report.Summary.Passed, report.Summary.Failed,
		report.Summary.Errors, report.Summary.Skipped, report.Summary.HighestSeverityFailed)
	fmt.Fprintln(&out)

	fmt.Fprintln(&out, "## Trials")
	fmt.Fprintln(&out)
	fmt.Fprintln(&out, "| Trial | Status | Severity | Category | Observation |")
	fmt.Fprintln(&out, "|---|---|---|---|---|")
	for _, result := range report.Trials {
		fmt.Fprintf(&out, "| `%s` — %s | **%s** | %s | %s | %s |\n",
			result.ID, markdownCell(result.Title), strings.ToUpper(string(result.Status)),
			result.Severity, result.Category, markdownCell(result.Observation))
	}
	fmt.Fprintln(&out)

	var failed []trials.Result
	for _, result := range report.Trials {
		if result.Status == trials.StatusFail || result.Status == trials.StatusError {
			failed = append(failed, result)
		}
	}
	if len(failed) > 0 {
		fmt.Fprintln(&out, "## Failed or errored trials")
		fmt.Fprintln(&out)
		for _, result := range failed {
			fmt.Fprintf(&out, "- **%s** (`%s`): %s\n", result.Title, result.ID, result.Observation)
			if result.Remediation != "" {
				fmt.Fprintf(&out, "  - Remediation: %s\n", result.Remediation)
			}
			fmt.Fprintf(&out, "  - Evidence: `%s`\n", strings.Join(result.Evidence, "`, `"))
		}
		fmt.Fprintln(&out)
	}

	fmt.Fprintln(&out, "## Limitations")
	fmt.Fprintln(&out)
	for _, limitation := range report.Limitations {
		fmt.Fprintf(&out, "- %s\n", limitation)
	}
	return out.String()
}

func markdownCell(value string) string {
	value = strings.ReplaceAll(value, "\r\n", " ")
	value = strings.ReplaceAll(value, "\n", " ")
	value = strings.ReplaceAll(value, "\r", " ")
	return strings.ReplaceAll(value, "|", `\|`)
}
