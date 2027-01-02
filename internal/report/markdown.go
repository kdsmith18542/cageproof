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
	fmt.Fprintf(&out, "- **Generator:** %s %s\n", markdownText(report.Generator.Name), markdownText(report.Generator.Version))
	fmt.Fprintf(&out, "- **Target:** %s (`%s`", markdownText(report.Target.Name), report.Target.Runtime)
	if report.Target.RuntimeVersion != "" {
		fmt.Fprintf(&out, " %s", markdownText(report.Target.RuntimeVersion))
	}
	fmt.Fprintf(&out, ")\n- **Configuration digest:** `%s`\n", report.Target.ConfigurationDigest)
	fmt.Fprintf(&out, "- **Policy:** %s (`%s`)\n", markdownText(report.Policy.Name), report.Policy.Digest)
	if report.Signature == nil {
		fmt.Fprintln(&out, "- **Signature:** none")
	} else {
		fmt.Fprintf(&out, "- **Signature:** %s", markdownText(report.Signature.Scheme))
		if report.Signature.KeyID != "" {
			fmt.Fprintf(&out, " (key_id %s", markdownText(report.Signature.KeyID))
			if report.Signature.SignedAt != "" {
				fmt.Fprintf(&out, ", signed_at %s", markdownText(report.Signature.SignedAt))
			}
			fmt.Fprint(&out, ")")
		} else if report.Signature.SignedAt != "" {
			fmt.Fprintf(&out, " (signed_at %s)", markdownText(report.Signature.SignedAt))
		}
		fmt.Fprintln(&out)
	}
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
			result.ID, markdownText(result.Title), strings.ToUpper(string(result.Status)),
			result.Severity, result.Category, markdownText(result.Observation))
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
			fmt.Fprintf(&out, "- **%s** (`%s`): %s\n", markdownText(result.Title), result.ID, markdownText(result.Observation))
			if result.Remediation != "" {
				fmt.Fprintf(&out, "  - Remediation: %s\n", markdownText(result.Remediation))
			}
			fmt.Fprintf(&out, "  - Evidence: %s\n", markdownCodeList(result.Evidence))
		}
		fmt.Fprintln(&out)
	}

	fmt.Fprintln(&out, "## Limitations")
	fmt.Fprintln(&out)
	for _, limitation := range report.Limitations {
		fmt.Fprintf(&out, "- %s\n", markdownText(limitation))
	}
	return out.String()
}

var (
	lineBreaks      = strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ")
	markdownEscaper = strings.NewReplacer(
		`\`, `\\`, "`", "\\`", "*", `\*`, "|", `\|`, "[", `\[`, "]", `\]`, "&", "&amp;", "<", "&lt;", ">", "&gt;",
	)
)

// markdownText keeps a value on one line and shows its Markdown and HTML as
// text. Mount paths and other settings come from the inspected containers.
func markdownText(value string) string {
	return markdownEscaper.Replace(lineBreaks.Replace(value))
}

// markdownCodeList renders values as code spans. Each span is delimited by
// more backticks than the value contains, so a value cannot end it.
func markdownCodeList(values []string) string {
	spans := make([]string, len(values))
	for index, value := range values {
		value = lineBreaks.Replace(value)
		fence := "`"
		for strings.Contains(value, fence) {
			fence += "`"
		}
		if len(fence) > 1 {
			value = " " + value + " "
		}
		spans[index] = fence + value + fence
	}
	return strings.Join(spans, ", ")
}
