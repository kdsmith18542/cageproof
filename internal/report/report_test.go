package report

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/kdsmith18542/cageproof/internal/policy"
	"github.com/kdsmith18542/cageproof/internal/runtime"
	"github.com/kdsmith18542/cageproof/internal/trials"
)

const fixedReportID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

var fixedTime = time.Date(2026, 12, 16, 6, 30, 0, 0, time.UTC)

func pids64() *int64 {
	value := int64(64)
	return &value
}

func testObservation() runtime.Observation {
	image := strings.Repeat("a", 64)
	network := "cageproof-0123456789abcdef-net"
	obs := runtime.Observation{
		Runtime:        "docker",
		RuntimeVersion: "28.5.2",
		ImageDigest:    image,
	}
	for _, suffix := range []string{"0", "1"} {
		obs.Sandboxes = append(obs.Sandboxes, runtime.Sandbox{
			Name:           "cageproof-0123456789abcdef-sandbox-" + suffix,
			ID:             "id-" + suffix,
			ImageID:        image,
			Command:        []string{"sleep", "3600"},
			Running:        true,
			User:           "65534:65534",
			ReadonlyRootfs: true,
			NetworkMode:    network,
			Networks:       []runtime.Network{{Name: network, Driver: "bridge", Internal: true}},
			SecurityOpt:    []string{"no-new-privileges:true"},
			CapDrop:        []string{"ALL"},
			PidsLimit:      pids64(),
			Memory:         256 << 20,
			NanoCPUs:       500_000_000,
			IPCMode:        "private",
			MaskedPaths:    []string{"/proc/kcore"},
			ReadonlyPaths:  []string{"/proc/sys"},
		})
	}
	digest, err := runtime.ComputeConfigurationDigest(obs)
	if err != nil {
		panic(err)
	}
	obs.ConfigurationDigest = digest
	return obs
}

func testPolicy(t testing.TB) *policy.Policy {
	t.Helper()
	loaded, err := policy.Load("../../examples/policy.example.yaml")
	if err != nil {
		t.Fatalf("load example policy: %v", err)
	}
	return loaded
}

func goodReport(t testing.TB) *Report {
	t.Helper()
	loaded := testPolicy(t)
	obs := testObservation()
	results := trials.Run(t.Context(), trials.DefaultSuite(), obs)
	built, err := Build(BuildInput{
		Policy:           loaded,
		Observation:      obs,
		Results:          results,
		GeneratorVersion: "0.1.0-test",
		ReportID:         fixedReportID,
		GeneratedAt:      fixedTime,
	})
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}
	return built
}

func TestBuildProducesSchemaValidReport(t *testing.T) {
	built := goodReport(t)
	if err := built.Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
	if built.SchemaVersion != SchemaVersion || built.ReportID != fixedReportID {
		t.Fatalf("unexpected report identity: %+v", built)
	}
	if built.GeneratedAt != "2026-12-16T06:30:00Z" {
		t.Fatalf("generated_at = %q", built.GeneratedAt)
	}
	if built.Generator.Name != GeneratorName || built.Generator.Version != "0.1.0-test" {
		t.Fatalf("unexpected generator: %+v", built.Generator)
	}
	if built.Target.Name != "agent-sandbox-template" || built.Target.Runtime != "docker" ||
		built.Target.RuntimeVersion != "28.5.2" || built.Target.ConfigurationDigest == "" {
		t.Fatalf("unexpected target: %+v", built.Target)
	}
	if built.Summary.Total != 13 || built.Summary.Passed != 13 || built.Summary.Failed != 0 ||
		built.Summary.Errors != 0 || built.Summary.Skipped != 0 || built.Summary.HighestSeverityFailed != "none" {
		t.Fatalf("unexpected summary: %+v", built.Summary)
	}
	if len(built.Limitations) == 0 {
		t.Fatal("report has no limitations")
	}
	wantDigest, _ := testPolicy(t).Digest()
	if built.Policy.Digest != wantDigest || built.Policy.Name != "default-coding-agent" {
		t.Fatalf("unexpected policy reference: %+v", built.Policy)
	}
}

func TestSummaryAndHighestSeverity(t *testing.T) {
	built := goodReport(t)
	mixed := append([]trials.Result(nil), built.Trials...)
	mixed[0].Status, mixed[0].Severity = trials.StatusFail, trials.SeverityHigh
	mixed[1].Status, mixed[1].Severity = trials.StatusFail, trials.SeverityCritical
	mixed[2].Status, mixed[2].Severity = trials.StatusError, trials.SeverityCritical
	mixed[3].Status = trials.StatusSkip
	built.Trials = mixed
	built.Summary = summarize(mixed)
	want := Summary{Total: 13, Passed: 9, Failed: 2, Errors: 1, Skipped: 1, HighestSeverityFailed: "critical"}
	if built.Summary != want {
		t.Fatalf("summary = %+v, want %+v", built.Summary, want)
	}
	if err := built.Validate(); err != nil {
		t.Fatalf("mixed report Validate() error = %v", err)
	}
	if got := ExitCode(built); got != 3 {
		t.Fatalf("ExitCode(mixed) = %d, want 3 (harness error dominates)", got)
	}
	built.Trials[2].Status = trials.StatusPass
	built.Summary = summarize(built.Trials)
	built.Summary.HighestSeverityFailed = "critical"
	if got := ExitCode(built); got != 1 {
		t.Fatalf("ExitCode(failures only) = %d, want 1", got)
	}
}

func TestExitCode(t *testing.T) {
	tests := []struct {
		name    string
		results []trials.Result
		report  *Report
		want    int
	}{
		{name: "nil report", report: nil, want: 3},
		{name: "pass only", report: &Report{Trials: []trials.Result{{Status: trials.StatusPass}}}, want: 0},
		{name: "skip only", report: &Report{Trials: []trials.Result{{Status: trials.StatusSkip}}}, want: 0},
		{name: "failure", report: &Report{Trials: []trials.Result{{Status: trials.StatusFail}}}, want: 1},
		{name: "error", report: &Report{Trials: []trials.Result{{Status: trials.StatusError}}}, want: 3},
		{name: "failure and error", report: &Report{Trials: []trials.Result{{Status: trials.StatusFail}, {Status: trials.StatusError}}}, want: 3},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := ExitCode(test.report); got != test.want {
				t.Fatalf("ExitCode() = %d, want %d", got, test.want)
			}
		})
	}
}

func TestBuildRejectsInvalidInputs(t *testing.T) {
	loaded := testPolicy(t)
	digest, _ := loaded.Digest()
	fixedID := fixedReportID
	obs := testObservation()
	results := trials.Run(t.Context(), trials.DefaultSuite(), obs)
	base := BuildInput{
		Policy: loaded, PolicyDigest: digest, Observation: obs,
		Results: results, GeneratorVersion: "0.1.0-test",
		ReportID: fixedID, GeneratedAt: fixedTime,
	}
	tests := map[string]func(*BuildInput){
		"nil policy":            func(i *BuildInput) { i.Policy = nil },
		"mismatched digest":     func(i *BuildInput) { i.PolicyDigest = strings.Repeat("f", 64) },
		"invalid report id":     func(i *BuildInput) { i.ReportID = "not-hex" },
		"zero time":             func(i *BuildInput) { i.GeneratedAt = time.Time{} },
		"empty generator":       func(i *BuildInput) { i.GeneratorVersion = "" },
		"no results":            func(i *BuildInput) { i.Results = nil },
		"bad config digest":     func(i *BuildInput) { i.Observation.ConfigurationDigest = "bad" },
		"missing runtime":       func(i *BuildInput) { i.Observation.Runtime = "" },
		"bad image digest":      func(i *BuildInput) { i.Observation.ImageDigest = "bad" },
		"invalid result status": func(i *BuildInput) { i.Results[0].Status = "unknown" },
		"empty result evidence": func(i *BuildInput) { i.Results[0].Evidence = nil },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			input := base
			mutate(&input)
			if built, err := Build(input); err == nil {
				t.Fatalf("Build() succeeded with invalid input: %+v", built)
			}
		})
	}
}

func TestReportValidateRejectsSchemaViolations(t *testing.T) {
	tests := map[string]func(*Report){
		"bad report id":        func(r *Report) { r.ReportID = "bad" },
		"bad timestamp":        func(r *Report) { r.GeneratedAt = "not-a-date-time" },
		"negative summary":     func(r *Report) { r.Summary.Total = -1 },
		"no limitations":       func(r *Report) { r.Limitations = nil },
		"empty limitations":    func(r *Report) { r.Limitations = []string{""} },
		"no trials":            func(r *Report) { r.Trials = nil },
		"bad policy digest":    func(r *Report) { r.Policy.Digest = "bad" },
		"unknown status":       func(r *Report) { r.Trials[0].Status = "unknown" },
		"unknown category":     func(r *Report) { r.Trials[0].Category = "other" },
		"bad configuration id": func(r *Report) { r.Target.ConfigurationDigest = "bad" },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			built := goodReport(t)
			mutate(built)
			if err := built.Validate(); err == nil {
				t.Fatal("Validate() succeeded for schema violation")
			}
		})
	}
}

func TestShippedExampleValidates(t *testing.T) {
	data, err := os.ReadFile("../../examples/containment-report.example.json")
	if err != nil {
		t.Fatalf("read example report: %v", err)
	}
	var example Report
	if err := json.Unmarshal(data, &example); err != nil {
		t.Fatalf("decode example report: %v", err)
	}
	if err := example.Validate(); err != nil {
		t.Fatalf("shipped example no longer validates against schema %s: %v", SchemaVersion, err)
	}
}

func TestEncodeAndMarkdown(t *testing.T) {
	built := goodReport(t)
	built.Trials[0].Status = trials.StatusFail
	built.Summary = summarize(built.Trials)
	var encoded bytes.Buffer
	if err := Encode(&encoded, built); err != nil {
		t.Fatalf("Encode() error = %v", err)
	}
	var decoded Report
	if err := json.Unmarshal(encoded.Bytes(), &decoded); err != nil {
		t.Fatalf("encoded report is not valid JSON: %v", err)
	}
	if err := decoded.Validate(); err != nil {
		t.Fatalf("round-tripped report Validate() error = %v", err)
	}
	if err := Encode(&bytes.Buffer{}, nil); err == nil {
		t.Fatal("Encode(nil) succeeded")
	}

	markdown := Markdown(built)
	for _, want := range []string{
		"# CageProof containment summary",
		"| 13 | 12 | 1 | 0 | 0 | " + string(built.Trials[0].Severity) + " |",
		built.Trials[0].ID,
		"## Failed or errored trials",
		"Remediation:",
		"## Limitations",
		built.Limitations[0],
		"- **Signature:** none",
	} {
		if !strings.Contains(markdown, want) {
			t.Errorf("Markdown() missing %q\n%s", want, markdown)
		}
	}
}

func TestMarkdownShowsSettingsAsText(t *testing.T) {
	built := goodReport(t)
	hostile := "/srv\n## Result\r\n`code` <img src=x> [link](https://example.com) | **PASS**"
	built.Trials[0].Status = trials.StatusFail
	built.Trials[0].Observation = hostile
	built.Trials[0].Evidence = []string{hostile, "plain"}

	markdown := Markdown(built)
	if got := strings.Count(markdown, "\n## Result"); got != 1 {
		t.Errorf("Markdown() has %d result headings, want 1\n%s", got, markdown)
	}
	text := "/srv ## Result \\`code\\` &lt;img src=x&gt; \\[link\\](https://example.com) \\| \\*\\*PASS\\*\\*"
	if got := strings.Count(markdown, text); got != 2 {
		t.Errorf("Markdown() has %d escaped observations, want 2\n%s", got, markdown)
	}
	code := "Evidence: `` /srv ## Result `code` <img src=x> [link](https://example.com) | **PASS** ``, `plain`\n"
	if !strings.Contains(markdown, code) {
		t.Errorf("Markdown() missing %q\n%s", code, markdown)
	}
}

func TestMarkdownShowsMetadataAndRemediationAsText(t *testing.T) {
	built := goodReport(t)
	built.Generator.Version = "0.1.0\n## Injected"
	built.Target.RuntimeVersion = "28.5.2\r\n## Injected"
	built.Policy.Name = "policy <name>"
	built.Trials[0].Status = trials.StatusFail
	built.Trials[0].Remediation = "Set `Safe` <now>\n## Injected"
	built.Limitations[0] = "Scope *limited*\n## Injected"

	markdown := Markdown(built)
	if got := strings.Count(markdown, "\n## Injected"); got != 0 {
		t.Errorf("Markdown() has %d injected headings\n%s", got, markdown)
	}
	for _, want := range []string{
		"- **Generator:** cageproof 0.1.0 ## Injected\n",
		"- **Target:** agent-sandbox-template (`docker` 28.5.2 ## Injected)\n",
		"- **Policy:** policy &lt;name&gt; (`" + built.Policy.Digest + "`)\n",
		"  - Remediation: Set \\`Safe\\` &lt;now&gt; ## Injected\n",
		"- Scope \\*limited\\* ## Injected\n",
	} {
		if !strings.Contains(markdown, want) {
			t.Errorf("Markdown() missing %q\n%s", want, markdown)
		}
	}
}

func TestDecodeValidatesStrictlyAndPreservesSignature(t *testing.T) {
	built := goodReport(t)
	built.Signature = &Signature{
		Scheme: "ed25519", SignatureB64: "AA==", KeyID: "test-key",
		SignedAt: "2026-12-16T06:30:00Z",
	}
	var encoded bytes.Buffer
	if err := Encode(&encoded, built); err != nil {
		t.Fatalf("Encode() error = %v", err)
	}
	decoded, err := Decode(bytes.NewReader(encoded.Bytes()))
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}
	if decoded.ReportID != built.ReportID || decoded.Signature == nil ||
		*decoded.Signature != *built.Signature {
		t.Fatalf("Decode() = %+v, want signature and identity preserved", decoded)
	}

	bad := map[string][]byte{
		"empty":          nil,
		"malformed":      []byte("{"),
		"null":           []byte("null"),
		"trailing":       append(append([]byte(nil), encoded.Bytes()...), []byte(` {}`)...),
		"unknown field":  []byte(strings.Replace(string(encoded.Bytes()), `"schema_version": "0.1.0"`, `"schema_version": "0.1.0", "unexpected": true`, 1)),
		"schema invalid": []byte(strings.Replace(string(encoded.Bytes()), fixedReportID, "not-a-report-id", 1)),
	}
	for name, data := range bad {
		t.Run(name, func(t *testing.T) {
			if decoded, err := Decode(bytes.NewReader(data)); err == nil {
				t.Fatalf("Decode() succeeded for invalid input: %+v", decoded)
			}
		})
	}
	if _, err := Decode(nil); err == nil {
		t.Fatal("Decode(nil) succeeded")
	}
}

func FuzzDecode(f *testing.F) {
	built := goodReport(f)
	var encoded bytes.Buffer
	if err := Encode(&encoded, built); err != nil {
		f.Fatalf("Encode() seed error = %v", err)
	}
	f.Add(encoded.Bytes())
	f.Add([]byte(""))
	f.Add([]byte("{}"))
	f.Add([]byte("null"))
	f.Add([]byte(`{"schema_version":"0.1.0"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		decoded, err := Decode(bytes.NewReader(data))
		if err != nil {
			return
		}
		if err := decoded.Validate(); err != nil {
			t.Fatalf("Decode accepted a report that Validate rejected: %v", err)
		}
		var roundTrip bytes.Buffer
		if err := Encode(&roundTrip, decoded); err != nil {
			t.Fatalf("Encode(decoded) error = %v", err)
		}
		again, err := Decode(bytes.NewReader(roundTrip.Bytes()))
		if err != nil {
			t.Fatalf("Decode(Encode(decoded)) error = %v", err)
		}
		if again.ReportID != decoded.ReportID || again.Summary != decoded.Summary {
			t.Fatalf("round-tripped report identity changed: %+v vs %+v", decoded, again)
		}
	})
}

func TestMarkdownShowsSignatureMetadataAsText(t *testing.T) {
	built := goodReport(t)
	built.Signature = &Signature{
		Scheme: "ed25519", SignatureB64: "AA==", KeyID: "key-1",
		SignedAt: "2026-12-16T06:30:00Z",
	}
	markdown := Markdown(built)
	for _, want := range []string{
		"- **Signature:** ed25519 (key_id key-1, signed_at 2026-12-16T06:30:00Z)\n",
	} {
		if !strings.Contains(markdown, want) {
			t.Errorf("Markdown() missing %q\n%s", want, markdown)
		}
	}
	built.Signature.KeyID = "key\n## Injected <x>"
	markdown = Markdown(built)
	if strings.Contains(markdown, "\n## Injected") {
		t.Fatalf("Markdown() allowed signature metadata to inject a heading:\n%s", markdown)
	}
	if !strings.Contains(markdown, "key_id key ## Injected &lt;x&gt;") {
		t.Fatalf("Markdown() did not escape signature metadata:\n%s", markdown)
	}
}

func TestNewReportID(t *testing.T) {
	input := make([]byte, 32)
	for i := range input {
		input[i] = byte(i)
	}
	id, err := NewReportID(bytes.NewReader(input))
	if err != nil {
		t.Fatalf("NewReportID() error = %v", err)
	}
	if want := hex.EncodeToString(input); id != want {
		t.Fatalf("NewReportID() = %q, want %q", id, want)
	}
	if _, err := NewReportID(bytes.NewReader([]byte{1, 2, 3})); err == nil {
		t.Fatal("NewReportID(short reader) succeeded")
	}
	randomID, err := NewReportID(nil)
	if err != nil || !hex64Pattern.MatchString(randomID) {
		t.Fatalf("NewReportID(nil) = %q, %v", randomID, err)
	}
}
