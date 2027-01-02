package signing

import (
	"bytes"
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	"github.com/kdsmith18542/cageproof/internal/report"
	"github.com/kdsmith18542/cageproof/internal/trials"
)

var testSignedAt = time.Date(2026, 12, 16, 6, 30, 0, 0, time.UTC)

func testReport() *report.Report {
	result := trials.Result{
		ID: "isolation.privileged-mode", Category: trials.CategoryIsolation,
		Title: "Reject privileged-mode sandboxes", Severity: trials.SeverityCritical,
		Status: trials.StatusPass, Observation: "Privileged mode was disabled.",
		DurationMS: 1, Evidence: []string{"inspect:container:test:HostConfig.Privileged=false"},
		Remediation: "Set HostConfig.Privileged to false.",
	}
	return &report.Report{
		SchemaVersion: report.SchemaVersion,
		ReportID:      strings.Repeat("1", 64),
		GeneratedAt:   "2026-12-16T06:30:00Z",
		Generator:     report.Generator{Name: report.GeneratorName, Version: "0.1.0-test"},
		Target: report.Target{
			Name: "target", Runtime: "docker", RuntimeVersion: "28.5.2",
			ConfigurationDigest: strings.Repeat("a", 64),
		},
		Policy:      report.PolicyRef{Name: "policy", Digest: strings.Repeat("b", 64)},
		Summary:     report.Summary{Total: 1, Passed: 1, HighestSeverityFailed: "none"},
		Trials:      []trials.Result{result},
		Limitations: []string{"scoped evidence"},
	}
}

func testPrivateKey(seed byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
}

func TestKeyEncodingRoundTrip(t *testing.T) {
	privateKey, publicKey, err := GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	if len(KeyID(publicKey)) != 64 {
		t.Fatalf("KeyID() = %q, want 64 hex characters", KeyID(publicKey))
	}
	privatePEM, err := EncodePrivateKeyPEM(privateKey)
	if err != nil {
		t.Fatalf("EncodePrivateKeyPEM() error = %v", err)
	}
	publicPEM, err := EncodePublicKeyPEM(publicKey)
	if err != nil {
		t.Fatalf("EncodePublicKeyPEM() error = %v", err)
	}
	if !strings.Contains(string(privatePEM), "BEGIN PRIVATE KEY") || !strings.Contains(string(publicPEM), "BEGIN PUBLIC KEY") {
		t.Fatalf("unexpected PEM labels:\n%s\n%s", privatePEM, publicPEM)
	}
	parsedPrivate, err := ParsePrivateKeyPEM(privatePEM)
	if err != nil || !bytes.Equal(parsedPrivate, privateKey) {
		t.Fatalf("ParsePrivateKeyPEM() = (%x, %v), want original key", parsedPrivate, err)
	}
	parsedPublic, err := ParsePublicKeyPEM(publicPEM)
	if err != nil || !bytes.Equal(parsedPublic, publicKey) {
		t.Fatalf("ParsePublicKeyPEM() = (%x, %v), want original key", parsedPublic, err)
	}

	if _, err := ParsePrivateKeyPEM(nil); err == nil {
		t.Fatal("ParsePrivateKeyPEM(nil) succeeded")
	}
	if _, err := ParsePrivateKeyPEM(publicPEM); err == nil {
		t.Fatal("ParsePrivateKeyPEM(public PEM) succeeded")
	}
	if _, err := ParsePublicKeyPEM(nil); err == nil {
		t.Fatal("ParsePublicKeyPEM(nil) succeeded")
	}
	if _, err := ParsePublicKeyPEM(privatePEM); err == nil {
		t.Fatal("ParsePublicKeyPEM(private PEM) succeeded")
	}
	if _, err := EncodePrivateKeyPEM(ed25519.PrivateKey{1, 2}); err == nil {
		t.Fatal("EncodePrivateKeyPEM(short key) succeeded")
	}
	if _, err := EncodePublicKeyPEM(ed25519.PublicKey{1, 2}); err == nil {
		t.Fatal("EncodePublicKeyPEM(short key) succeeded")
	}
}

func TestSignVerifyAndTampering(t *testing.T) {
	privateKey := testPrivateKey(1)
	publicKey := privateKey.Public().(ed25519.PublicKey)
	built := testReport()
	if err := Sign(built, privateKey, testSignedAt); err != nil {
		t.Fatalf("Sign() error = %v", err)
	}
	if built.Signature == nil || built.Signature.Scheme != Scheme ||
		built.Signature.KeyID != KeyID(publicKey) ||
		built.Signature.SignedAt != "2026-12-16T06:30:00Z" ||
		built.Signature.SignatureB64 == "" {
		t.Fatalf("unexpected signature: %+v", built.Signature)
	}
	if err := Verify(built, publicKey); err != nil {
		t.Fatalf("Verify() error = %v", err)
	}

	wrongKey := testPrivateKey(2).Public().(ed25519.PublicKey)
	if err := Verify(built, wrongKey); err == nil {
		t.Fatal("Verify() succeeded with the wrong public key")
	}

	unsigned := testReport()
	if err := Verify(unsigned, publicKey); err == nil || !strings.Contains(err.Error(), "no signature") {
		t.Fatalf("Verify(unsigned) error = %v", err)
	}

	tamperCases := map[string]func(*report.Report){
		"report id": func(r *report.Report) { r.ReportID = strings.Repeat("2", 64) },
		"trial status": func(r *report.Report) {
			r.Trials[0].Status = trials.StatusFail
			r.Summary = report.Summary{Total: 1, Failed: 1, HighestSeverityFailed: "critical"}
		},
		"trial evidence": func(r *report.Report) { r.Trials[0].Evidence = []string{"changed"} },
		"limitation":     func(r *report.Report) { r.Limitations = []string{"changed"} },
		"key id":         func(r *report.Report) { r.Signature.KeyID = strings.Repeat("f", 64) },
		"signed at":      func(r *report.Report) { r.Signature.SignedAt = "2026-12-17T06:30:00Z" },
		"scheme":         func(r *report.Report) { r.Signature.Scheme = "cosign" },
		"signature":      func(r *report.Report) { r.Signature.SignatureB64 = "AAAA" },
	}
	for name, mutate := range tamperCases {
		t.Run(name, func(t *testing.T) {
			tampered := testReport()
			if err := Sign(tampered, privateKey, testSignedAt); err != nil {
				t.Fatalf("Sign() setup error = %v", err)
			}
			mutate(tampered)
			if err := Verify(tampered, publicKey); err == nil {
				t.Fatal("Verify() succeeded for a tampered report")
			}
		})
	}
}

func TestSignRejectsInvalidInputs(t *testing.T) {
	privateKey := testPrivateKey(1)
	if err := Sign(nil, privateKey, testSignedAt); err == nil {
		t.Fatal("Sign(nil) succeeded")
	}
	if err := Sign(testReport(), ed25519.PrivateKey{1, 2}, testSignedAt); err == nil {
		t.Fatal("Sign(short key) succeeded")
	}
	if err := Sign(testReport(), privateKey, time.Time{}); err == nil {
		t.Fatal("Sign(zero time) succeeded")
	}
	invalid := testReport()
	invalid.ReportID = "bad"
	if err := Sign(invalid, privateKey, testSignedAt); err == nil {
		t.Fatal("Sign(invalid report) succeeded")
	}
	if verifyErr := Verify(nil, privateKey.Public().(ed25519.PublicKey)); verifyErr == nil {
		t.Fatal("Verify(nil) succeeded")
	}
	if verifyErr := Verify(testReport(), ed25519.PublicKey{1, 2}); verifyErr == nil {
		t.Fatal("Verify(short public key) succeeded")
	}
}
