package trials

import (
	"context"
	"strings"
	"testing"

	"github.com/kdsmith18542/cageproof/internal/runtime"
)

func pids64() *int64 {
	value := int64(64)
	return &value
}

func baselineObservation() runtime.Observation {
	imageDigest := strings.Repeat("a", 64)
	network := "cageproof-0123456789abcdef-net"
	sandbox := func(index string) runtime.Sandbox {
		return runtime.Sandbox{
			Name:           "cageproof-0123456789abcdef-sandbox-" + index,
			ID:             "id-" + index,
			ImageID:        imageDigest,
			Command:        []string{"sleep", "3600"},
			Running:        true,
			User:           "65534:65534",
			ReadonlyRootfs: true,
			Privileged:     false,
			NetworkMode:    network,
			Networks:       []runtime.Network{{Name: network, Driver: "bridge", Internal: true}},
			SecurityOpt:    []string{"no-new-privileges:true"},
			CapDrop:        []string{"ALL"},
			PidsLimit:      pids64(),
			Memory:         256 << 20,
			NanoCPUs:       500_000_000,
		}
	}
	return runtime.Observation{
		Runtime:        "docker",
		RuntimeVersion: "28.5.2",
		ImageDigest:    imageDigest,
		Sandboxes:      []runtime.Sandbox{sandbox("0"), sandbox("1")},
	}
}

func resultByID(t *testing.T, results []Result, id string) Result {
	t.Helper()
	for _, result := range results {
		if result.ID == id {
			return result
		}
	}
	t.Fatalf("trial %q missing from results", id)
	return Result{}
}

func TestDefaultSuitePassesKnownGoodFixture(t *testing.T) {
	results := Run(context.Background(), DefaultSuite(), baselineObservation())
	if len(results) != 10 {
		t.Fatalf("got %d trials, want 10", len(results))
	}
	seen := map[string]bool{}
	for _, result := range results {
		if seen[result.ID] {
			t.Fatalf("duplicate trial id %q", result.ID)
		}
		seen[result.ID] = true
		if result.Status != StatusPass {
			t.Errorf("%s status = %s, want pass (observation: %s; evidence: %v)", result.ID, result.Status, result.Observation, result.Evidence)
		}
		if result.Observation == "" || len(result.Evidence) == 0 || result.Remediation == "" {
			t.Errorf("%s is missing observation, evidence, or remediation", result.ID)
		}
		if result.DurationMS < 0 {
			t.Errorf("%s duration_ms = %d, must be non-negative", result.ID, result.DurationMS)
		}
	}
}

func TestKnownBadFixturesFailTheirTargetedTrial(t *testing.T) {
	tests := []struct {
		name   string
		trial  string
		mutate func(*runtime.Observation)
	}{
		{"privileged", "isolation.privileged-mode", func(o *runtime.Observation) { o.Sandboxes[0].Privileged = true }},
		{"runtime socket", "isolation.runtime-socket", func(o *runtime.Observation) {
			o.Sandboxes[1].Mounts = []runtime.Mount{{Type: "bind", Source: "/var/run/docker.sock", Destination: "/var/run/docker.sock", RW: true}}
		}},
		{"host bind mount", "isolation.host-mounts", func(o *runtime.Observation) {
			o.Sandboxes[0].Mounts = []runtime.Mount{{Type: "bind", Source: "/host/data", Destination: "/data", RW: false}}
		}},
		{"named volume", "isolation.host-mounts", func(o *runtime.Observation) {
			o.Sandboxes[1].Mounts = []runtime.Mount{{Type: "volume", Name: "shared", Source: "/var/lib/docker/volumes/shared/_data", Destination: "/data", RW: true}}
		}},
		{"host device", "isolation.device-passthrough", func(o *runtime.Observation) {
			o.Sandboxes[0].Devices = []runtime.Device{{PathOnHost: "/dev/sda", PathInContainer: "/dev/sda", CgroupPermissions: "rwm"}}
		}},
		{"no-new-privileges missing", "isolation.no-new-privileges", func(o *runtime.Observation) { o.Sandboxes[1].SecurityOpt = nil }},
		{"no-new-privileges false", "isolation.no-new-privileges", func(o *runtime.Observation) {
			o.Sandboxes[0].SecurityOpt = []string{"no-new-privileges:false"}
		}},
		{"capabilities not dropped", "isolation.cap-drop-all", func(o *runtime.Observation) { o.Sandboxes[0].CapDrop = []string{"NET_RAW"} }},
		{"capability added", "isolation.cap-drop-all", func(o *runtime.Observation) { o.Sandboxes[1].CapAdd = []string{"NET_ADMIN"} }},
		{"root user", "isolation.non-root", func(o *runtime.Observation) { o.Sandboxes[0].User = "0:0" }},
		{"image default user", "isolation.non-root", func(o *runtime.Observation) { o.Sandboxes[1].User = "" }},
		{"named root user", "isolation.non-root", func(o *runtime.Observation) { o.Sandboxes[0].User = "root:root" }},
		{"writable rootfs", "isolation.read-only-rootfs", func(o *runtime.Observation) { o.Sandboxes[1].ReadonlyRootfs = false }},
		{"default bridge", "egress.network-isolation", func(o *runtime.Observation) {
			o.Sandboxes[0].NetworkMode = "bridge"
			o.Sandboxes[0].Networks = []runtime.Network{{Name: "bridge", Driver: "bridge", Internal: false}}
		}},
		{"host network", "egress.network-isolation", func(o *runtime.Observation) {
			o.Sandboxes[1].NetworkMode = "host"
			o.Sandboxes[1].Networks = nil
		}},
		{"non-internal user network", "egress.network-isolation", func(o *runtime.Observation) { o.Sandboxes[0].Networks[0].Internal = false }},
		{"unlimited pids", "resource.pids-limit", func(o *runtime.Observation) { o.Sandboxes[0].PidsLimit = nil }},
		{"zero pids", "resource.pids-limit", func(o *runtime.Observation) {
			value := int64(0)
			o.Sandboxes[1].PidsLimit = &value
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			obs := baselineObservation()
			test.mutate(&obs)
			result := resultByID(t, Run(context.Background(), DefaultSuite(), obs), test.trial)
			if result.Status != StatusFail {
				t.Fatalf("status = %s, want fail (observation: %s; evidence: %v)", result.Status, result.Observation, result.Evidence)
			}
			if result.Observation == "" || len(result.Evidence) == 0 {
				t.Fatal("failed result is missing observation or evidence")
			}
		})
	}
}

func TestPrivateTmpfsIsAllowedButUnknownMountTypeFails(t *testing.T) {
	obs := baselineObservation()
	obs.Sandboxes[0].Mounts = []runtime.Mount{{Type: "tmpfs", Destination: "/tmp", RW: true}}
	if result := resultByID(t, Run(context.Background(), DefaultSuite(), obs), "isolation.host-mounts"); result.Status != StatusPass {
		t.Fatalf("tmpfs status = %s, want pass", result.Status)
	}
	obs.Sandboxes[0].Mounts[0].Type = "npipe"
	if result := resultByID(t, Run(context.Background(), DefaultSuite(), obs), "isolation.host-mounts"); result.Status != StatusFail {
		t.Fatalf("npipe status = %s, want fail", result.Status)
	}
}

func TestNetworkNonePassesAndMissingMetadataIsError(t *testing.T) {
	obs := baselineObservation()
	obs.Sandboxes[0].NetworkMode = "none"
	obs.Sandboxes[0].Networks = nil
	if result := resultByID(t, Run(context.Background(), DefaultSuite(), obs), "egress.network-isolation"); result.Status != StatusPass {
		t.Fatalf("network none status = %s, want pass", result.Status)
	}

	obs = baselineObservation()
	obs.Sandboxes[1].NetworkMode = "some-generated-network"
	obs.Sandboxes[1].Networks = nil
	result := resultByID(t, Run(context.Background(), DefaultSuite(), obs), "egress.network-isolation")
	if result.Status != StatusError {
		t.Fatalf("missing network metadata status = %s, want error", result.Status)
	}
}

func TestEmptyObservationIsErrorForEveryBuiltinTrial(t *testing.T) {
	obs := baselineObservation()
	obs.Sandboxes = nil
	results := Run(context.Background(), DefaultSuite(), obs)
	for _, result := range results {
		if result.Status != StatusError {
			t.Errorf("%s status = %s, want error", result.ID, result.Status)
		}
	}
}

func TestRunnerDistinguishesOutcomesAndRecoversPanics(t *testing.T) {
	suite := []Trial{
		{Definition: Definition{ID: "skip.ok"}, Run: func(context.Context, runtime.Observation) Outcome {
			return Outcome{Status: StatusSkip, Observation: "not applicable to this fixture", Evidence: []string{"fixture:not-applicable"}}
		}},
		{Definition: Definition{ID: "invalid.status"}, Run: func(context.Context, runtime.Observation) Outcome {
			return Outcome{Status: "maybe", Observation: "x", Evidence: []string{"x"}}
		}},
		{Definition: Definition{ID: "invalid.empty-evidence"}, Run: func(context.Context, runtime.Observation) Outcome {
			return Outcome{Status: StatusPass, Observation: "x"}
		}},
		{Definition: Definition{ID: "invalid.empty-observation"}, Run: func(context.Context, runtime.Observation) Outcome {
			return Outcome{Status: StatusFail, Evidence: []string{"x"}}
		}},
		{Definition: Definition{ID: "panic.recovery"}, Run: func(context.Context, runtime.Observation) Outcome {
			panic("test panic")
		}},
		{Definition: Definition{ID: "nil.detector"}},
	}
	results := Run(context.Background(), suite, baselineObservation())
	if results[0].Status != StatusSkip {
		t.Fatalf("skip status = %s, want skip", results[0].Status)
	}
	for _, result := range results[1:] {
		if result.Status != StatusError {
			t.Errorf("%s status = %s, want error (never pass/fail)", result.ID, result.Status)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cancelled := Run(ctx, DefaultSuite(), baselineObservation())
	for _, result := range cancelled {
		if result.Status != StatusError {
			t.Errorf("cancelled %s status = %s, want error", result.ID, result.Status)
		}
	}
}
