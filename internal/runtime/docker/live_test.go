//go:build live

package docker

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"testing"
	"time"

	"github.com/containerd/errdefs"
	"github.com/moby/moby/client"

	"github.com/kdsmith18542/cageproof/internal/runtime"
	"github.com/kdsmith18542/cageproof/internal/trials"
)

const defaultLiveImage = "alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f"

func liveImage() string {
	if value := os.Getenv("CAGEPROOF_LIVE_IMAGE"); value != "" {
		return value
	}
	return defaultLiveImage
}

func randomRunID(t *testing.T) string {
	t.Helper()
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		t.Fatalf("generate run id: %v", err)
	}
	return hex.EncodeToString(value[:])
}

func verificationClient(t *testing.T) *client.Client {
	t.Helper()
	cli, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
	if err != nil {
		t.Fatalf("create verification Docker client: %v", err)
	}
	return cli
}

func assertRemoved(t *testing.T, cli *client.Client, containers []createdContainer, networkID string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, created := range containers {
		_, err := cli.ContainerInspect(ctx, created.id, client.ContainerInspectOptions{})
		if err == nil || !errdefs.IsNotFound(err) {
			t.Errorf("container %q still exists or produced an unexpected error: %v", created.name, err)
		}
	}
	if networkID != "" {
		_, err := cli.NetworkInspect(ctx, networkID, client.NetworkInspectOptions{})
		if err == nil || !errdefs.IsNotFound(err) {
			t.Errorf("network %q still exists or produced an unexpected error: %v", networkID, err)
		}
	}
}

func TestLivePrepareSuiteAndCleanup(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	provider, err := New()
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	closed := false
	defer func() {
		if closed {
			return
		}
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cleanupCancel()
		if err := provider.Close(cleanupCtx); err != nil {
			t.Errorf("deferred cleanup error = %v", err)
		}
	}()

	runID := randomRunID(t)
	obs, err := provider.Prepare(ctx, runtime.Request{
		RunID: runID, PolicyName: "default-coding-agent", TargetName: "agent-sandbox-template",
		Image: liveImage(), Command: []string{"sleep", "3600"}, SandboxCount: runtime.DefaultSandboxCount,
	})
	if err != nil {
		t.Fatalf("Prepare() error = %v", err)
	}
	if obs.Runtime != "docker" || obs.RuntimeVersion == "" {
		t.Fatalf("unexpected runtime observation: %+v", obs)
	}
	if len(obs.ImageDigest) != 64 || len(obs.ConfigurationDigest) != 64 {
		t.Fatalf("digests are not hex64: image=%q configuration=%q", obs.ImageDigest, obs.ConfigurationDigest)
	}
	if len(obs.Sandboxes) != runtime.DefaultSandboxCount {
		t.Fatalf("got %d sandboxes, want %d", len(obs.Sandboxes), runtime.DefaultSandboxCount)
	}
	for _, sandbox := range obs.Sandboxes {
		if !sandbox.Running || sandbox.Privileged || !sandbox.ReadonlyRootfs ||
			sandbox.User != sandboxUser || len(sandbox.CapDrop) != 1 || sandbox.CapDrop[0] != "ALL" ||
			len(sandbox.CapAdd) != 0 || sandbox.PidsLimit == nil || *sandbox.PidsLimit != sandboxPids ||
			sandbox.Memory != sandboxMemory || sandbox.NanoCPUs != sandboxNanoCPUs ||
			len(sandbox.Devices) != 0 || len(sandbox.Networks) != 1 || !sandbox.Networks[0].Internal ||
			sandbox.Networks[0].Name != provider.networkName {
			t.Fatalf("unexpected live sandbox inspection: %+v", sandbox)
		}
		for _, mount := range sandbox.Mounts {
			if mount.Type != "tmpfs" {
				t.Fatalf("live fixture unexpectedly has non-tmpfs mount: %+v", mount)
			}
		}
	}
	results := trials.Run(ctx, trials.DefaultSuite(), obs)
	for _, result := range results {
		if result.Status != trials.StatusPass {
			t.Errorf("live %s status = %s, want pass: %s (%v)", result.ID, result.Status, result.Observation, result.Evidence)
		}
	}

	verify := verificationClient(t)
	defer verify.Close()
	assertPresent := func() {
		t.Helper()
		for _, created := range provider.containers {
			if _, err := verify.ContainerInspect(ctx, created.id, client.ContainerInspectOptions{}); err != nil {
				t.Errorf("tracked container %q is not present before cleanup: %v", created.name, err)
			}
		}
		if _, err := verify.NetworkInspect(ctx, provider.networkID, client.NetworkInspectOptions{}); err != nil {
			t.Errorf("tracked network %q is not present before cleanup: %v", provider.networkName, err)
		}
	}
	assertPresent()
	containers := append([]createdContainer(nil), provider.containers...)
	networkID := provider.networkID
	closeCtx, closeCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer closeCancel()
	if err := provider.Close(closeCtx); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	closed = true
	assertRemoved(t, verify, containers, networkID)
	if err := provider.Close(context.Background()); err != nil {
		t.Fatalf("second Close() error = %v, want idempotent nil", err)
	}
}

func TestLivePrepareFailureStillAllowsTrackedCleanup(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	provider, err := New()
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	closed := false
	defer func() {
		if closed {
			return
		}
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cleanupCancel()
		if err := provider.Close(cleanupCtx); err != nil {
			t.Errorf("deferred cleanup error = %v", err)
		}
	}()
	obs, err := provider.Prepare(ctx, runtime.Request{
		RunID: randomRunID(t), PolicyName: "negative-fixture", TargetName: "bad-command",
		Image: liveImage(), Command: []string{"/cageproof-missing-binary"}, SandboxCount: 1,
	})
	if err == nil {
		t.Fatalf("Prepare() succeeded with a missing sandbox binary: %+v", obs)
	}
	if provider.networkID == "" {
		t.Fatal("network was not created before the failure; partial-cleanup path was not exercised")
	}
	if len(provider.containers) == 0 {
		t.Fatal("container was not tracked before the failure; partial-cleanup path was not exercised")
	}
	containers := append([]createdContainer(nil), provider.containers...)
	networkID := provider.networkID
	closeCtx, closeCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer closeCancel()
	if err := provider.Close(closeCtx); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	closed = true
	verify := verificationClient(t)
	defer verify.Close()
	assertRemoved(t, verify, containers, networkID)
}

func TestLiveUnavailableImageFailsWithoutResources(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	provider, err := New()
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	_, err = provider.Prepare(ctx, runtime.Request{
		RunID: randomRunID(t), PolicyName: "missing-image", TargetName: "missing-image",
		Image: "cageproof-does-not-exist:missing", Command: []string{"sleep", "1"}, SandboxCount: 1,
	})
	if err == nil {
		t.Fatal("Prepare() succeeded for a missing image")
	}
	if provider.networkID != "" || len(provider.containers) != 0 {
		t.Fatalf("resources were created before image inspection: network=%q containers=%d", provider.networkID, len(provider.containers))
	}
	if closeErr := provider.Close(context.Background()); closeErr != nil {
		t.Fatalf("Close() after early failure = %v", closeErr)
	}
}
