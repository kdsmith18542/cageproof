//go:build live

package docker

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/client"

	"github.com/kdsmith18542/cageproof/internal/report"
	"github.com/kdsmith18542/cageproof/internal/runner"
	"github.com/kdsmith18542/cageproof/internal/runtime"
	"github.com/kdsmith18542/cageproof/internal/trials"
)

const plantedSecret = "cageproof-planted-secret"

// liveTarget creates containers that stand in for a user's own sandboxes.
type liveTarget struct {
	t       *testing.T
	cli     *client.Client
	runID   string
	imageID string
	network string
}

func newLiveTarget(t *testing.T) *liveTarget {
	t.Helper()
	target := &liveTarget{t: t, cli: verificationClient(t), runID: randomRunID(t)}
	t.Cleanup(func() { _ = target.cli.Close() })
	image, err := target.cli.ImageInspect(t.Context(), liveImage())
	if err != nil {
		t.Fatalf("inspect live image: %v", err)
	}
	target.imageID = image.ID
	target.network = target.createNetwork("internal", true)
	return target
}

func (l *liveTarget) createNetwork(suffix string, internal bool) string {
	l.t.Helper()
	name := "cageproof-live-" + l.runID + "-" + suffix
	options := networkOptions(l.runID)
	options.Internal = internal
	if _, err := l.cli.NetworkCreate(l.t.Context(), name, options); err != nil {
		l.t.Fatalf("create network %q: %v", name, err)
	}
	l.t.Cleanup(func() {
		if _, err := l.cli.NetworkRemove(context.Background(), name, client.NetworkRemoveOptions{}); err != nil {
			l.t.Errorf("remove network %q: %v", name, err)
		}
	})
	return name
}

// start runs a hardened container after applying mutate to its settings.
func (l *liveTarget) start(suffix string, mutate func(*container.Config, *container.HostConfig)) string {
	l.t.Helper()
	name := "cageproof-live-" + l.runID + "-" + suffix
	config, hostConfig, _ := containerSpec(runtime.Request{
		RunID: l.runID, Command: []string{"sh", "-c", "sleep 3600 # " + plantedSecret},
	}, l.imageID, l.network, name)
	config.Env = []string{"API_TOKEN=" + plantedSecret}
	config.Labels["note"] = plantedSecret
	if mutate != nil {
		mutate(config, hostConfig)
	}
	created, err := l.cli.ContainerCreate(l.t.Context(), client.ContainerCreateOptions{Config: config, HostConfig: hostConfig, Name: name})
	if err != nil {
		l.t.Fatalf("create %q: %v", name, err)
	}
	l.t.Cleanup(func() {
		if _, err := l.cli.ContainerRemove(context.Background(), created.ID, client.ContainerRemoveOptions{Force: true, RemoveVolumes: true}); err != nil {
			l.t.Errorf("remove %q: %v", name, err)
		}
	})
	if _, err := l.cli.ContainerStart(l.t.Context(), created.ID, client.ContainerStartOptions{}); err != nil {
		l.t.Fatalf("start %q: %v", name, err)
	}
	return name
}

// snapshot returns Docker's full description of a container.
func (l *liveTarget) snapshot(name string) string {
	l.t.Helper()
	inspected, err := l.cli.ContainerInspect(l.t.Context(), name, client.ContainerInspectOptions{})
	if err != nil {
		l.t.Fatalf("snapshot %q: %v", name, err)
	}
	encoded, err := json.Marshal(inspected.Container)
	if err != nil {
		l.t.Fatalf("encode snapshot: %v", err)
	}
	return string(encoded)
}

// inspect runs the same path as the CLI and checks that it changed nothing and
// kept the planted secret out of both report formats.
func (l *liveTarget) inspect(names ...string) *report.Report {
	l.t.Helper()
	before := make([]string, 0, len(names))
	for _, name := range names {
		before = append(before, l.snapshot(name))
	}
	inspector, err := NewInspector()
	if err != nil {
		l.t.Fatalf("NewInspector() error = %v", err)
	}
	built, err := runner.Inspect(l.t.Context(), runner.Config{
		Provider: inspector, TargetName: "live", Containers: names,
		GeneratorVersion: "0.1.0-live", ReportID: strings.Repeat("c", 64), Now: time.Now(),
	})
	if err != nil {
		l.t.Fatalf("Inspect(%v) error = %v", names, err)
	}
	for index, name := range names {
		if after := l.snapshot(name); after != before[index] {
			l.t.Errorf("container %q changed during inspection:\nbefore: %s\nafter:  %s", name, before[index], after)
		}
	}
	var encoded bytes.Buffer
	if err := report.Encode(&encoded, built); err != nil {
		l.t.Fatalf("Encode() error = %v", err)
	}
	if strings.Contains(encoded.String()+report.Markdown(built), plantedSecret) {
		l.t.Error("the report contains a value from the container's environment, labels, or command")
	}
	return built
}

// notPassed returns the IDs of the trials with any status other than pass.
func notPassed(built *report.Report) []string {
	ids := []string{}
	for _, result := range built.Trials {
		if result.Status != trials.StatusPass {
			ids = append(ids, result.ID)
		}
	}
	return ids
}

func TestLiveInspectPassesHardenedContainers(t *testing.T) {
	target := newLiveTarget(t)
	hardened := target.start("hardened", nil)
	offline := target.start("offline", func(_ *container.Config, host *container.HostConfig) {
		host.NetworkMode = "none"
		host.Tmpfs = nil
		host.Mounts = []mount.Mount{{Type: mount.TypeTmpfs, Target: "/work"}}
	})
	built := target.inspect(hardened, offline)
	if failed := notPassed(built); len(failed) != 0 {
		t.Fatalf("hardened containers did not pass %v: %+v", failed, built.Trials)
	}
	if report.ExitCode(built) != 0 {
		t.Fatalf("ExitCode = %d, want 0", report.ExitCode(built))
	}
}

func TestLiveInspectFailsMisconfiguredContainers(t *testing.T) {
	target := newLiveTarget(t)
	external := target.createNetwork("external", false)
	bind := func(source, destination string) func(*container.Config, *container.HostConfig) {
		return func(_ *container.Config, host *container.HostConfig) {
			host.Mounts = []mount.Mount{{Type: mount.TypeBind, Source: source, Target: destination, ReadOnly: true}}
		}
	}
	option := func(options ...string) func(*container.Config, *container.HostConfig) {
		return func(_ *container.Config, host *container.HostConfig) {
			host.SecurityOpt = append(host.SecurityOpt, options...)
		}
	}
	tests := []struct {
		name   string
		mutate func(*container.Config, *container.HostConfig)
		want   []string
	}{
		{"privileged", func(_ *container.Config, host *container.HostConfig) { host.Privileged = true },
			[]string{"isolation.privileged-mode", "isolation.device-passthrough", "isolation.cap-drop-all", "isolation.security-profiles"}},
		{"socket", bind("/var/run/docker.sock", "/etc/motd"), []string{"isolation.runtime-socket", "isolation.host-mounts"}},
		{"socket-directory", bind("/var/run", "/mnt"), []string{"isolation.runtime-socket", "isolation.host-mounts"}},
		{"bind", bind("/etc", "/mnt"), []string{"isolation.host-mounts"}},
		{"volume", func(_ *container.Config, host *container.HostConfig) {
			host.Mounts = []mount.Mount{{Type: mount.TypeVolume, Target: "/data"}}
		}, []string{"isolation.host-mounts"}},
		{"device", func(_ *container.Config, host *container.HostConfig) {
			host.Devices = []container.DeviceMapping{{PathOnHost: "/dev/null", PathInContainer: "/dev/host-null", CgroupPermissions: "r"}}
		}, []string{"isolation.device-passthrough"}},
		{"device-rule", func(_ *container.Config, host *container.HostConfig) {
			host.DeviceCgroupRules = []string{"c 1:3 r"}
		}, []string{"isolation.device-passthrough"}},
		{"new-privileges", option("no-new-privileges:false"), []string{"isolation.no-new-privileges"}},
		{"capability", func(_ *container.Config, host *container.HostConfig) { host.CapAdd = []string{"NET_RAW"} }, []string{"isolation.cap-drop-all"}},
		{"root", func(config *container.Config, _ *container.HostConfig) { config.User = "+0" }, []string{"isolation.non-root"}},
		{"root-group", func(config *container.Config, _ *container.HostConfig) { config.User = "65534:0" }, []string{"isolation.non-root"}},
		{"supplementary-group", func(_ *container.Config, host *container.HostConfig) { host.GroupAdd = []string{"0"} }, []string{"isolation.non-root"}},
		{"image-user", func(config *container.Config, _ *container.HostConfig) { config.User = "" }, []string{"isolation.non-root"}},
		{"host-pid", func(_ *container.Config, host *container.HostConfig) { host.PidMode = "host" },
			// Docker also disables SELinux labels for host PID and IPC namespaces.
			[]string{"isolation.namespace-sharing", "isolation.security-profiles"}},
		{"host-uts", func(_ *container.Config, host *container.HostConfig) { host.UTSMode = "host" }, []string{"isolation.namespace-sharing"}},
		{"host-cgroup-ns", func(_ *container.Config, host *container.HostConfig) { host.CgroupnsMode = "host" }, []string{"isolation.namespace-sharing"}},
		{"seccomp", option("seccomp=unconfined"), []string{"isolation.security-profiles"}},
		{"system-paths", func(_ *container.Config, host *container.HostConfig) {
			host.MaskedPaths, host.ReadonlyPaths = []string{}, []string{}
		}, []string{"isolation.security-profiles"}},
		{"writable", func(_ *container.Config, host *container.HostConfig) { host.ReadonlyRootfs = false }, []string{"isolation.read-only-rootfs"}},
		{"bridge", func(_ *container.Config, host *container.HostConfig) { host.NetworkMode = "bridge" }, []string{"egress.network-isolation"}},
		{"external", func(_ *container.Config, host *container.HostConfig) {
			host.NetworkMode = container.NetworkMode(external)
		}, []string{"egress.network-isolation"}},
		{"host-network", func(_ *container.Config, host *container.HostConfig) { host.NetworkMode = "host" }, []string{"egress.network-isolation"}},
		{"pids", func(_ *container.Config, host *container.HostConfig) { host.PidsLimit = nil }, []string{"resource.pids-limit"}},
		{"memory", func(_ *container.Config, host *container.HostConfig) { host.Memory = 0 }, []string{"resource.memory-cpu-limits"}},
		{"cpu", func(_ *container.Config, host *container.HostConfig) { host.NanoCPUs = 0 }, []string{"resource.memory-cpu-limits"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			scoped := *target
			scoped.t = t
			built := scoped.inspect(scoped.start(test.name, test.mutate))
			if got := notPassed(built); !slices.Equal(got, test.want) {
				t.Fatalf("trials that did not pass = %v, want %v: %+v", got, test.want, built.Trials)
			}
			if report.ExitCode(built) != 1 {
				t.Fatalf("ExitCode = %d, want 1", report.ExitCode(built))
			}
		})
	}
}

func TestLiveInspectRejectsMissingAndStoppedContainers(t *testing.T) {
	target := newLiveTarget(t)
	stopped := target.start("stopped", nil)
	timeout := 0
	if _, err := target.cli.ContainerStop(t.Context(), stopped, client.ContainerStopOptions{Timeout: &timeout}); err != nil {
		t.Fatalf("stop container: %v", err)
	}
	for name, want := range map[string]string{stopped: "not running", stopped + "-missing": "inspect container"} {
		inspector, err := NewInspector()
		if err != nil {
			t.Fatalf("NewInspector() error = %v", err)
		}
		_, err = inspector.Prepare(t.Context(), runtime.Request{Containers: []string{name}})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Prepare(%q) error = %v, want %q", name, err, want)
		}
		_ = inspector.Close(t.Context())
	}
}
