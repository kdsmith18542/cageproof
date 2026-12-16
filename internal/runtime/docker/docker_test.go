package docker

import (
	"testing"

	"github.com/kdsmith18542/cageproof/internal/runtime"
)

const testImageID = "sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f"

func TestNetworkOptionsAreInternalAndLabeled(t *testing.T) {
	const runID = "0123456789abcdef"
	options := networkOptions(runID)
	if !options.Internal {
		t.Fatal("test network must be Internal")
	}
	if options.Driver != "bridge" {
		t.Fatalf("driver = %q, want bridge", options.Driver)
	}
	if options.EnableIPv6 == nil || *options.EnableIPv6 {
		t.Fatalf("EnableIPv6 = %v, want explicit false", options.EnableIPv6)
	}
	if options.Labels[labelManaged] != "true" || options.Labels[labelRunID] != runID || options.Labels[labelRole] != "network" {
		t.Fatalf("unexpected labels: %v", options.Labels)
	}
	if got := networkName(runID); got != "cageproof-0123456789abcdef-net" {
		t.Fatalf("networkName() = %q", got)
	}
	if got := sandboxName(runID, 1); got != "cageproof-0123456789abcdef-sandbox-1" {
		t.Fatalf("sandboxName() = %q", got)
	}
}

func TestContainerSpecIsHardenedAndDoesNotExposeInsecureKnobs(t *testing.T) {
	const (
		runID         = "0123456789abcdef"
		privateNet    = "cageproof-0123456789abcdef-net"
		sandbox       = "cageproof-0123456789abcdef-sandbox-0"
		imageID       = testImageID
		expectedUser  = "65534:65534"
		expectedPids  = int64(64)
		expectedMem   = int64(256 << 20)
		expectedNanos = int64(500_000_000)
	)
	request := runtime.Request{
		RunID:        runID,
		PolicyName:   "default-coding-agent",
		TargetName:   "agent-sandbox-template",
		Image:        "alpine:3.22",
		Command:      []string{"sleep", "3600"},
		SandboxCount: 2,
	}
	config, hostConfig, networkingConfig := containerSpec(request, imageID, privateNet, sandbox)
	if config.Image != imageID || config.User != expectedUser {
		t.Fatalf("unexpected image/user: %q / %q", config.Image, config.User)
	}
	if len(config.Cmd) != 2 || config.Cmd[0] != "sleep" || config.Cmd[1] != "3600" {
		t.Fatalf("unexpected command: %#v", config.Cmd)
	}
	if len(config.Env) != 0 {
		t.Fatalf("container must not inherit host environment: %#v", config.Env)
	}
	if config.Labels[labelManaged] != "true" || config.Labels[labelRunID] != runID || config.Labels[labelRole] != "sandbox" {
		t.Fatalf("unexpected labels: %v", config.Labels)
	}
	if hostConfig.Privileged {
		t.Fatal("container is privileged")
	}
	if !hostConfig.ReadonlyRootfs {
		t.Fatal("container root filesystem is not read-only")
	}
	if hostConfig.AutoRemove {
		t.Fatal("AutoRemove must stay false so inspection and tracked cleanup are reliable")
	}
	if hostConfig.NetworkMode != "cageproof-0123456789abcdef-net" {
		t.Fatalf("NetworkMode = %q, want private network", hostConfig.NetworkMode)
	}
	if len(hostConfig.CapDrop) != 1 || hostConfig.CapDrop[0] != "ALL" {
		t.Fatalf("CapDrop = %#v, want [ALL]", hostConfig.CapDrop)
	}
	if len(hostConfig.CapAdd) != 0 {
		t.Fatalf("CapAdd = %#v, want none", hostConfig.CapAdd)
	}
	if len(hostConfig.SecurityOpt) != 1 || hostConfig.SecurityOpt[0] != "no-new-privileges:true" {
		t.Fatalf("SecurityOpt = %#v, want no-new-privileges:true", hostConfig.SecurityOpt)
	}
	if hostConfig.PidsLimit == nil || *hostConfig.PidsLimit != expectedPids {
		t.Fatalf("PidsLimit = %v, want %d", hostConfig.PidsLimit, expectedPids)
	}
	if hostConfig.Memory != expectedMem || hostConfig.NanoCPUs != expectedNanos {
		t.Fatalf("resource limits = memory %d, nanocpus %d", hostConfig.Memory, hostConfig.NanoCPUs)
	}
	if hostConfig.Binds != nil || hostConfig.Mounts != nil || hostConfig.Devices != nil || hostConfig.PortBindings != nil {
		t.Fatalf("unexpected host exposure: binds=%v mounts=%v devices=%v ports=%v",
			hostConfig.Binds, hostConfig.Mounts, hostConfig.Devices, hostConfig.PortBindings)
	}
	if len(hostConfig.Tmpfs) != 1 || hostConfig.Tmpfs["/tmp"] == "" {
		t.Fatalf("Tmpfs = %v, want only a private /tmp", hostConfig.Tmpfs)
	}
	if hostConfig.PidMode != "" || hostConfig.IpcMode != "" || hostConfig.UTSMode != "" || hostConfig.UsernsMode != "" {
		t.Fatalf("namespace modes must remain private defaults: pid=%q ipc=%q uts=%q user=%q",
			hostConfig.PidMode, hostConfig.IpcMode, hostConfig.UTSMode, hostConfig.UsernsMode)
	}
	if networkingConfig == nil || len(networkingConfig.EndpointsConfig) != 1 {
		t.Fatalf("networking config = %#v, want exactly the private network", networkingConfig)
	}
	endpoint, ok := networkingConfig.EndpointsConfig[privateNet]
	if !ok || endpoint == nil || len(endpoint.Aliases) != 1 || endpoint.Aliases[0] != sandbox {
		t.Fatalf("unexpected private endpoint config: %#v", networkingConfig.EndpointsConfig)
	}
	if config.Cmd[0] != request.Command[0] {
		t.Fatal("unexpected command ordering")
	}
	config.Cmd[0] = "mutated"
	if request.Command[0] != "sleep" {
		t.Fatal("containerSpec aliased the request command slice")
	}
}
