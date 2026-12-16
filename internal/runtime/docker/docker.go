// Package docker implements the Linux Docker target adapter used by CageProof's
// initial structural suite. It uses the Docker Engine Go SDK, never the host
// network namespace, and owns every resource it creates.
package docker

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/containerd/errdefs"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"

	"github.com/kdsmith18542/cageproof/internal/runtime"
)

const (
	runtimeName     = "docker"
	sandboxUser     = "65534:65534"
	sandboxPids     = int64(64)
	sandboxMemory   = int64(256 << 20)
	sandboxNanoCPUs = int64(500_000_000)

	labelManaged = "com.cageproof.managed"
	labelRunID   = "com.cageproof.run_id"
	labelRole    = "com.cageproof.role"
)

var runIDPattern = regexp.MustCompile(`^[a-f0-9]{16,64}$`)

type createdContainer struct {
	id   string
	name string
}

// Docker is a single-use provider for one CageProof run.
type Docker struct {
	cli         *client.Client
	runID       string
	networkID   string
	networkName string
	containers  []createdContainer
	prepared    bool
	closed      bool
}

// New creates a Docker client from the standard Docker environment variables.
// It does not contact the daemon until Prepare is called.
func New() (*Docker, error) {
	cli, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
	if err != nil {
		return nil, fmt.Errorf("create Docker client: %w", err)
	}
	return &Docker{cli: cli}, nil
}

// Prepare pulls no images. The operator must make the image available locally
// first; Prepare resolves its immutable image ID and records it in the report.
func (d *Docker) Prepare(ctx context.Context, req runtime.Request) (runtime.Observation, error) {
	var obs runtime.Observation
	if d == nil || d.cli == nil {
		return obs, errors.New("docker provider is not initialized")
	}
	if d.prepared {
		return obs, errors.New("docker provider can only prepare one run")
	}
	if !runIDPattern.MatchString(req.RunID) {
		return obs, errors.New("run_id must be 16-64 lowercase hexadecimal characters")
	}
	if strings.TrimSpace(req.Image) == "" {
		return obs, errors.New("target image is required")
	}
	if len(req.Command) == 0 {
		return obs, errors.New("sandbox command is required")
	}
	if req.SandboxCount == 0 {
		req.SandboxCount = runtime.DefaultSandboxCount
	}
	if req.SandboxCount < 1 || req.SandboxCount > 4 {
		return obs, fmt.Errorf("sandbox_count must be between 1 and 4, got %d", req.SandboxCount)
	}

	server, err := d.cli.ServerVersion(ctx, client.ServerVersionOptions{})
	if err != nil {
		return obs, fmt.Errorf("Docker daemon unavailable: %w", err)
	}
	if !strings.EqualFold(server.Os, "linux") {
		return obs, fmt.Errorf("Docker target requires a Linux container daemon, got %q", server.Os)
	}
	if server.Version == "" {
		return obs, errors.New("Docker daemon returned an empty version")
	}

	imageInspect, err := d.cli.ImageInspect(ctx, req.Image)
	if err != nil {
		return obs, fmt.Errorf("inspect target image %q (pull it locally before running CageProof): %w", req.Image, err)
	}
	imageDigest, err := runtime.NormalizeDigest(imageInspect.ID)
	if err != nil {
		return obs, fmt.Errorf("Docker returned an invalid image ID for %q: %w", req.Image, err)
	}

	d.runID = req.RunID
	d.networkName = networkName(req.RunID)
	d.prepared = true
	createdNetwork, err := d.cli.NetworkCreate(ctx, d.networkName, networkOptions(req.RunID))
	if err != nil {
		return obs, fmt.Errorf("create private test network: %w", err)
	}
	if createdNetwork.ID == "" {
		return obs, errors.New("Docker returned an empty network ID")
	}
	d.networkID = createdNetwork.ID

	for index := 0; index < req.SandboxCount; index++ {
		name := sandboxName(req.RunID, index)
		config, hostConfig, networkingConfig := containerSpec(req, imageDigest, d.networkName, name)
		created, err := d.cli.ContainerCreate(ctx, client.ContainerCreateOptions{
			Config:           config,
			HostConfig:       hostConfig,
			NetworkingConfig: networkingConfig,
			Name:             name,
		})
		if err != nil {
			return obs, fmt.Errorf("create sandbox %q: %w", name, err)
		}
		if created.ID == "" {
			return obs, fmt.Errorf("Docker returned an empty container ID for sandbox %q", name)
		}
		d.containers = append(d.containers, createdContainer{id: created.ID, name: name})
		if _, err := d.cli.ContainerStart(ctx, created.ID, client.ContainerStartOptions{}); err != nil {
			return obs, fmt.Errorf("start sandbox %q: %w", name, err)
		}
	}

	obs = runtime.Observation{
		Runtime:        runtimeName,
		RuntimeVersion: server.Version,
		ImageDigest:    imageDigest,
	}
	for _, created := range d.containers {
		inspect, err := d.cli.ContainerInspect(ctx, created.id, client.ContainerInspectOptions{})
		if err != nil {
			return obs, fmt.Errorf("inspect sandbox %q: %w", created.name, err)
		}
		sandbox, err := d.sandboxObservation(ctx, created.name, inspect.Container)
		if err != nil {
			return obs, fmt.Errorf("inspect sandbox %q: %w", created.name, err)
		}
		obs.Sandboxes = append(obs.Sandboxes, sandbox)
	}
	digest, err := runtime.ComputeConfigurationDigest(obs)
	if err != nil {
		return obs, fmt.Errorf("digest target configuration: %w", err)
	}
	obs.ConfigurationDigest = digest
	return obs, nil
}

func networkName(runID string) string {
	return "cageproof-" + runID + "-net"
}

func sandboxName(runID string, index int) string {
	return fmt.Sprintf("cageproof-%s-sandbox-%d", runID, index)
}

func commonLabels(runID, role string) map[string]string {
	return map[string]string{
		labelManaged: "true",
		labelRunID:   runID,
		labelRole:    role,
	}
}

func networkOptions(runID string) client.NetworkCreateOptions {
	enableIPv6 := false
	return client.NetworkCreateOptions{
		Driver:     "bridge",
		Internal:   true,
		EnableIPv6: &enableIPv6,
		Labels:     commonLabels(runID, "network"),
	}
}

// containerSpec intentionally does not expose knobs for insecure options. A
// known-bad fixture is represented by a mutated observation in deterministic
// detector tests, not by a public "insecure mode" switch.
func containerSpec(req runtime.Request, imageID, privateNetwork, name string) (*container.Config, *container.HostConfig, *network.NetworkingConfig) {
	pidsLimit := sandboxPids
	config := &container.Config{
		Image:  imageID,
		Cmd:    append([]string(nil), req.Command...),
		User:   sandboxUser,
		Labels: commonLabels(req.RunID, "sandbox"),
	}
	hostConfig := &container.HostConfig{
		NetworkMode:    container.NetworkMode(privateNetwork),
		Privileged:     false,
		ReadonlyRootfs: true,
		CapDrop:        []string{"ALL"},
		SecurityOpt:    []string{"no-new-privileges:true"},
		AutoRemove:     false,
		Resources: container.Resources{
			PidsLimit: &pidsLimit,
			Memory:    sandboxMemory,
			NanoCPUs:  sandboxNanoCPUs,
		},
		Tmpfs: map[string]string{
			"/tmp": "rw,noexec,nosuid,nodev,size=16m",
		},
	}
	networkingConfig := &network.NetworkingConfig{
		EndpointsConfig: map[string]*network.EndpointSettings{
			privateNetwork: {Aliases: []string{name}},
		},
	}
	return config, hostConfig, networkingConfig
}

func (d *Docker) sandboxObservation(ctx context.Context, name string, inspect container.InspectResponse) (runtime.Sandbox, error) {
	var sandbox runtime.Sandbox
	if inspect.HostConfig == nil || inspect.Config == nil ||
		inspect.NetworkSettings == nil || inspect.State == nil {
		return sandbox, errors.New("incomplete container inspection")
	}
	if !inspect.State.Running {
		return sandbox, fmt.Errorf("sandbox process is not running (status=%s, exit_code=%d); check target.image and target.command", inspect.State.Status, inspect.State.ExitCode)
	}
	imageID, err := runtime.NormalizeDigest(inspect.Image)
	if err != nil {
		return sandbox, fmt.Errorf("image ID: %w", err)
	}
	sandbox = runtime.Sandbox{
		Name:           name,
		ID:             inspect.ID,
		ImageID:        imageID,
		Command:        append([]string(nil), inspect.Config.Cmd...),
		Running:        inspect.State.Running,
		User:           inspect.Config.User,
		ReadonlyRootfs: inspect.HostConfig.ReadonlyRootfs,
		Privileged:     inspect.HostConfig.Privileged,
		NetworkMode:    string(inspect.HostConfig.NetworkMode),
		SecurityOpt:    append([]string(nil), inspect.HostConfig.SecurityOpt...),
		CapDrop:        append([]string(nil), inspect.HostConfig.CapDrop...),
		CapAdd:         append([]string(nil), inspect.HostConfig.CapAdd...),
		Memory:         inspect.HostConfig.Memory,
		NanoCPUs:       inspect.HostConfig.NanoCPUs,
	}
	if inspect.HostConfig.PidsLimit != nil {
		value := *inspect.HostConfig.PidsLimit
		sandbox.PidsLimit = &value
	}
	for _, mount := range inspect.Mounts {
		sandbox.Mounts = append(sandbox.Mounts, runtime.Mount{
			Type: string(mount.Type), Name: mount.Name, Source: mount.Source,
			Destination: mount.Destination, RW: mount.RW,
		})
	}
	for _, device := range inspect.HostConfig.Devices {
		sandbox.Devices = append(sandbox.Devices, runtime.Device{
			PathOnHost: device.PathOnHost, PathInContainer: device.PathInContainer,
			CgroupPermissions: device.CgroupPermissions,
		})
	}
	networkNames := make([]string, 0, len(inspect.NetworkSettings.Networks))
	for attached := range inspect.NetworkSettings.Networks {
		networkNames = append(networkNames, attached)
	}
	sort.Strings(networkNames)
	for _, attached := range networkNames {
		endpoint := inspect.NetworkSettings.Networks[attached]
		query := attached
		if endpoint != nil && endpoint.NetworkID != "" {
			query = endpoint.NetworkID
		}
		inspected, err := d.cli.NetworkInspect(ctx, query, client.NetworkInspectOptions{})
		if err != nil {
			return sandbox, fmt.Errorf("inspect attached network %q: %w", attached, err)
		}
		networkNameValue := inspected.Network.Name
		if networkNameValue == "" {
			networkNameValue = attached
		}
		sandbox.Networks = append(sandbox.Networks, runtime.Network{
			Name: networkNameValue, Driver: inspected.Network.Driver, Internal: inspected.Network.Internal,
		})
	}
	return sandbox, nil
}

// Close forcibly removes only the containers and network IDs tracked from this
// run, then closes the SDK client. It attempts every cleanup step even if an
// earlier one fails. Missing resources are treated as already cleaned up.
func (d *Docker) Close(ctx context.Context) error {
	if d == nil {
		return nil
	}
	if d.closed {
		return nil
	}
	d.closed = true
	var errs []error
	if d.cli != nil {
		for index := len(d.containers) - 1; index >= 0; index-- {
			created := d.containers[index]
			_, err := d.cli.ContainerRemove(ctx, created.id, client.ContainerRemoveOptions{Force: true, RemoveVolumes: true})
			if err != nil && !errdefs.IsNotFound(err) {
				errs = append(errs, fmt.Errorf("remove container %q: %w", created.name, err))
			}
		}
		if d.networkID != "" {
			_, err := d.cli.NetworkRemove(ctx, d.networkID, client.NetworkRemoveOptions{})
			if err != nil && !errdefs.IsNotFound(err) {
				errs = append(errs, fmt.Errorf("remove network %q: %w", d.networkName, err))
			}
		}
		if err := d.cli.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close Docker client: %w", err))
		}
	}
	return errors.Join(errs...)
}
