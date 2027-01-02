package docker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"

	"github.com/kdsmith18542/cageproof/internal/compose"
	"github.com/kdsmith18542/cageproof/internal/runtime"
)

var errNotRunning = errors.New("container is not running")

// readOnlyClient lists every Docker API call that observing a container uses.
// None of them changes a container, network, or image.
type readOnlyClient interface {
	ServerVersion(context.Context, client.ServerVersionOptions) (client.ServerVersionResult, error)
	ContainerList(context.Context, client.ContainerListOptions) (client.ContainerListResult, error)
	ContainerInspect(context.Context, string, client.ContainerInspectOptions) (client.ContainerInspectResult, error)
	NetworkInspect(context.Context, string, client.NetworkInspectOptions) (client.NetworkInspectResult, error)
	Close() error
}

// Inspector observes existing containers. Its client interface has no method
// that could create, start, stop, change, or remove anything.
type Inspector struct {
	cli readOnlyClient
}

// NewInspector creates an Inspector from the standard Docker environment
// variables. It does not contact the daemon until Prepare is called.
func NewInspector() (*Inspector, error) {
	cli, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
	if err != nil {
		return nil, fmt.Errorf("create Docker client: %w", err)
	}
	return &Inspector{cli: cli}, nil
}

// Prepare reads the configuration of every container in req.Containers. It
// fails if any of them is missing, stopped, or named twice.
func (i *Inspector) Prepare(ctx context.Context, req runtime.Request) (runtime.Observation, error) {
	var obs runtime.Observation
	if i == nil || i.cli == nil {
		return obs, errors.New("docker inspector is not initialized")
	}
	if len(req.Containers) == 0 && strings.TrimSpace(req.ComposeProject) == "" {
		return obs, errors.New("at least one container or Compose project is required")
	}
	if len(req.Containers) > 0 && strings.TrimSpace(req.ComposeProject) != "" {
		return obs, errors.New("containers and Compose project cannot be combined")
	}
	version, err := linuxServerVersion(ctx, i.cli)
	if err != nil {
		return obs, err
	}
	obs = runtime.Observation{Runtime: runtimeName, RuntimeVersion: version}
	requestedContainers := append([]string(nil), req.Containers...)
	if project := strings.TrimSpace(req.ComposeProject); project != "" {
		if !compose.ValidProjectName(project) {
			return obs, fmt.Errorf("invalid Compose project name %q", project)
		}
		listed, err := i.cli.ContainerList(ctx, client.ContainerListOptions{
			Filters: make(client.Filters).Add("label", "com.docker.compose.project="+project),
		})
		if err != nil {
			return obs, fmt.Errorf("list Compose project %q containers: %w", project, err)
		}
		for _, item := range listed.Items {
			if item.ID == "" {
				return obs, fmt.Errorf("Compose project %q returned a container with no ID", project)
			}
			requestedContainers = append(requestedContainers, item.ID)
		}
		if len(requestedContainers) == 0 {
			return obs, fmt.Errorf("no running containers found for Compose project %q", project)
		}
		sort.Strings(requestedContainers)
	}
	seen := make(map[string]string, len(requestedContainers))
	var images []string
	for _, requested := range requestedContainers {
		inspect, err := i.cli.ContainerInspect(ctx, requested, client.ContainerInspectOptions{})
		if err != nil {
			return obs, fmt.Errorf("inspect container %q: %w", requested, err)
		}
		id, name := inspect.Container.ID, strings.TrimPrefix(inspect.Container.Name, "/")
		if id == "" || name == "" {
			return obs, fmt.Errorf("inspect container %q: Docker returned no ID or name", requested)
		}
		if first, duplicate := seen[id]; duplicate {
			return obs, fmt.Errorf("%q and %q are the same container", first, requested)
		}
		seen[id] = requested
		sandbox, err := sandboxObservation(ctx, i.cli, name, inspect.Container)
		if err != nil {
			return obs, fmt.Errorf("inspect container %q: %w", requested, err)
		}
		// No check uses the command, and it can hold credentials.
		sandbox.Command = nil
		obs.Sandboxes = append(obs.Sandboxes, sandbox)
		images = append(images, sandbox.ImageID)
	}
	obs.ImageDigest = combinedImageDigest(images)
	return obs, nil
}

// Close closes the client. An Inspector owns no Docker resources.
func (i *Inspector) Close(context.Context) error {
	if i == nil || i.cli == nil {
		return nil
	}
	if err := i.cli.Close(); err != nil {
		return fmt.Errorf("close Docker client: %w", err)
	}
	return nil
}

// combinedImageDigest returns the shared image ID, or a digest over the sorted
// image IDs when the containers use different images.
func combinedImageDigest(images []string) string {
	sort.Strings(images)
	images = slices.Compact(images)
	if len(images) == 1 {
		return images[0]
	}
	sum := sha256.Sum256([]byte(strings.Join(images, "\n")))
	return hex.EncodeToString(sum[:])
}

func linuxServerVersion(ctx context.Context, cli readOnlyClient) (string, error) {
	server, err := cli.ServerVersion(ctx, client.ServerVersionOptions{})
	if err != nil {
		return "", fmt.Errorf("Docker daemon unavailable: %w", err)
	}
	if !strings.EqualFold(server.Os, "linux") {
		return "", fmt.Errorf("Docker target requires a Linux container daemon, got %q", server.Os)
	}
	if server.Version == "" {
		return "", errors.New("Docker daemon returned an empty version")
	}
	return server.Version, nil
}

// securityOptions replaces an inline seccomp profile with its digest, so that
// reports stay readable and do not copy the profile.
func securityOptions(options []string) []string {
	result := append([]string(nil), options...)
	for index, option := range result {
		profile, found := "", false
		for _, prefix := range []string{"seccomp=", "seccomp:"} {
			if len(option) >= len(prefix) && strings.EqualFold(option[:len(prefix)], prefix) {
				profile, found = option[len(prefix):], true
				break
			}
		}
		if found && strings.HasPrefix(strings.TrimSpace(profile), "{") {
			sum := sha256.Sum256([]byte(profile))
			result[index] = "seccomp=custom-profile-sha256-" + hex.EncodeToString(sum[:])
		}
	}
	return result
}

func sandboxObservation(ctx context.Context, cli readOnlyClient, name string, inspect container.InspectResponse) (runtime.Sandbox, error) {
	var sandbox runtime.Sandbox
	if inspect.HostConfig == nil || inspect.Config == nil ||
		inspect.NetworkSettings == nil || inspect.State == nil {
		return sandbox, errors.New("incomplete container inspection")
	}
	if !inspect.State.Running {
		return sandbox, fmt.Errorf("%w (status=%s, exit_code=%d)", errNotRunning, inspect.State.Status, inspect.State.ExitCode)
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
		SecurityOpt:    securityOptions(inspect.HostConfig.SecurityOpt),
		CapDrop:        append([]string(nil), inspect.HostConfig.CapDrop...),
		CapAdd:         append([]string(nil), inspect.HostConfig.CapAdd...),
		GroupAdd:       append([]string(nil), inspect.HostConfig.GroupAdd...),
		Memory:         inspect.HostConfig.Memory,
		NanoCPUs:       inspect.HostConfig.NanoCPUs,

		DeviceCgroupRules: append([]string(nil), inspect.HostConfig.DeviceCgroupRules...),
		PIDMode:           string(inspect.HostConfig.PidMode),
		IPCMode:           string(inspect.HostConfig.IpcMode),
		UTSMode:           string(inspect.HostConfig.UTSMode),
		UserNSMode:        string(inspect.HostConfig.UsernsMode),
		CgroupNSMode:      string(inspect.HostConfig.CgroupnsMode),
		MaskedPaths:       inspect.HostConfig.MaskedPaths,
		ReadonlyPaths:     inspect.HostConfig.ReadonlyPaths,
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
	for _, request := range inspect.HostConfig.DeviceRequests {
		// Driver options are left out because their contents are driver-defined.
		sandbox.DeviceRequests = append(sandbox.DeviceRequests, runtime.DeviceRequest{
			Driver: request.Driver, Count: request.Count,
			DeviceIDs: request.DeviceIDs, Capabilities: request.Capabilities,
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
		inspected, err := cli.NetworkInspect(ctx, query, client.NetworkInspectOptions{})
		if err != nil {
			return sandbox, fmt.Errorf("inspect attached network %q: %w", attached, err)
		}
		networkNameValue := inspected.Network.Name
		if networkNameValue == "" {
			networkNameValue = attached
		}
		// A container can be attached by network ID instead of by name.
		if inspected.Network.ID != "" && sandbox.NetworkMode == inspected.Network.ID {
			sandbox.NetworkMode = networkNameValue
		}
		sandbox.Networks = append(sandbox.Networks, runtime.Network{
			Name: networkNameValue, Driver: inspected.Network.Driver, Internal: inspected.Network.Internal,
		})
	}
	return sandbox, nil
}
