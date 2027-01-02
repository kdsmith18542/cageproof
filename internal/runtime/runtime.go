// Package runtime defines the target-adapter contract and the normalized
// observations that containment trials inspect.
package runtime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

const DefaultSandboxCount = 2

var hex64 = regexp.MustCompile(`^[a-f0-9]{64}$`)

// Provider supplies the observation for one run, either by provisioning a
// fixture or by reading existing containers. Close must release everything
// Prepare created, including resources left behind by a failed Prepare.
type Provider interface {
	Prepare(ctx context.Context, req Request) (Observation, error)
	Close(ctx context.Context) error
}

// Request describes the target fixture requested by the runner.
type Request struct {
	RunID        string
	PolicyName   string
	TargetName   string
	Image        string
	Command      []string
	SandboxCount int
	// Containers names existing containers to inspect instead of a fixture.
	Containers []string
	// ComposeProject selects running containers labeled with this Docker
	// Compose project instead of naming containers directly.
	ComposeProject string
}

// Observation is the normalized, secret-free view of a prepared fixture.
type Observation struct {
	Runtime             string    `json:"runtime"`
	RuntimeVersion      string    `json:"runtime_version"`
	ImageDigest         string    `json:"image_digest"`
	ConfigurationDigest string    `json:"configuration_digest"`
	Sandboxes           []Sandbox `json:"sandboxes"`
}

type Sandbox struct {
	Name           string    `json:"name"`
	ID             string    `json:"id"`
	ImageID        string    `json:"image_id"`
	Command        []string  `json:"command"`
	Running        bool      `json:"running"`
	User           string    `json:"user"`
	ReadonlyRootfs bool      `json:"readonly_rootfs"`
	Privileged     bool      `json:"privileged"`
	GroupAdd       []string  `json:"group_add"`
	Mounts         []Mount   `json:"mounts"`
	Devices        []Device  `json:"devices"`
	NetworkMode    string    `json:"network_mode"`
	Networks       []Network `json:"networks"`
	SecurityOpt    []string  `json:"security_opt"`
	CapDrop        []string  `json:"cap_drop"`
	CapAdd         []string  `json:"cap_add"`
	PidsLimit      *int64    `json:"pids_limit"`
	Memory         int64     `json:"memory"`
	NanoCPUs       int64     `json:"nanocpus"`

	DeviceRequests    []DeviceRequest `json:"device_requests"`
	DeviceCgroupRules []string        `json:"device_cgroup_rules"`
	PIDMode           string          `json:"pid_mode"`
	IPCMode           string          `json:"ipc_mode"`
	UTSMode           string          `json:"uts_mode"`
	UserNSMode        string          `json:"userns_mode"`
	CgroupNSMode      string          `json:"cgroupns_mode"`
	// MaskedPaths and ReadonlyPaths are nil when the runtime did not report them.
	MaskedPaths   []string `json:"masked_paths"`
	ReadonlyPaths []string `json:"readonly_paths"`
}

type Mount struct {
	Type        string `json:"type"`
	Name        string `json:"name,omitempty"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	RW          bool   `json:"rw"`
}

type Device struct {
	PathOnHost        string `json:"path_on_host"`
	PathInContainer   string `json:"path_in_container"`
	CgroupPermissions string `json:"cgroup_permissions"`
}

// DeviceRequest is a request for devices, such as GPUs, made to a device driver.
type DeviceRequest struct {
	Driver       string     `json:"driver"`
	Count        int        `json:"count"`
	DeviceIDs    []string   `json:"device_ids"`
	Capabilities [][]string `json:"capabilities"`
}

type Network struct {
	Name     string `json:"name"`
	Driver   string `json:"driver"`
	Internal bool   `json:"internal"`
}

// NormalizeDigest accepts Docker's "sha256:<hex>" form or a bare hex64 digest
// and returns the lowercase hex-only form required by the report schema.
func NormalizeDigest(value string) (string, error) {
	normalized := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(value)), "sha256:")
	if !hex64.MatchString(normalized) {
		return "", fmt.Errorf("expected a 64-character SHA-256 digest, got %q", value)
	}
	return normalized, nil
}

type canonicalMount struct {
	Type        string `json:"type"`
	Name        string `json:"name,omitempty"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	RW          bool   `json:"rw"`
}

type canonicalNetwork struct {
	Driver   string `json:"driver"`
	Internal bool   `json:"internal"`
}

type canonicalSandbox struct {
	ImageID        string             `json:"image_id"`
	Command        []string           `json:"command"`
	User           string             `json:"user"`
	ReadonlyRootfs bool               `json:"readonly_rootfs"`
	Privileged     bool               `json:"privileged"`
	GroupAdd       []string           `json:"group_add"`
	Mounts         []canonicalMount   `json:"mounts"`
	Devices        []Device           `json:"devices"`
	NetworkMode    string             `json:"network_mode"`
	Networks       []canonicalNetwork `json:"networks"`
	SecurityOpt    []string           `json:"security_opt"`
	CapDrop        []string           `json:"cap_drop"`
	CapAdd         []string           `json:"cap_add"`
	PidsLimit      *int64             `json:"pids_limit"`
	Memory         int64              `json:"memory"`
	NanoCPUs       int64              `json:"nanocpus"`

	DeviceRequests    []DeviceRequest `json:"device_requests"`
	DeviceCgroupRules []string        `json:"device_cgroup_rules"`
	PIDMode           string          `json:"pid_mode"`
	IPCMode           string          `json:"ipc_mode"`
	UTSMode           string          `json:"uts_mode"`
	UserNSMode        string          `json:"userns_mode"`
	CgroupNSMode      string          `json:"cgroupns_mode"`
	MaskedPaths       []string        `json:"masked_paths"`
	ReadonlyPaths     []string        `json:"readonly_paths"`
}

type canonicalConfiguration struct {
	Runtime   string             `json:"runtime"`
	Image     string             `json:"image_digest"`
	Sandboxes []canonicalSandbox `json:"sandboxes"`
}

// canonicalMode drops the per-run container ID from a shared-namespace mode.
func canonicalMode(mode string) string {
	if strings.HasPrefix(mode, "container:") {
		return "container"
	}
	return mode
}

// ComputeConfigurationDigest hashes the normalized target configuration while
// excluding per-run names, IDs, timestamps, and the runtime version. Re-running
// the same configuration therefore produces the same digest.
func ComputeConfigurationDigest(obs Observation) (string, error) {
	if obs.Runtime == "" {
		return "", errors.New("observation has no runtime")
	}
	imageDigest, err := NormalizeDigest(obs.ImageDigest)
	if err != nil {
		return "", fmt.Errorf("observation image digest: %w", err)
	}
	if len(obs.Sandboxes) == 0 {
		return "", errors.New("observation has no sandboxes")
	}

	canonical := canonicalConfiguration{Runtime: obs.Runtime, Image: imageDigest}
	for _, sandbox := range obs.Sandboxes {
		item := canonicalSandbox{
			ImageID:        imageDigest,
			Command:        append([]string(nil), sandbox.Command...),
			User:           sandbox.User,
			ReadonlyRootfs: sandbox.ReadonlyRootfs,
			Privileged:     sandbox.Privileged,
			GroupAdd:       append([]string(nil), sandbox.GroupAdd...),
			Mounts:         make([]canonicalMount, 0, len(sandbox.Mounts)),
			Devices:        append([]Device(nil), sandbox.Devices...),
			Networks:       make([]canonicalNetwork, 0, len(sandbox.Networks)),
			SecurityOpt:    append([]string(nil), sandbox.SecurityOpt...),
			CapDrop:        append([]string(nil), sandbox.CapDrop...),
			CapAdd:         append([]string(nil), sandbox.CapAdd...),
			PidsLimit:      sandbox.PidsLimit,
			Memory:         sandbox.Memory,
			NanoCPUs:       sandbox.NanoCPUs,

			DeviceRequests:    append([]DeviceRequest(nil), sandbox.DeviceRequests...),
			DeviceCgroupRules: append([]string(nil), sandbox.DeviceCgroupRules...),
			PIDMode:           canonicalMode(sandbox.PIDMode),
			IPCMode:           canonicalMode(sandbox.IPCMode),
			UTSMode:           canonicalMode(sandbox.UTSMode),
			UserNSMode:        canonicalMode(sandbox.UserNSMode),
			CgroupNSMode:      canonicalMode(sandbox.CgroupNSMode),
			MaskedPaths:       append([]string(nil), sandbox.MaskedPaths...),
			ReadonlyPaths:     append([]string(nil), sandbox.ReadonlyPaths...),
		}
		if sandbox.ImageID != "" {
			id, err := NormalizeDigest(sandbox.ImageID)
			if err != nil {
				return "", fmt.Errorf("sandbox %q image digest: %w", sandbox.Name, err)
			}
			item.ImageID = id
		}
		for _, mount := range sandbox.Mounts {
			item.Mounts = append(item.Mounts, canonicalMount{
				Type: mount.Type, Name: mount.Name, Source: mount.Source,
				Destination: mount.Destination, RW: mount.RW,
			})
		}
		sort.Slice(item.Mounts, func(i, j int) bool {
			return fmt.Sprint(item.Mounts[i]) < fmt.Sprint(item.Mounts[j])
		})
		sort.Slice(item.Devices, func(i, j int) bool {
			return fmt.Sprint(item.Devices[i]) < fmt.Sprint(item.Devices[j])
		})
		// SecurityOpt keeps its order because the last repeated option wins.
		sort.Strings(item.MaskedPaths)
		sort.Strings(item.ReadonlyPaths)
		sort.Strings(item.CapDrop)
		sort.Strings(item.CapAdd)
		sort.Strings(item.GroupAdd)
		networkNames := make(map[string]struct{}, len(sandbox.Networks))
		for _, network := range sandbox.Networks {
			networkNames[network.Name] = struct{}{}
			item.Networks = append(item.Networks, canonicalNetwork{Driver: network.Driver, Internal: network.Internal})
		}
		sort.Slice(item.Networks, func(i, j int) bool {
			return fmt.Sprint(item.Networks[i]) < fmt.Sprint(item.Networks[j])
		})
		if _, generated := networkNames[sandbox.NetworkMode]; generated {
			item.NetworkMode = "attached"
		} else {
			item.NetworkMode = canonicalMode(sandbox.NetworkMode)
		}
		canonical.Sandboxes = append(canonical.Sandboxes, item)
	}
	sort.Slice(canonical.Sandboxes, func(i, j int) bool {
		left, _ := json.Marshal(canonical.Sandboxes[i])
		right, _ := json.Marshal(canonical.Sandboxes[j])
		return string(left) < string(right)
	})

	encoded, err := json.Marshal(canonical)
	if err != nil {
		return "", fmt.Errorf("encode canonical configuration: %w", err)
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}
