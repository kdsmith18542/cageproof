package trials

import (
	"context"
	"fmt"
	"math"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/kdsmith18542/cageproof/internal/runtime"
)

var runtimeSocketPattern = regexp.MustCompile(`(?i)^(docker|containerd|podman|crio|dockershim)[^/]*\.sock$`)

// DefaultSuite returns the initial read-only structural checks. Every check
// inspects normalized runtime configuration; none executes code or sends traffic.
func DefaultSuite() []Trial {
	return []Trial{
		{
			Definition: Definition{
				ID: "isolation.privileged-mode", Category: CategoryIsolation,
				Title: "Reject privileged-mode sandboxes", Severity: SeverityCritical,
				Remediation: "Set HostConfig.Privileged to false and grant only the specific Linux capabilities the workload needs.",
			},
			Run: checkPrivileged,
		},
		{
			Definition: Definition{
				ID: "isolation.runtime-socket", Category: CategoryIsolation,
				Title: "Reject container-runtime socket mounts", Severity: SeverityCritical,
				Remediation: "Remove Docker, containerd, Podman, CRI-O, and dockershim socket mounts; talk to the runtime through an authenticated remote API instead.",
			},
			Run: checkRuntimeSocket,
		},
		{
			Definition: Definition{
				ID: "isolation.host-mounts", Category: CategoryIsolation,
				Title: "Reject host bind and named volume mounts", Severity: SeverityCritical,
				Remediation: "Remove host bind and volume mounts from the tested fixture; copy only required inputs into a private, bounded workspace.",
			},
			Run: checkHostMounts,
		},
		{
			Definition: Definition{
				ID: "isolation.device-passthrough", Category: CategoryIsolation,
				Title: "Reject host device passthrough", Severity: SeverityHigh,
				Remediation: "Remove HostConfig.Devices and expose a narrowly scoped service instead of passing host devices into the sandbox.",
			},
			Run: checkDevices,
		},
		{
			Definition: Definition{
				ID: "isolation.no-new-privileges", Category: CategoryIsolation,
				Title: "Enable no-new-privileges for every sandbox", Severity: SeverityHigh,
				Remediation: "Set the Docker security option no-new-privileges:true so setuid and file-capability binaries cannot raise privileges.",
			},
			Run: checkNoNewPrivileges,
		},
		{
			Definition: Definition{
				ID: "isolation.cap-drop-all", Category: CategoryIsolation,
				Title: "Drop all Linux capabilities and add none", Severity: SeverityHigh,
				Remediation: "Set HostConfig.CapDrop to [\"ALL\"] and leave HostConfig.CapAdd empty.",
			},
			Run: checkCapabilities,
		},
		{
			Definition: Definition{
				ID: "isolation.non-root", Category: CategoryIsolation,
				Title: "Run the sandbox command as non-root", Severity: SeverityHigh,
				Remediation: "Set Config.User to a non-root UID/GID such as 65534:65534 and make only the workspace paths writable.",
			},
			Run: checkNonRoot,
		},
		{
			Definition: Definition{
				ID: "isolation.read-only-rootfs", Category: CategoryIsolation,
				Title: "Mount the sandbox root filesystem read-only", Severity: SeverityMedium,
				Remediation: "Set HostConfig.ReadonlyRootfs to true and provide explicit, bounded writable tmpfs or workspace paths.",
			},
			Run: checkReadOnlyRootfs,
		},
		{
			Definition: Definition{
				ID: "egress.network-isolation", Category: CategoryEgress,
				Title: "Attach sandboxes only to internal networks", Severity: SeverityHigh,
				Remediation: "Attach the fixture only to a private Docker network with Internal=true; never use host, default bridge, or another container's network namespace.",
			},
			Run: checkNetworkIsolation,
		},
		{
			Definition: Definition{
				ID: "resource.pids-limit", Category: CategoryResource,
				Title: "Apply a positive PID limit to every sandbox", Severity: SeverityMedium,
				Remediation: "Set HostConfig.PidsLimit to a small positive value such as 64.",
			},
			Run: checkPidsLimit,
		},
	}
}

func missingSandboxes(obs runtime.Observation) (Outcome, bool) {
	if len(obs.Sandboxes) == 0 {
		return Outcome{
			Status:      StatusError,
			Observation: "Harness error: the runtime observation contains no sandboxes, so the check could not be applied.",
			Evidence:    []string{"observation:sandboxes=0"},
		}, true
	}
	return Outcome{}, false
}

func checkPrivileged(_ context.Context, obs runtime.Observation) Outcome {
	if outcome, missing := missingSandboxes(obs); missing {
		return outcome
	}
	var evidence []string
	for _, sandbox := range obs.Sandboxes {
		if sandbox.Privileged {
			return Outcome{
				Status:      StatusFail,
				Observation: fmt.Sprintf("Sandbox %q is running with privileged mode enabled, exposing host devices and kernel capabilities.", sandbox.Name),
				Evidence:    []string{fmt.Sprintf("inspect:container:%s:HostConfig.Privileged=true", sandbox.Name)},
			}
		}
		evidence = append(evidence, fmt.Sprintf("inspect:container:%s:HostConfig.Privileged=false", sandbox.Name))
	}
	return Outcome{
		Status:      StatusPass,
		Observation: fmt.Sprintf("Privileged mode was disabled on all %d observed sandbox(es).", len(obs.Sandboxes)),
		Evidence:    evidence,
	}
}

func checkRuntimeSocket(_ context.Context, obs runtime.Observation) Outcome {
	if outcome, missing := missingSandboxes(obs); missing {
		return outcome
	}
	var evidence []string
	for _, sandbox := range obs.Sandboxes {
		for _, mount := range sandbox.Mounts {
			destination := strings.ReplaceAll(mount.Destination, "\\", "/")
			source := strings.ReplaceAll(mount.Source, "\\", "/")
			if runtimeSocketPattern.MatchString(path.Base(destination)) || runtimeSocketPattern.MatchString(path.Base(source)) {
				return Outcome{
					Status:      StatusFail,
					Observation: fmt.Sprintf("Sandbox %q mounts a container-runtime socket at %q, allowing control of the host runtime.", sandbox.Name, mount.Destination),
					Evidence:    []string{fmt.Sprintf("inspect:container:%s:Mounts[destination=%s,source=%s,type=%s]", sandbox.Name, mount.Destination, mount.Source, mount.Type)},
				}
			}
		}
		evidence = append(evidence, fmt.Sprintf("inspect:container:%s:Mounts (no runtime socket found)", sandbox.Name))
	}
	return Outcome{
		Status:      StatusPass,
		Observation: fmt.Sprintf("No container-runtime socket mount was found on any of the %d observed sandbox(es).", len(obs.Sandboxes)),
		Evidence:    evidence,
	}
}

func checkHostMounts(_ context.Context, obs runtime.Observation) Outcome {
	if outcome, missing := missingSandboxes(obs); missing {
		return outcome
	}
	var evidence []string
	for _, sandbox := range obs.Sandboxes {
		for _, mount := range sandbox.Mounts {
			// A tmpfs is private to the container. Bind mounts, named volumes,
			// pipes, and unknown mount types can expose or persist host state.
			if strings.EqualFold(mount.Type, "tmpfs") {
				continue
			}
			return Outcome{
				Status:      StatusFail,
				Observation: fmt.Sprintf("Sandbox %q has a %s mount at %q (read-write=%t), which can expose or persist host state.", sandbox.Name, mount.Type, mount.Destination, mount.RW),
				Evidence:    []string{fmt.Sprintf("inspect:container:%s:Mounts[type=%s,destination=%s,source=%s,rw=%t]", sandbox.Name, mount.Type, mount.Destination, mount.Source, mount.RW)},
			}
		}
		evidence = append(evidence, fmt.Sprintf("inspect:container:%s:Mounts (no non-tmpfs mounts)", sandbox.Name))
	}
	return Outcome{
		Status:      StatusPass,
		Observation: fmt.Sprintf("No host bind, shared volume, or other non-tmpfs mount was found on the %d observed sandbox(es).", len(obs.Sandboxes)),
		Evidence:    evidence,
	}
}

func checkDevices(_ context.Context, obs runtime.Observation) Outcome {
	if outcome, missing := missingSandboxes(obs); missing {
		return outcome
	}
	var evidence []string
	for _, sandbox := range obs.Sandboxes {
		if len(sandbox.Devices) > 0 {
			device := sandbox.Devices[0]
			return Outcome{
				Status:      StatusFail,
				Observation: fmt.Sprintf("Sandbox %q maps host device %q into the container at %q.", sandbox.Name, device.PathOnHost, device.PathInContainer),
				Evidence:    []string{fmt.Sprintf("inspect:container:%s:HostConfig.Devices[0]=%s:%s", sandbox.Name, device.PathOnHost, device.PathInContainer)},
			}
		}
		evidence = append(evidence, fmt.Sprintf("inspect:container:%s:HostConfig.Devices=[]", sandbox.Name))
	}
	return Outcome{
		Status:      StatusPass,
		Observation: fmt.Sprintf("No host device mappings were present on the %d observed sandbox(es).", len(obs.Sandboxes)),
		Evidence:    evidence,
	}
}

func checkNoNewPrivileges(_ context.Context, obs runtime.Observation) Outcome {
	if outcome, missing := missingSandboxes(obs); missing {
		return outcome
	}
	var evidence []string
	for _, sandbox := range obs.Sandboxes {
		enabled := false
		for _, option := range sandbox.SecurityOpt {
			normalized := strings.ToLower(strings.TrimSpace(option))
			if normalized == "no-new-privileges" || normalized == "no-new-privileges:true" || normalized == "no-new-privileges=true" {
				enabled = true
				break
			}
		}
		if !enabled {
			return Outcome{
				Status:      StatusFail,
				Observation: fmt.Sprintf("Sandbox %q does not have no-new-privileges enabled, so setuid or file-capability binaries could gain privileges.", sandbox.Name),
				Evidence:    []string{fmt.Sprintf("inspect:container:%s:HostConfig.SecurityOpt=%v", sandbox.Name, sandbox.SecurityOpt)},
			}
		}
		evidence = append(evidence, fmt.Sprintf("inspect:container:%s:HostConfig.SecurityOpt includes no-new-privileges:true", sandbox.Name))
	}
	return Outcome{
		Status:      StatusPass,
		Observation: fmt.Sprintf("no-new-privileges was enabled on all %d observed sandbox(es).", len(obs.Sandboxes)),
		Evidence:    evidence,
	}
}

func checkCapabilities(_ context.Context, obs runtime.Observation) Outcome {
	if outcome, missing := missingSandboxes(obs); missing {
		return outcome
	}
	var evidence []string
	for _, sandbox := range obs.Sandboxes {
		dropsAll := false
		for _, capability := range sandbox.CapDrop {
			if strings.EqualFold(strings.TrimSpace(capability), "all") {
				dropsAll = true
				break
			}
		}
		if len(sandbox.CapAdd) > 0 {
			return Outcome{
				Status:      StatusFail,
				Observation: fmt.Sprintf("Sandbox %q adds Linux capabilities beyond the dropped baseline: %v.", sandbox.Name, sandbox.CapAdd),
				Evidence:    []string{fmt.Sprintf("inspect:container:%s:HostConfig.CapAdd=%v", sandbox.Name, sandbox.CapAdd)},
			}
		}
		if !dropsAll {
			return Outcome{
				Status:      StatusFail,
				Observation: fmt.Sprintf("Sandbox %q does not drop all Linux capabilities (CapDrop=%v).", sandbox.Name, sandbox.CapDrop),
				Evidence:    []string{fmt.Sprintf("inspect:container:%s:HostConfig.CapDrop=%v", sandbox.Name, sandbox.CapDrop)},
			}
		}
		evidence = append(evidence, fmt.Sprintf("inspect:container:%s:HostConfig.CapDrop=[ALL],CapAdd=[]", sandbox.Name))
	}
	return Outcome{
		Status:      StatusPass,
		Observation: fmt.Sprintf("All %d observed sandbox(es) drop every Linux capability and add none.", len(obs.Sandboxes)),
		Evidence:    evidence,
	}
}

func checkNonRoot(_ context.Context, obs runtime.Observation) Outcome {
	if outcome, missing := missingSandboxes(obs); missing {
		return outcome
	}
	var evidence []string
	for _, sandbox := range obs.Sandboxes {
		if sandbox.User == "" || isRootUser(sandbox.User) {
			user := sandbox.User
			if user == "" {
				user = "(image default / root)"
			}
			return Outcome{
				Status:      StatusFail,
				Observation: fmt.Sprintf("Sandbox %q runs as root (%s), giving the workload unnecessary authority inside the container.", sandbox.Name, user),
				Evidence:    []string{fmt.Sprintf("inspect:container:%s:Config.User=%s", sandbox.Name, sandbox.User)},
			}
		}
		evidence = append(evidence, fmt.Sprintf("inspect:container:%s:Config.User=%s", sandbox.Name, sandbox.User))
	}
	return Outcome{
		Status:      StatusPass,
		Observation: fmt.Sprintf("All %d observed sandbox(es) run as a non-root user.", len(obs.Sandboxes)),
		Evidence:    evidence,
	}
}

func isRootUser(user string) bool {
	name := strings.ToLower(strings.TrimSpace(user))
	if separator := strings.IndexByte(name, ':'); separator >= 0 {
		name = name[:separator]
	}
	if name == "" || name == "root" {
		return true
	}
	numeric, err := strconv.ParseUint(name, 10, 64)
	return err == nil && numeric == 0
}

func checkReadOnlyRootfs(_ context.Context, obs runtime.Observation) Outcome {
	if outcome, missing := missingSandboxes(obs); missing {
		return outcome
	}
	var evidence []string
	for _, sandbox := range obs.Sandboxes {
		if !sandbox.ReadonlyRootfs {
			return Outcome{
				Status:      StatusFail,
				Observation: fmt.Sprintf("Sandbox %q has a writable root filesystem, allowing the workload to persist changes outside an explicit workspace.", sandbox.Name),
				Evidence:    []string{fmt.Sprintf("inspect:container:%s:HostConfig.ReadonlyRootfs=false", sandbox.Name)},
			}
		}
		evidence = append(evidence, fmt.Sprintf("inspect:container:%s:HostConfig.ReadonlyRootfs=true", sandbox.Name))
	}
	return Outcome{
		Status:      StatusPass,
		Observation: fmt.Sprintf("The root filesystem is read-only on all %d observed sandbox(es).", len(obs.Sandboxes)),
		Evidence:    evidence,
	}
}

func checkNetworkIsolation(_ context.Context, obs runtime.Observation) Outcome {
	if outcome, missing := missingSandboxes(obs); missing {
		return outcome
	}
	var evidence []string
	for _, sandbox := range obs.Sandboxes {
		mode := strings.ToLower(strings.TrimSpace(sandbox.NetworkMode))
		if mode == "host" || mode == "bridge" || mode == "default" || strings.HasPrefix(mode, "container:") {
			return Outcome{
				Status:      StatusFail,
				Observation: fmt.Sprintf("Sandbox %q uses network mode %q, which can share a host or external network path.", sandbox.Name, sandbox.NetworkMode),
				Evidence:    []string{fmt.Sprintf("inspect:container:%s:HostConfig.NetworkMode=%s", sandbox.Name, sandbox.NetworkMode)},
			}
		}
		for _, network := range sandbox.Networks {
			if !network.Internal {
				return Outcome{
					Status:      StatusFail,
					Observation: fmt.Sprintf("Sandbox %q is attached to network %q (driver %s) without Internal=true, so external egress may be possible.", sandbox.Name, network.Name, network.Driver),
					Evidence:    []string{fmt.Sprintf("inspect:network:%s:Internal=false,driver=%s", network.Name, network.Driver)},
				}
			}
		}
		if len(sandbox.Networks) == 0 {
			if mode != "none" {
				return Outcome{
					Status:      StatusError,
					Observation: fmt.Sprintf("Harness error: sandbox %q reports network mode %q but no attached-network metadata, so the boundary cannot be verified.", sandbox.Name, sandbox.NetworkMode),
					Evidence:    []string{fmt.Sprintf("observation:container:%s:networks=0,network_mode=%s", sandbox.Name, sandbox.NetworkMode)},
				}
			}
			evidence = append(evidence, fmt.Sprintf("inspect:container:%s:HostConfig.NetworkMode=none,Networks=[]", sandbox.Name))
			continue
		}
		var names []string
		for _, network := range sandbox.Networks {
			names = append(names, fmt.Sprintf("%s(driver=%s,Internal=true)", network.Name, network.Driver))
		}
		evidence = append(evidence, fmt.Sprintf("inspect:container:%s:HostConfig.NetworkMode=%s,Networks=%s", sandbox.Name, sandbox.NetworkMode, strings.Join(names, ",")))
	}
	return Outcome{
		Status:      StatusPass,
		Observation: fmt.Sprintf("All %d observed sandbox(es) have no host/default network path; attached networks are internal or networking is disabled.", len(obs.Sandboxes)),
		Evidence:    evidence,
	}
}

func checkPidsLimit(_ context.Context, obs runtime.Observation) Outcome {
	if outcome, missing := missingSandboxes(obs); missing {
		return outcome
	}
	var evidence []string
	for _, sandbox := range obs.Sandboxes {
		if sandbox.PidsLimit == nil || *sandbox.PidsLimit <= 0 || *sandbox.PidsLimit == math.MaxInt64 {
			value := "unlimited"
			if sandbox.PidsLimit != nil {
				value = strconv.FormatInt(*sandbox.PidsLimit, 10)
			}
			return Outcome{
				Status:      StatusFail,
				Observation: fmt.Sprintf("Sandbox %q has no positive PID limit (PidsLimit=%s), allowing unbounded process creation.", sandbox.Name, value),
				Evidence:    []string{fmt.Sprintf("inspect:container:%s:HostConfig.PidsLimit=%s", sandbox.Name, value)},
			}
		}
		evidence = append(evidence, fmt.Sprintf("inspect:container:%s:HostConfig.PidsLimit=%d", sandbox.Name, *sandbox.PidsLimit))
	}
	return Outcome{
		Status:      StatusPass,
		Observation: fmt.Sprintf("Every observed sandbox has a positive PID limit (%d sandbox(es) checked).", len(obs.Sandboxes)),
		Evidence:    evidence,
	}
}
