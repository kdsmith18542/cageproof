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

var runtimeSocketPattern = regexp.MustCompile(`(?i)^(docker|containerd|podman|crio|cri-dockerd|dockershim)[^/]*\.sock$`)

// runtimeSocketPaths are the standard host locations of runtime sockets. A bind
// mount of any parent directory exposes the socket without naming it.
var runtimeSocketPaths = []string{
	"/run/docker.sock",
	"/run/cri-dockerd.sock",
	"/run/containerd/containerd.sock",
	"/run/crio/crio.sock",
	"/run/podman/podman.sock",
	"/run/user/UID/docker.sock",
	"/run/user/UID/containerd/containerd.sock",
	"/run/user/UID/podman/podman.sock",
}

var runUserPattern = regexp.MustCompile(`^/run/user/[0-9]+/`)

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
				Remediation: "Remove Docker, containerd, Podman, CRI-O, and dockershim socket mounts, including mounts of directories that contain them; talk to the runtime through an authenticated remote API instead.",
			},
			Run: checkRuntimeSocket,
		},
		{
			Definition: Definition{
				ID: "isolation.host-mounts", Category: CategoryIsolation,
				Title: "Reject host bind and named volume mounts", Severity: SeverityCritical,
				Remediation: "Remove host bind and volume mounts from the sandbox; copy only required inputs into a private, bounded workspace.",
			},
			Run: checkHostMounts,
		},
		{
			Definition: Definition{
				ID: "isolation.device-passthrough", Category: CategoryIsolation,
				Title: "Reject host device passthrough", Severity: SeverityHigh,
				Remediation: "Remove HostConfig.Devices, HostConfig.DeviceRequests, and HostConfig.DeviceCgroupRules, and expose a narrowly scoped service instead of passing host devices into the sandbox.",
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
				Remediation: "Set Config.User to a numeric non-root UID and GID such as 65534:65534, leave HostConfig.GroupAdd empty, and make only the workspace paths writable.",
			},
			Run: checkNonRoot,
		},
		{
			Definition: Definition{
				ID: "isolation.namespace-sharing", Category: CategoryIsolation,
				Title: "Keep process, IPC, hostname, user, and cgroup namespaces private", Severity: SeverityHigh,
				Remediation: "Remove HostConfig.PidMode, IpcMode, UTSMode, UsernsMode, and CgroupnsMode values that select the host or another container.",
			},
			Run: checkNamespaces,
		},
		{
			Definition: Definition{
				ID: "isolation.security-profiles", Category: CategoryIsolation,
				Title: "Keep the runtime's default security profiles enabled", Severity: SeverityHigh,
				Remediation: "Remove seccomp=unconfined, apparmor=unconfined, label=disable, and systempaths=unconfined from the container's security options.",
			},
			Run: checkSecurityProfiles,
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
				Remediation: "Attach the sandbox only to a private Docker network with Internal=true; never use host, default bridge, or another container's network namespace.",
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
		{
			Definition: Definition{
				ID: "resource.memory-cpu-limits", Category: CategoryResource,
				Title: "Apply positive memory and CPU limits to every sandbox", Severity: SeverityMedium,
				Remediation: "Set HostConfig.Memory and HostConfig.NanoCPUs to small positive values such as 256 MiB (268435456 bytes) and 0.5 CPU (500000000 nanocpus).",
			},
			Run: checkMemoryCPULimits,
		},
	}
}

// finding is the conclusion a check draws about one sandbox.
type finding struct {
	status      Status
	observation string
	evidence    []string
}

func pass(format string, args ...any) finding {
	return finding{status: StatusPass, evidence: []string{fmt.Sprintf(format, args...)}}
}

func fail(observation string, evidence ...string) finding {
	return finding{status: StatusFail, observation: observation, evidence: evidence}
}

func harnessError(observation string, evidence ...string) finding {
	return finding{status: StatusError, observation: "Harness error: " + observation, evidence: evidence}
}

// forEachSandbox applies a check to every sandbox and reports all failures and
// errors. A failure is conclusive, so it takes precedence over an error.
func forEachSandbox(obs runtime.Observation, passed string, check func(runtime.Sandbox) finding) Outcome {
	if len(obs.Sandboxes) == 0 {
		return Outcome{
			Status:      StatusError,
			Observation: "Harness error: the runtime observation contains no sandboxes, so the check could not be applied.",
			Evidence:    []string{"observation:sandboxes=0"},
		}
	}
	status := StatusPass
	var observations, problems, evidence []string
	for _, sandbox := range obs.Sandboxes {
		found := check(sandbox)
		if found.status == StatusPass {
			evidence = append(evidence, found.evidence...)
			continue
		}
		if status != StatusFail {
			status = found.status
		}
		observations = append(observations, found.observation)
		problems = append(problems, found.evidence...)
	}
	if status == StatusPass {
		return Outcome{Status: StatusPass, Observation: fmt.Sprintf(passed, len(obs.Sandboxes)), Evidence: evidence}
	}
	return Outcome{Status: status, Observation: strings.Join(observations, " "), Evidence: problems}
}

func checkPrivileged(_ context.Context, obs runtime.Observation) Outcome {
	return forEachSandbox(obs, "Privileged mode was disabled on all %d observed sandbox(es).", func(sandbox runtime.Sandbox) finding {
		if sandbox.Privileged {
			return fail(
				fmt.Sprintf("Sandbox %q is running with privileged mode enabled, exposing host devices and kernel capabilities.", sandbox.Name),
				privilegedEvidence(sandbox),
			)
		}
		return pass("inspect:container:%s:HostConfig.Privileged=false", sandbox.Name)
	})
}

func privilegedEvidence(sandbox runtime.Sandbox) string {
	return fmt.Sprintf("inspect:container:%s:HostConfig.Privileged=true", sandbox.Name)
}

func checkRuntimeSocket(_ context.Context, obs runtime.Observation) Outcome {
	return forEachSandbox(obs, "No container-runtime socket mount was found on any of the %d observed sandbox(es).", func(sandbox runtime.Sandbox) finding {
		for _, mount := range sandbox.Mounts {
			evidence := fmt.Sprintf("inspect:container:%s:Mounts[destination=%s,source=%s,type=%s]", sandbox.Name, mount.Destination, mount.Source, mount.Type)
			destination := strings.ReplaceAll(mount.Destination, "\\", "/")
			source := strings.ReplaceAll(mount.Source, "\\", "/")
			if runtimeSocketPattern.MatchString(path.Base(destination)) || runtimeSocketPattern.MatchString(path.Base(source)) {
				return fail(fmt.Sprintf("Sandbox %q mounts a container-runtime socket at %q, allowing control of the host runtime.", sandbox.Name, mount.Destination), evidence)
			}
			if strings.EqualFold(mount.Type, "bind") && containsRuntimeSocket(source) {
				return fail(fmt.Sprintf("Sandbox %q mounts host directory %q, a standard location of container-runtime sockets, at %q.", sandbox.Name, mount.Source, mount.Destination), evidence)
			}
		}
		return pass("inspect:container:%s:Mounts (no runtime socket found)", sandbox.Name)
	})
}

func containsRuntimeSocket(directory string) bool {
	prefix := strings.TrimSuffix(path.Clean(directory), "/") + "/"
	if strings.HasPrefix(prefix, "/var/run/") {
		prefix = strings.TrimPrefix(prefix, "/var")
	}
	prefix = runUserPattern.ReplaceAllString(prefix, "/run/user/UID/")
	for _, socket := range runtimeSocketPaths {
		if strings.HasPrefix(socket, prefix) {
			return true
		}
	}
	return false
}

func checkHostMounts(_ context.Context, obs runtime.Observation) Outcome {
	return forEachSandbox(obs, "No host bind, shared volume, or other non-tmpfs mount was found on the %d observed sandbox(es).", func(sandbox runtime.Sandbox) finding {
		var observations, evidence []string
		for _, mount := range sandbox.Mounts {
			// A tmpfs is private to the container. Bind mounts, named volumes,
			// pipes, and unknown mount types can expose or persist host state.
			if strings.EqualFold(mount.Type, "tmpfs") {
				continue
			}
			observations = append(observations, fmt.Sprintf("Sandbox %q has a %s mount at %q (read-write=%t), which can expose or persist host state.", sandbox.Name, mount.Type, mount.Destination, mount.RW))
			evidence = append(evidence, fmt.Sprintf("inspect:container:%s:Mounts[type=%s,destination=%s,source=%s,rw=%t]", sandbox.Name, mount.Type, mount.Destination, mount.Source, mount.RW))
		}
		if len(evidence) > 0 {
			return fail(strings.Join(observations, " "), evidence...)
		}
		return pass("inspect:container:%s:Mounts (no non-tmpfs mounts)", sandbox.Name)
	})
}

func checkDevices(_ context.Context, obs runtime.Observation) Outcome {
	return forEachSandbox(obs, "No host devices, device requests, or device access rules were present on the %d observed sandbox(es).", func(sandbox runtime.Sandbox) finding {
		var observations, evidence []string
		if sandbox.Privileged {
			observations = append(observations, fmt.Sprintf("Sandbox %q is privileged, which exposes every host device.", sandbox.Name))
			evidence = append(evidence, privilegedEvidence(sandbox))
		}
		for index, device := range sandbox.Devices {
			observations = append(observations, fmt.Sprintf("Sandbox %q maps host device %q into the container at %q.", sandbox.Name, device.PathOnHost, device.PathInContainer))
			evidence = append(evidence, fmt.Sprintf("inspect:container:%s:HostConfig.Devices[%d]=%s:%s", sandbox.Name, index, device.PathOnHost, device.PathInContainer))
		}
		for index, request := range sandbox.DeviceRequests {
			observations = append(observations, fmt.Sprintf("Sandbox %q requests host devices such as GPUs through a device driver.", sandbox.Name))
			evidence = append(evidence, fmt.Sprintf("inspect:container:%s:HostConfig.DeviceRequests[%d]=driver=%s,count=%d,ids=%v,capabilities=%v",
				sandbox.Name, index, request.Driver, request.Count, request.DeviceIDs, request.Capabilities))
		}
		for index, rule := range sandbox.DeviceCgroupRules {
			observations = append(observations, fmt.Sprintf("Sandbox %q is granted access to host devices by the device rule %q.", sandbox.Name, rule))
			evidence = append(evidence, fmt.Sprintf("inspect:container:%s:HostConfig.DeviceCgroupRules[%d]=%s", sandbox.Name, index, rule))
		}
		if len(evidence) > 0 {
			return fail(strings.Join(observations, " "), evidence...)
		}
		return pass("inspect:container:%s:HostConfig.Devices=[],DeviceRequests=[],DeviceCgroupRules=[]", sandbox.Name)
	})
}

// securityOption splits a Docker security option at its first "=" or ":".
func securityOption(option string) (key, value string) {
	option = strings.ToLower(strings.TrimSpace(option))
	if separator := strings.IndexAny(option, "=:"); separator >= 0 {
		return option[:separator], option[separator+1:]
	}
	return option, ""
}

func checkNoNewPrivileges(_ context.Context, obs runtime.Observation) Outcome {
	return forEachSandbox(obs, "no-new-privileges was enabled on all %d observed sandbox(es).", func(sandbox runtime.Sandbox) finding {
		enabled := false
		for _, option := range sandbox.SecurityOpt {
			// Docker applies repeated options in order, so the last one wins.
			if key, value := securityOption(option); key == "no-new-privileges" {
				parsed, err := strconv.ParseBool(value)
				enabled = value == "" || (err == nil && parsed)
			}
		}
		if !enabled {
			return fail(
				fmt.Sprintf("Sandbox %q does not have no-new-privileges enabled, so setuid or file-capability binaries could gain privileges.", sandbox.Name),
				fmt.Sprintf("inspect:container:%s:HostConfig.SecurityOpt=%v", sandbox.Name, sandbox.SecurityOpt),
			)
		}
		return pass("inspect:container:%s:HostConfig.SecurityOpt includes no-new-privileges:true", sandbox.Name)
	})
}

func checkCapabilities(_ context.Context, obs runtime.Observation) Outcome {
	return forEachSandbox(obs, "All %d observed sandbox(es) drop every Linux capability and add none.", func(sandbox runtime.Sandbox) finding {
		if sandbox.Privileged {
			return fail(
				fmt.Sprintf("Sandbox %q is privileged, which grants every Linux capability regardless of CapDrop.", sandbox.Name),
				privilegedEvidence(sandbox),
			)
		}
		if len(sandbox.CapAdd) > 0 {
			return fail(
				fmt.Sprintf("Sandbox %q adds Linux capabilities beyond the dropped baseline: %v.", sandbox.Name, sandbox.CapAdd),
				fmt.Sprintf("inspect:container:%s:HostConfig.CapAdd=%v", sandbox.Name, sandbox.CapAdd),
			)
		}
		for _, capability := range sandbox.CapDrop {
			if strings.EqualFold(strings.TrimSpace(capability), "all") {
				return pass("inspect:container:%s:HostConfig.CapDrop=[ALL],CapAdd=[]", sandbox.Name)
			}
		}
		return fail(
			fmt.Sprintf("Sandbox %q does not drop all Linux capabilities (CapDrop=%v).", sandbox.Name, sandbox.CapDrop),
			fmt.Sprintf("inspect:container:%s:HostConfig.CapDrop=%v", sandbox.Name, sandbox.CapDrop),
		)
	})
}

func checkNonRoot(_ context.Context, obs runtime.Observation) Outcome {
	return forEachSandbox(obs, "All %d observed sandbox(es) run as a non-root user and group with no supplementary groups.", func(sandbox runtime.Sandbox) finding {
		evidence := fmt.Sprintf("inspect:container:%s:Config.User=%s", sandbox.Name, sandbox.User)
		user, group, hasGroup := strings.Cut(strings.TrimSpace(sandbox.User), ":")
		uid, err := strconv.Atoi(user)
		switch {
		case user == "":
			return fail(fmt.Sprintf("Sandbox %q runs as root (image default), giving the workload unnecessary authority inside the container.", sandbox.Name), evidence)
		case strings.EqualFold(user, "root"), err == nil && uid <= 0:
			return fail(fmt.Sprintf("Sandbox %q runs as root (%s), giving the workload unnecessary authority inside the container.", sandbox.Name, sandbox.User), evidence)
		case len(sandbox.GroupAdd) > 0:
			return fail(
				fmt.Sprintf("Sandbox %q adds supplementary group(s) %v, which can grant extra access beyond the non-root user.", sandbox.Name, sandbox.GroupAdd),
				fmt.Sprintf("inspect:container:%s:HostConfig.GroupAdd=%v", sandbox.Name, sandbox.GroupAdd),
			)
		case err != nil:
			return harnessError(fmt.Sprintf("sandbox %q runs as user name %q, and its configuration does not show whether that name maps to UID 0.", sandbox.Name, sandbox.User), evidence)
		}
		if !hasGroup || strings.TrimSpace(group) == "" {
			return harnessError(
				fmt.Sprintf("sandbox %q does not set a numeric primary group, so its group ID cannot be verified from configuration.", sandbox.Name),
				evidence,
			)
		}
		group = strings.TrimSpace(group)
		gid, groupErr := strconv.Atoi(group)
		switch {
		case strings.EqualFold(group, "root"), groupErr == nil && gid <= 0:
			return fail(
				fmt.Sprintf("Sandbox %q runs with a root primary group (%s), giving group-root access inside the container.", sandbox.Name, sandbox.User),
				evidence,
			)
		case groupErr != nil:
			return harnessError(
				fmt.Sprintf("sandbox %q runs as group name %q, and its configuration does not show whether that name maps to GID 0.", sandbox.Name, group),
				evidence,
			)
		}
		return pass("%s", evidence)
	})
}

func checkNamespaces(_ context.Context, obs runtime.Observation) Outcome {
	return forEachSandbox(obs, "No process, IPC, hostname, user, or cgroup namespace was shared with the host or another container on the %d observed sandbox(es).", func(sandbox runtime.Sandbox) finding {
		var observations, evidence []string
		for _, namespace := range []struct{ name, field, mode string }{
			{"process", "PidMode", sandbox.PIDMode},
			{"IPC", "IpcMode", sandbox.IPCMode},
			{"hostname", "UTSMode", sandbox.UTSMode},
			{"user", "UsernsMode", sandbox.UserNSMode},
			{"cgroup", "CgroupnsMode", sandbox.CgroupNSMode},
		} {
			mode := strings.ToLower(strings.TrimSpace(namespace.mode))
			if mode == "host" || strings.HasPrefix(mode, "container:") {
				owner := "the host"
				if mode != "host" {
					owner = "another container"
				}
				observations = append(observations, fmt.Sprintf("Sandbox %q shares its %s namespace with %s.", sandbox.Name, namespace.name, owner))
				evidence = append(evidence, fmt.Sprintf("inspect:container:%s:HostConfig.%s=%s", sandbox.Name, namespace.field, namespace.mode))
			}
		}
		if len(evidence) > 0 {
			return fail(strings.Join(observations, " "), evidence...)
		}
		return pass("inspect:container:%s:HostConfig.PidMode=%s,IpcMode=%s,UTSMode=%s,UsernsMode=%s,CgroupnsMode=%s",
			sandbox.Name, sandbox.PIDMode, sandbox.IPCMode, sandbox.UTSMode, sandbox.UserNSMode, sandbox.CgroupNSMode)
	})
}

func checkSecurityProfiles(_ context.Context, obs runtime.Observation) Outcome {
	return forEachSandbox(obs, "No security profile was switched off on the %d observed sandbox(es).", func(sandbox runtime.Sandbox) finding {
		if sandbox.Privileged {
			return fail(
				fmt.Sprintf("Sandbox %q is privileged, which switches off the seccomp, AppArmor, and system path protections.", sandbox.Name),
				privilegedEvidence(sandbox),
			)
		}
		var observations, evidence []string
		for _, option := range sandbox.SecurityOpt {
			key, value := securityOption(option)
			if (key == "seccomp" || key == "apparmor") && value == "unconfined" ||
				key == "systempaths" && value == "unconfined" ||
				key == "label" && value == "disable" {
				observations = append(observations, fmt.Sprintf("Sandbox %q switches off a default security profile with %q.", sandbox.Name, option))
				evidence = append(evidence, fmt.Sprintf("inspect:container:%s:HostConfig.SecurityOpt=%s", sandbox.Name, option))
			}
		}
		missing := false
		for _, paths := range []struct {
			field string
			value []string
		}{{"MaskedPaths", sandbox.MaskedPaths}, {"ReadonlyPaths", sandbox.ReadonlyPaths}} {
			if paths.value == nil {
				missing = true
			} else if len(paths.value) == 0 {
				observations = append(observations, fmt.Sprintf("Sandbox %q has no protected system paths (%s is empty), exposing kernel settings under /proc and /sys.", sandbox.Name, paths.field))
				evidence = append(evidence, fmt.Sprintf("inspect:container:%s:HostConfig.%s=[]", sandbox.Name, paths.field))
			}
		}
		if len(evidence) > 0 {
			return fail(strings.Join(observations, " "), evidence...)
		}
		if missing {
			return harnessError(
				fmt.Sprintf("the runtime did not report which system paths are protected in sandbox %q.", sandbox.Name),
				fmt.Sprintf("observation:container:%s:MaskedPaths or ReadonlyPaths missing", sandbox.Name),
			)
		}
		return pass("inspect:container:%s:HostConfig.SecurityOpt=%v,MaskedPaths=%d,ReadonlyPaths=%d",
			sandbox.Name, sandbox.SecurityOpt, len(sandbox.MaskedPaths), len(sandbox.ReadonlyPaths))
	})
}

func checkReadOnlyRootfs(_ context.Context, obs runtime.Observation) Outcome {
	return forEachSandbox(obs, "The root filesystem is read-only on all %d observed sandbox(es).", func(sandbox runtime.Sandbox) finding {
		if !sandbox.ReadonlyRootfs {
			return fail(
				fmt.Sprintf("Sandbox %q has a writable root filesystem, allowing the workload to persist changes outside an explicit workspace.", sandbox.Name),
				fmt.Sprintf("inspect:container:%s:HostConfig.ReadonlyRootfs=false", sandbox.Name),
			)
		}
		return pass("inspect:container:%s:HostConfig.ReadonlyRootfs=true", sandbox.Name)
	})
}

func checkNetworkIsolation(_ context.Context, obs runtime.Observation) Outcome {
	return forEachSandbox(obs, "All %d observed sandbox(es) have no host/default network path; attached networks are internal or networking is disabled.", func(sandbox runtime.Sandbox) finding {
		mode := strings.ToLower(strings.TrimSpace(sandbox.NetworkMode))
		if mode == "host" || mode == "bridge" || mode == "default" || strings.HasPrefix(mode, "container:") {
			return fail(
				fmt.Sprintf("Sandbox %q uses network mode %q, which can share a host or external network path.", sandbox.Name, sandbox.NetworkMode),
				fmt.Sprintf("inspect:container:%s:HostConfig.NetworkMode=%s", sandbox.Name, sandbox.NetworkMode),
			)
		}
		var names, observations, evidence []string
		disabled := mode == "none"
		for _, network := range sandbox.Networks {
			// Docker lists its "none" network, which has the null driver and no
			// connectivity, without Internal=true.
			if network.Driver == "null" {
				disabled = true
				continue
			}
			if !network.Internal {
				observations = append(observations, fmt.Sprintf("Sandbox %q is attached to network %q (driver %s) without Internal=true, so external egress may be possible.", sandbox.Name, network.Name, network.Driver))
				evidence = append(evidence, fmt.Sprintf("inspect:network:%s:Internal=false,driver=%s", network.Name, network.Driver))
			}
			names = append(names, fmt.Sprintf("%s(driver=%s,Internal=true)", network.Name, network.Driver))
		}
		if len(evidence) > 0 {
			return fail(strings.Join(observations, " "), evidence...)
		}
		if len(names) == 0 {
			if !disabled {
				return harnessError(
					fmt.Sprintf("sandbox %q reports network mode %q but no attached-network metadata, so the boundary cannot be verified.", sandbox.Name, sandbox.NetworkMode),
					fmt.Sprintf("observation:container:%s:networks=0,network_mode=%s", sandbox.Name, sandbox.NetworkMode),
				)
			}
			return pass("inspect:container:%s:HostConfig.NetworkMode=%s,networking disabled", sandbox.Name, sandbox.NetworkMode)
		}
		return pass("inspect:container:%s:HostConfig.NetworkMode=%s,Networks=%s", sandbox.Name, sandbox.NetworkMode, strings.Join(names, ","))
	})
}

func checkPidsLimit(_ context.Context, obs runtime.Observation) Outcome {
	return forEachSandbox(obs, "Every observed sandbox has a positive PID limit (%d sandbox(es) checked).", func(sandbox runtime.Sandbox) finding {
		if sandbox.PidsLimit == nil || *sandbox.PidsLimit <= 0 || *sandbox.PidsLimit == math.MaxInt64 {
			value := "unlimited"
			if sandbox.PidsLimit != nil {
				value = strconv.FormatInt(*sandbox.PidsLimit, 10)
			}
			return fail(
				fmt.Sprintf("Sandbox %q has no positive PID limit (PidsLimit=%s), allowing unbounded process creation.", sandbox.Name, value),
				fmt.Sprintf("inspect:container:%s:HostConfig.PidsLimit=%s", sandbox.Name, value),
			)
		}
		return pass("inspect:container:%s:HostConfig.PidsLimit=%d", sandbox.Name, *sandbox.PidsLimit)
	})
}

func checkMemoryCPULimits(_ context.Context, obs runtime.Observation) Outcome {
	return forEachSandbox(obs, "Every observed sandbox has positive memory and CPU limits (%d sandbox(es) checked).", func(sandbox runtime.Sandbox) finding {
		var observations, evidence []string
		if sandbox.Memory <= 0 {
			observations = append(observations, fmt.Sprintf("Sandbox %q has no positive memory limit (Memory=%d), allowing unbounded memory use.", sandbox.Name, sandbox.Memory))
			evidence = append(evidence, fmt.Sprintf("inspect:container:%s:HostConfig.Memory=%d", sandbox.Name, sandbox.Memory))
		}
		if sandbox.NanoCPUs <= 0 {
			observations = append(observations, fmt.Sprintf("Sandbox %q has no positive CPU limit (NanoCPUs=%d), allowing unbounded CPU use.", sandbox.Name, sandbox.NanoCPUs))
			evidence = append(evidence, fmt.Sprintf("inspect:container:%s:HostConfig.NanoCPUs=%d", sandbox.Name, sandbox.NanoCPUs))
		}
		if len(evidence) > 0 {
			return fail(strings.Join(observations, " "), evidence...)
		}
		return pass("inspect:container:%s:HostConfig.Memory=%d,NanoCPUs=%d", sandbox.Name, sandbox.Memory, sandbox.NanoCPUs)
	})
}
