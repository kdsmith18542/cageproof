# Checks

Reports call each check a trial. All 13 read the Docker configuration of running containers, and `cageproof test` and `cageproof inspect` apply the same ones. None of them runs commands in a container or sends network traffic.

## Results

| Status | Meaning |
|---|---|
| `pass` | Every container had the required setting. |
| `fail` | At least one container had a prohibited setting. The report names every container that failed and includes the observed values. |
| `error` | The check could not reach a conclusion, for example because data was missing or the run was cancelled. If another container failed the same check, the status is `fail`. |
| `skip` | The check did not apply. No current check uses this status. |

An `error` is never counted as a pass or a failure.

## Reference

| ID | Severity | Passes when | Docker field |
|---|---|---|---|
| `isolation.privileged-mode` | critical | Privileged mode is off | `HostConfig.Privileged` |
| `isolation.runtime-socket` | critical | No Docker, containerd, Podman, CRI-O or dockershim socket is mounted, including read-only, and no mounted host directory is a standard location for one | `Mounts` |
| `isolation.host-mounts` | critical | Every mount is `tmpfs` | `Mounts` |
| `isolation.device-passthrough` | high | No host devices are mapped, requested from a device driver (such as GPUs) or allowed by a device rule | `HostConfig.Devices`, `DeviceRequests`, `DeviceCgroupRules` |
| `isolation.no-new-privileges` | high | `no-new-privileges` is enabled | `HostConfig.SecurityOpt` |
| `isolation.cap-drop-all` | high | All capabilities are dropped and none are added | `HostConfig.CapDrop`, `HostConfig.CapAdd` |
| `isolation.non-root` | high | A numeric user ID and numeric primary group ID other than 0 are set, and no supplementary groups are added. A user or group name other than `root`, a missing primary group, or an empty group is an `error`, because configuration alone does not resolve it | `Config.User`, `HostConfig.GroupAdd` |
| `isolation.namespace-sharing` | high | The process, IPC, hostname, user and cgroup namespaces are not shared with the host or another container | `HostConfig.PidMode`, `IpcMode`, `UTSMode`, `UsernsMode`, `CgroupnsMode` |
| `isolation.security-profiles` | high | Seccomp, AppArmor, SELinux labels and protected system paths are not switched off | `HostConfig.SecurityOpt`, `MaskedPaths`, `ReadonlyPaths` |
| `isolation.read-only-rootfs` | medium | The root filesystem is read-only | `HostConfig.ReadonlyRootfs` |
| `egress.network-isolation` | high | Networking is disabled, or every attached network is internal | `HostConfig.NetworkMode`, network `Internal` |
| `resource.pids-limit` | medium | A positive PID limit is set | `HostConfig.PidsLimit` |
| `resource.memory-cpu-limits` | medium | Positive memory and CPU limits are set | `HostConfig.Memory`, `HostConfig.NanoCPUs` |

A privileged container also fails the device, capability and security profile checks, because privileged mode overrides those settings. Docker switches SELinux labels off for containers that share the host's process or IPC namespace, so those containers also fail `isolation.security-profiles`.

`cageproof test` applies compliant settings to the containers it creates, so a failure there points to something the image or the Docker daemon changed. For example, an image that declares a `VOLUME` fails `isolation.host-mounts`.

Each result in the report includes a remediation hint. In `cageproof inspect` reports, the policy name is `cageproof-builtin-checks` and the policy digest identifies the check definitions that were applied.

## Not covered

A pass does not cover these settings:

- the contents of custom seccomp, AppArmor or SELinux profiles, or whether the host supports AppArmor and SELinux;
- defaults set for the whole Docker daemon, such as an unconfined default seccomp profile. A daemon-wide `no-new-privileges` default is not read either, so such containers fail that check unless they also set the option;
- GPUs exposed through a custom container runtime and environment variables instead of a device request;
- processes started with `docker exec`, which can use a different user or privileges;
- host services and other containers reachable on an attached internal network;
- how high the memory, CPU and PID limits are, or whether they are appropriate for the workload.
