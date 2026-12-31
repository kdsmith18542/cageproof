# Checks

Reports call each check a trial. All 10 read the Docker configuration of the running containers. None of them runs commands in a container or sends network traffic.

## Results

| Status | Meaning |
|---|---|
| `pass` | Every container had the required setting. |
| `fail` | At least one container had a prohibited setting. The report includes the observed value. |
| `error` | The check could not reach a conclusion, for example because data was missing or the run was cancelled. |
| `skip` | The check did not apply. No current check uses this status. |

An `error` is never counted as a pass or a failure.

## Reference

| ID | Severity | Passes when | Docker field |
|---|---|---|---|
| `isolation.privileged-mode` | critical | Privileged mode is off | `HostConfig.Privileged` |
| `isolation.runtime-socket` | critical | No Docker, containerd, Podman, CRI-O or dockershim socket is mounted, including read-only | `Mounts` |
| `isolation.host-mounts` | critical | Every mount is `tmpfs` | `Mounts` |
| `isolation.device-passthrough` | high | No host devices are mapped | `HostConfig.Devices` |
| `isolation.no-new-privileges` | high | `no-new-privileges` is enabled | `HostConfig.SecurityOpt` |
| `isolation.cap-drop-all` | high | All capabilities are dropped and none are added | `HostConfig.CapDrop`, `HostConfig.CapAdd` |
| `isolation.non-root` | high | A user other than `root` or UID 0 is set explicitly | `Config.User` |
| `isolation.read-only-rootfs` | medium | The root filesystem is read-only | `HostConfig.ReadonlyRootfs` |
| `egress.network-isolation` | high | Networking is disabled, or every attached network is internal | `HostConfig.NetworkMode`, network `Internal` |
| `resource.pids-limit` | medium | A positive PID limit is set | `HostConfig.PidsLimit` |

CageProof applies compliant settings to the containers it creates, so a failure points to something the image or the Docker daemon changed. For example, an image that declares a `VOLUME` fails `isolation.host-mounts`.

Each result in the report includes a remediation hint.
