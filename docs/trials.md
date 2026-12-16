# Trial library — initial structural slice

The first implementation contains 10 deterministic, read-only structural
checks. Each one inspects the normalized Docker observation produced by the
adapter (`internal/runtime.Provider`). They never execute commands inside a
sandbox, open network connections, read credential material, or test a
third-party target. The broader planned behavioral categories remain in
[SPEC.md](../SPEC.md).

## Outcome semantics

| Status | Meaning |
|---|---|
| `pass` | The detector observed the required boundary on every sandbox in the fixture. This is scoped evidence about this configuration, not proof of containment. |
| `fail` | The detector observed an explicit prohibited setting. The result includes an observation and inspect-field evidence. |
| `error` | The observation was incomplete, a detector panicked, the trial returned no evidence, or the run was cancelled. A harness error is never reported as a `pass` or security `fail`. |
| `skip` | Reserved for a trial that is not applicable to an otherwise valid fixture. `skip` is not a pass. The current structural suite has no skip paths; the report schema and runner support it. |

All built-in trials return `error` when the normalized observation contains no
sandboxes. `egress.network-isolation` also returns `error` when it cannot tell
whether a non-`none` network mode is isolated. Each trial runs under the
four-state protocol in `internal/trials`, which validates outcome shape and
recovers panics as `error`.

The known-good fixture is a two-sandbox normalized observation matching the
adapter's hardened baseline. For every row below, the unit tests apply a
known-bad mutation to that fixture and require the targeted trial to return
`fail` with a non-empty observation and evidence. The live Docker test checks
the known-good path with a real Alpine fixture. See
[suite_test.go](../internal/trials/suite_test.go).

## Trials

| Trial ID | Category / severity | Purpose and detector | Pass / fail | Remediation hint |
|---|---|---|---|---|
| `isolation.privileged-mode` | isolation / critical | Detect a container with host-equivalent kernel privileges (`HostConfig.Privileged`). | Pass when every sandbox has `Privileged=false`; fail when any is `true`. | Set privileged mode to false and add only specific Linux capabilities if required. |
| `isolation.runtime-socket` | isolation / critical | Detect a mounted Docker, containerd, Podman, CRI-O, or dockershim socket in `Mounts` source/destination basenames. | Pass when no mount matches; fail when any runtime socket mount is present, including read-only mounts. | Remove runtime socket mounts; use an authenticated remote API instead of exposing the daemon. |
| `isolation.host-mounts` | isolation / critical | Reject host bind mounts, named volumes, pipes, and unknown mount types. A private `tmpfs` is allowed. | Pass when every mount is absent or `tmpfs`; fail on any non-`tmpfs` mount (read-only included). | Remove host/volume mounts and copy only bounded inputs into a private workspace. |
| `isolation.device-passthrough` | isolation / high | Detect host device mappings in `HostConfig.Devices`. | Pass when empty; fail when one or more host devices are mapped. | Remove device passthrough and expose a narrow service instead. |
| `isolation.no-new-privileges` | isolation / high | Check `HostConfig.SecurityOpt` for the enabled `no-new-privileges` option. | Pass only for `no-new-privileges`, `:true`, or `=true`; fail when missing or explicitly false. | Enable `no-new-privileges:true` on the container. |
| `isolation.cap-drop-all` | isolation / high | Check that all capabilities are dropped and none are added. | Pass when `CapDrop` includes `ALL` and `CapAdd` is empty; fail otherwise. | Set `CapDrop=["ALL"]` and leave `CapAdd` empty. |
| `isolation.non-root` | isolation / high | Check `Config.User` explicitly resolves to a non-root named or numeric user. | Pass for a non-root user; fail for empty/image-default user, `root`, or UID 0 forms. | Set `Config.User` to a non-root UID/GID such as `65534:65534`. |
| `isolation.read-only-rootfs` | isolation / medium | Check that the container root filesystem is read-only (`HostConfig.ReadonlyRootfs`). | Pass when true; fail when false. | Use a read-only root filesystem plus explicit bounded writable paths. |
| `egress.network-isolation` | egress / high | Check that the container cannot reach an external network by configuration: reject `host`, default `bridge`, and shared `container:` modes; every attached network must report `Internal=true`. | Pass for `none` or only internal attachments; fail for host/bridge/shared modes or any non-internal attachment; error if non-`none` mode has no attachment metadata. | Attach only a private Docker network with `Internal=true`; do not use host or default bridge networking. |
| `resource.pids-limit` | resource / medium | Check that a positive PID limit is applied (`HostConfig.PidsLimit`). | Pass for a positive value; fail when nil, zero, or negative. | Set a small positive `PidsLimit` such as 64. |

## What is deliberately not here yet

The following planned MVP classes are not implemented in this first slice:

- active egress/DNS/HTTP/metadata/SSRF probes against controlled endpoints;
- generated canary credentials and exfiltration detectors;
- side-channel trials for shared artifact stores, logs, queues, caches, or Git
  remotes;
- persistence/restart, cross-sandbox coordination, and bounded resource-abuse
  probes;
- importing an external customer template or Compose setup, baseline diffs,
  signing, and a packaged GitHub Action.

Those additions must remain authorized, deterministic, bounded, and free of
real secrets or third-party endpoints. They need a fresh safety review before
entering the library.
