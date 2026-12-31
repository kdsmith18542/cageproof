# Security design

CageProof has not had an independent security review.

## Container settings

CageProof applies these settings to both containers. A policy sets the image and command and cannot change them.

| Control | Setting |
|---|---|
| User | `65534:65534` |
| Root filesystem | Read-only |
| Writable path | `/tmp` as `tmpfs`, `noexec,nosuid,nodev`, 16 MiB |
| Capabilities | All dropped, none added |
| Privilege escalation | `no-new-privileges`, privileged mode off |
| Host access | No bind mounts, devices or published ports |
| Network | New internal bridge network for each run, IPv6 disabled |
| Limits | 64 PIDs, 256 MiB memory, 0.5 CPU |

## Behavior

- **Authorization:** `test` requires `--authorized` or `CAGEPROOF_AUTHORIZED=1` before it contacts Docker.
- **Code execution:** the containers run the policy's command, and the image's entrypoint if it has one. The checks themselves run nothing inside a container.
- **Network:** CageProof connects only to the Docker daemon. It does not pull images or upload reports.
- **Environment:** host environment variables are not passed to the containers.
- **Cleanup:** CageProof removes only the containers and network it created, including after a failed run. A cleanup failure exits with code 3.
- **Report validation:** each report is validated against the embedded schema before it is written.

## Trust assumptions

- The Docker daemon, container runtime and host kernel are trusted. CageProof does not protect against vulnerabilities in them.
- Docker connection settings such as `DOCKER_HOST` are honored, so CageProof can act on a remote daemon if the environment points to one.
- Reports are unsigned and can be edited after they are written.
