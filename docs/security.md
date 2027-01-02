# Security design

CageProof has not had an independent security review.

## Container settings

`cageproof test` applies these settings to both containers. A policy sets the image and command and cannot change them.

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

- **Authorization:** `test` and `inspect` require `--authorized` or `CAGEPROOF_AUTHORIZED=1` before they contact Docker.
- **Existing containers:** `inspect` uses only Docker API calls that read the daemon version, the running container list when selecting a Compose project, container configuration and network configuration. It may read a local Compose file on the CLI to resolve the project name. It does not create, start, stop, change or remove containers or networks, and runs nothing inside them.
- **Code execution:** in `test`, the containers run the policy's command (or the image and command resolved from a policy `fixture` Compose service), and the image's entrypoint if it has one. The checks themselves run nothing inside a container.
- **Compose fixtures:** a `fixture` policy reads the referenced local Compose file and uses only the named service's `image` and `command` list. It does not run Docker Compose or apply other service settings; those are checked on running containers with `inspect`.
- **Network:** CageProof connects only to the Docker daemon. It does not pull images or upload reports.
- **Environment:** host environment variables are not passed to the containers.
- **Report contents:** reports can include container names, users, network names, devices and mount paths. Environment variables, labels and commands of existing containers are not included, and an inline seccomp profile is replaced by its digest.
- **GitHub Action:** the Action passes inputs to CageProof as data, never as shell code, and stops the runner from reading workflow commands in CageProof's output. It uses no secrets and needs no token permissions. See [GitHub Action](github-action.md#security).
- **Cleanup:** `test` removes only the containers and network it created, including after a failed run. A cleanup failure exits with code 3.
- **Report validation:** each report is validated against the embedded schema before it is written and when decoded by `diff` or `verify`.
- **Report signing:** optional Ed25519 signatures cover report content and signature metadata; private keys are read only from a local file passed to `--signing-key` and are never written into reports or logs. See [Report signing](signing.md).

## Trust assumptions

- The Docker daemon, container runtime and host kernel are trusted. CageProof does not protect against vulnerabilities in them.
- Docker connection settings such as `DOCKER_HOST` are honored, so CageProof can act on a remote daemon if the environment points to one.
- Reports are unsigned by default and can be edited after they are written. Signed reports are only trustworthy to consumers that verify them with a public key they already trust; CageProof does not provide identity, timestamping or revocation.
