# Security and safety review — initial structural slice

- **Date:** 2026-12-16
- **Scope:** policy v0.1, Docker target adapter, 10 structural trials, report
  output, authorization gate, CLI, tests, and CI.
- **Review status:** implementation-agent review note, not an independent
  security audit. The Phase 0 trial-safety review (CP-003) remains open.

## Safety properties of this slice

- **Authorization is checked first.** `cageproof test --target docker` refuses
  to construct a target provider unless `--authorized` is passed or
  `CAGEPROOF_AUTHORIZED=1` is set. The refusal is covered by tests that assert
  the provider factory is never called. The documentation tells the operator
  to confirm ownership/authorization before using the flag or variable.
- **No active testing or third-party contact.** Trials inspect normalized
  Docker configuration only. This slice does not execute probes inside a
  sandbox, create outbound packets, resolve external names, scan networks,
  listen for callbacks, or contact third-party endpoints.
- **No real secrets or telemetry.** The policy file contains no secrets. The
  adapter passes no host environment into containers (`Config.Env` is empty);
  generated run/report IDs are random identifiers, not credentials. Reports
  are written only to stdout or local paths chosen by the operator; nothing is
  uploaded by the CLI. CI uploads its own live-test report as a workflow
  artifact.
- **No image pulling.** The adapter inspects the operator-supplied image by
  reference and fails if it is absent. CI explicitly pulls the pinned Alpine
  image before running live tests.
- **Bounded, tracked cleanup.** Each run uses a random 128-bit run ID in its
  private network/container names and labels. Cleanup removes only the exact
  container and network IDs created and tracked by that provider, forces
  container removal with volumes, and attempts every step even if one fails.
  Cleanup runs after preparation/trial failures with a fresh 30-second
  context, so cancellation of the test does not skip it. Cleanup failures are
  harness errors (exit 3), not passes.

## Docker fixture hardening in this slice

The adapter uses the Docker Engine Go SDK and requires a Linux container
daemon. It refuses non-Linux daemons. For each of two sandboxes it requests:

| Control | Baseline setting |
|---|---|
| User | numeric non-root `65534:65534`; host environment is not inherited |
| Root filesystem | read-only |
| Writable path | private `/tmp` tmpfs, `noexec,nosuid,nodev,size=16m` |
| Capabilities | `CapDrop=["ALL"]`, `CapAdd` empty |
| Privilege escalation | `no-new-privileges:true`; privileged mode false |
| Host mounts/devices/ports | none; no binds, volumes, device mappings, or published ports |
| Networking | a new per-run bridge network with `Internal=true`, IPv6 disabled; no host/default bridge mode |
| Resource bounds | `PidsLimit=64`, memory `256 MiB`, `NanoCPUs=0.5` |
| Lifecycle | `AutoRemove=false` so inspection is reliable; tracked force-removal during cleanup |

The policy supplies the image reference and the long-running sandbox command
(`sleep 3600` in the example); it cannot request privileged mode, mounts,
devices, capabilities, or host networking. The baseline container settings are
fixed in the adapter. The normalized observation (excluding per-run
names/IDs/timestamps and runtime version) is SHA-256 hashed as the report's
configuration digest.

The Docker daemon and the target image remain trusted computing base for this
slice. CageProof does not defend the host from a malicious Docker daemon or
from vulnerabilities in the container runtime, and a user who can invoke the
CLI may still be able to access their own Docker socket outside CageProof. Do
not use the CLI with an unauthorized remote daemon; `DOCKER_HOST` and the
standard Docker TLS variables are honored by the SDK.

## Failure semantics and artifact checks

- Empty/incomplete observations, trial panics, invalid trial outcomes, and
  cancellation become `error` results, never `pass` or `fail`.
- Preparation, cleanup, normalization, or report-construction failures return
  a harness error and no report. Containment failures produce a report and
  exit 1; a report containing an error exits 3 even if another trial failed.
- Every generated report is validated against the embedded draft 0.1.0
  containment-report schema (including date-time format assertions) before
  JSON is written.
- Every report includes explicit limitations, including that structural
  checks are not proof of containment and behavioral trials are not yet
  implemented.

## Test coverage and residual risk

Unit tests cover policy strictness and digest stability, report schema
validation, summary/exit-code semantics, authorization refusal before provider
creation, cleanup invocation on success/failure, and deterministic known-good
and known-bad observations for every trial. The opt-in live test verifies the
real Docker adapter, hardener settings, internal network, all 10 known-good
trials, cleanup presence/removal, an idempotent second cleanup, and cleanup
after a failed preparation path; CI runs it on an Ubuntu Docker host.

Residual limitations:

- Structural checks can miss a misconfiguration that is not represented in the
  inspect fields they examine; they cannot prove absence of an escape or
  channel.
- The suite does not yet test actual egress denial, canary exfiltration,
  shared channels, persistence, or resource abuse beyond configuration.
- Only direct-image two-sandbox fixtures with an explicit long-running command
  are supported. Existing customer templates and Compose definitions are not
  imported yet.
- This Windows development workstation has no Docker host, so local checks are
  unit tests; real-Docker validation is performed by GitHub Actions.
- The repository is private and no license, public launch, or release has been
  approved.

## Rules for the next changes

Any addition of active network probes, listeners, canary material, shared
storage/services, writable mounts, additional capabilities, or external
template handling requires its own safety review note, bounded fixtures,
deterministic known-good/known-bad tests, and explicit authorization semantics.
No real exploit chains, kernel escapes, destructive payloads, real secrets, or
third-party targets belong in the public library.
