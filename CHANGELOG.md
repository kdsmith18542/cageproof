# Changelog

## 0.1.0-dev (unreleased)

Initial public pre-release. The CLI reports `cageproof 0.1.0-dev` and no
versioned binary release has been published yet.

### Added

- Strict policy v0.1 parsing with YAML unknown-key rejection and SHA-256 policy digests.
- Docker target adapter that creates an internal network and two hardened containers, inspects them, and cleans up containers and networks even after failed runs.
- `cageproof inspect`, which applies the checks to running containers named on the command line without changing them. It uses the same authorization gate, exit codes and report format as `cageproof test`.
- `cageproof inspect --compose-file <file>` and `--compose-project <name>` to select running containers by Docker Compose project label, resolving the project name from `COMPOSE_PROJECT_NAME`, top-level Compose `name`, or normalized directory name. `internal/compose` parses only project identity; CageProof does not start or alter Compose services.
- Optional policy `fixture` block (`compose_file` + `service`) for `cageproof test` and `validate`: resolves the service's image and command list relative to the policy file for CageProof's fixed hardened fixture, while rejecting build-only services, string commands, missing targets and policies that combine `fixture` with `target.image`/`target.command`. Added `examples/policy.compose.example.yaml` and `docs/fixtures.md`; the Action CI job runs `test` with the fixture policy against the real Docker daemon and checks its digest and configuration digest against the direct-image policy.
- GitHub Action `compose-file` and `compose-project` inputs for `inspect`, using the same Compose project selection and requiring exactly one of `containers`, `compose-file` or `compose-project`. The Action CI covers Compose-file/project selection, conflicting Compose/container inputs and missing Compose files.
- `cageproof diff`, a deterministic baseline-versus-current report comparison that surfaces policy/configuration/runtime changes, status changes, new and resolved failures/errors, added and missing trials, and skipped trials. It exits 1 on new failures, new errors or missing baseline trials.
- Strict report JSON decoding with unknown-field, trailing-document and schema validation, preserving the optional signature block allowed by schema 0.1.0.
- Optional Ed25519 report signing via `--signing-key` on `test` and `inspect`, `cageproof keygen` for PKCS#8/PKIX PEM key pairs, and `cageproof verify` for signature verification and tamper detection. Signed reports remain schema 0.1.0.
- GitHub Action `signing-key` input and `signed` output, with the CI Action job generating a test key, signing the fixed-sandbox report and verifying its signature.
- GitHub Action `baseline` input with `diff` and `regression` outputs; the baseline diff is kept as `containment-diff.md` in the report artifact and regressions fail the job. The CI Action job covers resolved, regressed, missing and invalid baselines.
- GitHub Action that runs `inspect` or `test` in a workflow, fails the job when a check fails or cannot be completed, and keeps the report as an artifact and in the run summary.
- Example Compose sandbox that passes every check, plus a deliberately weak overlay and walkthrough in `docs/demo.md` that is also used by the Action CI job and shown to produce three documented failures.
- Thirteen read-only containment checks covering privileged mode, runtime socket mounts, host mounts, devices, privilege escalation, capabilities, user and groups, shared namespaces, security profiles, read-only root filesystem, network, PID limit, and memory/CPU limits, with evidence and remediation per check.
- `resource.memory-cpu-limits` requires positive `HostConfig.Memory` and `HostConfig.NanoCPUs` values; the example Compose sandbox sets both limits.
- Schema-validated containment report 0.1.0 JSON and optional Markdown summary.
- Explicit authorization gate (`--authorized` or `CAGEPROOF_AUTHORIZED=1`) before contacting Docker, with documented exit codes 0/1/2/3.
- Cross-platform CI on Linux x64, Linux ARM64, macOS Intel and Windows; live Docker tests and CLI end-to-end gate on Linux x64/ARM64; checksummed archives for six targets; nightly Apple silicon workflow and manual release workflow.
- `govulncheck` vulnerability audit job required by the `Go checks` summary and also run in the nightly Apple silicon workflow, plus grouped weekly Dependabot updates for GitHub Actions and Go modules.
- Seed corpus and fuzz target for strict policy parsing (`FuzzParse`) and strict report decoding (`FuzzDecode`).

### Changed

- Results name every container that fails a check, not only the first.
- `isolation.device-passthrough` also fails on device requests such as GPUs, device cgroup rules and privileged mode.
- `isolation.runtime-socket` also fails when a mounted host directory is a standard location for a runtime socket.
- `isolation.cap-drop-all` also fails in privileged mode.
- `isolation.non-root` reports an error for user names other than `root`, because a name does not show the user ID.
- `isolation.non-root` now also requires a numeric primary group ID other than 0 and rejects all `HostConfig.GroupAdd` supplementary groups; a missing or named primary group is an error. Configuration digests cover `HostConfig.GroupAdd`.
- Markdown summaries show container settings as plain text, so Markdown or HTML in a mount path or other setting is not rendered. Metadata, remediation hints and limitations are escaped the same way, and summaries show signature metadata or `Signature: none`.
- Configuration digests cover device requests, device rules, shared namespaces, `GroupAdd` and protected system paths, so they differ from digests in earlier reports.
- `isolation.namespace-sharing` also rejects a host cgroup namespace (`HostConfig.CgroupnsMode=host`).
- Inline seccomp profiles are replaced by their digest regardless of the option key's case, so report evidence cannot echo profile contents.

### Fixed

- `isolation.non-root` passed user IDs written as `+0`.
- `isolation.no-new-privileges` passed when the option was set and then switched off again.
- `egress.network-isolation` failed containers with networking disabled (`--network none`).
- `--output` and `--summary` that resolve to the same file are now rejected with exit code 2 instead of overwriting the JSON report.
- `isolation.security-profiles` now rejects containers configured with `systempaths=unconfined` in `HostConfig.SecurityOpt`.

### Limitations in this release

- Docker with Linux containers is the only supported target. The checks read configuration only and do not attempt escapes, network access, or credential probes.
- A pass is scoped to the tested configuration and is not containment proof. Reports are unsigned by default; optional Ed25519 signing requires consumers to verify with a trusted public key.
- Live Docker CI covers the pinned Alpine example image on Linux x64 and ARM64 only; macOS and Windows CI covers unit tests, cross-compiled packages and non-Docker CLI behavior.
- No independent security review has been performed.
