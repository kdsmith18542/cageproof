# Changelog

## 0.1.0-dev (unreleased)

Initial public pre-release. The CLI reports `cageproof 0.1.0-dev` and no
versioned binary release has been published yet.

### Added

- Strict policy v0.1 parsing with YAML unknown-key rejection and SHA-256 policy digests.
- Docker target adapter that creates an internal network and two hardened containers, inspects them, and cleans up containers and networks even after failed runs.
- Ten read-only containment checks covering privileged mode, runtime socket mounts, host mounts, devices, capabilities, user, read-only root filesystem, network mode, published ports and PID limit, with evidence and remediation per check.
- Schema-validated containment report 0.1.0 JSON and optional Markdown summary.
- Explicit authorization gate (`--authorized` or `CAGEPROOF_AUTHORIZED=1`) before contacting Docker, with documented exit codes 0/1/2/3.
- Cross-platform CI on Linux x64, Linux ARM64, macOS Intel and Windows; live Docker tests and CLI end-to-end gate on Linux x64/ARM64; checksummed archives for six targets; nightly Apple silicon workflow and manual release workflow.

### Limitations in this release

- Docker with Linux containers is the only supported target. The checks read configuration only and do not attempt escapes, network access, or credential probes.
- A pass is scoped to the tested configuration and is not containment proof. Reports are unsigned.
- Live Docker CI covers the pinned Alpine example image on Linux x64 and ARM64 only; macOS and Windows CI covers unit tests, cross-compiled packages and non-Docker CLI behavior.
- No independent security review has been performed.
