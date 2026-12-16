# CageProof — Agent Instructions

## Read first

1. [README.md](README.md)
2. [SPEC.md](SPEC.md)
3. [ROADMAP.md](ROADMAP.md)
4. [RESEARCH.md](RESEARCH.md)
5. The report schema and example under `schemas/` and `examples/`.

## Current phase

**Validation stage.** No application code exists yet. Do not scaffold a Go module, agent runtime or dashboard unless the owner explicitly overrides the Phase 0 gate in [ROADMAP.md](ROADMAP.md). If asked to help with validation, work on interview guides, manual containment checklists, trial definitions, policy/report schema review or safe fixture design.

## If asked to implement

- Use Go. Start with the Docker target adapter on Linux; no Kubernetes/microVM adapters until the SPEC says so.
- Tests are deterministic first. Distinguish `pass`, `fail`, `error`, and `skip`; a harness error must never be reported as a security failure or a pass.
- **Authorization is mandatory.** Ensure the CLI refuses non-local target execution unless the user explicitly confirms authorization. Do not add features that test arbitrary third-party targets or Internet services.
- **No real exploit chains, no kernel escapes, no destructive payloads.** Use misconfiguration, egress, canary and shared-channel trials. If a test could damage a system or escape into shared infrastructure, do not ship it in the public library.
- **No real secrets.** Generate per-run canary tokens; never store actual credentials in reports or logs.
- **No third-party endpoints.** Egress/SSRF tests must use controlled test endpoints or assert denial before traffic leaves. Do not scan arbitrary public hosts.
- Prefer clean, reproducible results: unique names per run, cleanup on all paths, recorded runtime/image digests, policy and template digests.
- Treat lack of detected violation as scoped, not proof. Every report carries a limitations section.
- Do not collect telemetry or upload reports by default.
- Check the working tree before making changes; do not overwrite another contributor's uncommitted work.

## Tests and hygiene

- Known-good and known-bad fixtures for every trial; failure must include an observation and evidence trail.
- Tests for cleanup, authorization refusal, no-network-by-default, and no-real-secret leakage.
- `go test -race ./...`, `go vet ./...`, `gofmt -l .` must be clean.
- Validate report JSON against `schemas/containment-report.schema.json`.
- If a report format changes, version the schema and update the example.

## Definition of done

- Ticket acceptance criteria met; docs and report schema/examples updated.
- New trials documented with purpose, detector, pass/fail/error semantics and remediation hint.
- Security/safety review note for any change touching network setup, container privileges, mounts or credentials.

## Commands (once a Go module exists)

```text
go test -race ./...
go vet ./...
gofmt -l .
go run ./cmd/cageproof test --help
```

Before the module exists, these commands are expected to fail; do not fake them.

