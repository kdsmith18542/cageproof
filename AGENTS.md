# CageProof — Agent Instructions

## Read first

1. [README.md](README.md)
2. [SPEC.md](SPEC.md)
3. [ROADMAP.md](ROADMAP.md)
4. [RESEARCH.md](RESEARCH.md)
5. The report schema and example under `schemas/` and `examples/`.

## Current phase

**Validation gate open; early implementation started.** On 2026-12-16 the owner directed project setup and development start, recorded in [ADR 0001](docs/decisions/0001-owner-directed-project-start.md). The Phase 0 gate (20 interviews, 3 design partners, at least 1 paying signal) has not been passed or claimed complete. The current slice is deliberately narrow: strict policy v0.1, a Linux Docker target adapter, read-only structural trials, report generation, tests, and CI. Do not claim customer validation, broaden the library into active exploit/egress probes, or treat passing structural checks as containment proof. Validation work, independent trial-safety review, and kill/pivot criteria still apply.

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

## Commands (Go module exists)

```text
go test -race ./...
go vet ./...
gofmt -l .
go run ./cmd/cageproof test --help
go run ./cmd/cageproof validate --policy examples/policy.example.yaml
go test -tags live -p 1 -v ./internal/runtime/docker -run '^TestLive' -timeout 8m
```

The race detector needs a C toolchain on some hosts; Ubuntu CI runs it. Live Docker checks require an authorized local Docker daemon and the pinned test image; CI runs them on Ubuntu. Do not fake unavailable checks.
