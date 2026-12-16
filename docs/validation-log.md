# Validation log — initial vertical slice

This log records engineering checks run on 2026-12-16. It is not customer
validation and does not close the Phase 0 gate in [ROADMAP.md](../ROADMAP.md).

## Local development host

- Host: Windows 10, Go 1.27.5 (`windows/amd64`).
- `go test ./...`: all unit/integration packages passed (10-trial known-good
  fixture plus deterministic known-bad fixtures, CLI, policy, report, runner,
  runtime digest, and Docker config-hardening tests).
- `go vet ./...`: clean.
- `gofmt -l .`: clean.
- `go run ./cmd/cageproof validate --policy examples/policy.example.yaml`:
  valid, digest
  `cba8fa8428e606eb48772135a91dced3f51c4204a9829556feda0740e42a8f9b`.
- `go run ./cmd/cageproof test --policy examples/policy.example.yaml` without
  authorization: refused with exit code 2 before creating a target provider.
- `go test -race ./...` could not run locally because the host has no C
  toolchain (`-race requires cgo`); the Ubuntu CI job below ran it
  successfully.
- No local Docker daemon is installed on this host, so real-container checks
  ran in GitHub Actions.

## GitHub Actions — CI run 49733755776

- Repository: [`kdsmith18542/cageproof`](https://github.com/kdsmith18542/cageproof)
  (private).
- Commit: `369fd15175ea04094e4264cb26c92fa9de3eec4e`.
- Run: [`CI #49733755776`](https://github.com/kdsmith18542/cageproof/actions/runs/49733755776)
  — **success**.
- Trigger: push to `main`.

### Go checks job — success

- Ubuntu runner with Go selected from `go.mod`.
- `gofmt -l .`: clean.
- `go vet ./...`: clean.
- `go test -race ./...`: passed.
- Example policy validation: passed.

### Docker live checks job — success

- Docker Engine reported by the generated report: `29.4.2`.
- Pinned image: `alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f`.
- Live tests passed:
  - `TestLivePrepareSuiteAndCleanup` — two real sandboxes, hardened
    inspection, all 10 known-good structural trials passed, tracked resources
    present before cleanup, removed afterward, and second cleanup idempotent.
  - `TestLivePrepareFailureStillAllowsTrackedCleanup` — a deliberately failing
    sandbox command leaves tracked resources that cleanup removes.
  - `TestLiveUnavailableImageFailsWithoutResources` — missing image fails
    before creating network/container resources.
- End-to-end CLI run:
  `CageProof: 10 passed, 0 failed, 0 errors, 0 skipped.`
- Generated report: schema version `0.1.0`, total 10, passed 10, failed 0,
  errors 0, skipped 0, highest severity failed `none`; all trials reported
  `pass`; configuration digest
  `3aad80be0b97b61052118d0de59ef1261f3d675d9bbedfd0d289d9a8ac04df8b`.
- Artifact: `cageproof-live-report` (report JSON and Markdown summary,
  retained 7 days).

The live checks demonstrate the adapter and known-good fixture on a real
Docker daemon. Known-bad detector coverage is deterministic unit-test
coverage over mutated observations; a deliberately misconfigured live Docker
demo and behavioral containment probes remain future work.
