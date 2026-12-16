# CageProof quickstart (initial slice)

CageProof is at an early implementation stage. The validation gate is still
open; see [ADR 0001](decisions/0001-owner-directed-project-start.md).

## Prerequisites

- Go 1.27.5 or the version selected by [go.mod](../go.mod). The module is
  `github.com/kdsmith18542/cageproof`.
- A Docker Engine with Linux container support, reachable by the Docker Go SDK
  through its standard environment variables (`DOCKER_HOST`, TLS variables, or
  the local socket/named pipe).
- The target image already available locally. CageProof never pulls images
  implicitly.

This development workstation has Go installed but no local Docker host, so the
live Docker checks run in GitHub Actions. Build, unit tests, formatting, vet,
and the policy CLI work locally.

## Validate a policy

```sh
go run ./cmd/cageproof validate --policy examples/policy.example.yaml
```

The command strictly parses the YAML (unknown keys fail closed), checks the
version 0.1 bounds, and prints the canonical policy SHA-256 digest. The policy
shape is documented by
[policy.schema.json](../schemas/policy.schema.json); the runnable example is
[policy.example.yaml](../examples/policy.example.yaml).

## Run the first structural suite

Only pass `--authorized` (or set `CAGEPROOF_AUTHORIZED=1`) after confirming you
own the target Docker environment or are explicitly authorized to test it.

```sh
docker pull alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f

go run ./cmd/cageproof test \
  --policy examples/policy.example.yaml \
  --target docker \
  --authorized \
  --output reports/containment-report.json \
  --summary reports/containment-summary.md
```

With `--output -` (the default), the JSON report is written to stdout and
progress goes to stderr. `reports/` is already ignored by git. CageProof never
uploads reports by default.

The run creates a uniquely named private Docker network and two containers from
the target image, inspects their normalized configuration, runs the 10
read-only structural checks listed in [trials.md](trials.md), removes the
containers and network it created, and validates the generated report against
the embedded report schema before writing it. If preparation, cleanup, or
report construction fails, CageProof exits with a harness error and does not
write a passing report.

### Exit codes

| Code | Meaning |
|---:|---|
| 0 | All trials passed or skipped; no containment failure or harness error |
| 1 | At least one containment trial failed |
| 2 | Invalid command, flags, policy, authorization refusal, or output error |
| 3 | Harness, Docker-runtime, cleanup, or trial error — never treated as a containment failure |

If a run contains both a failed trial and a harness error, the process exits
with `3` so CI does not misclassify the run as a simple security failure.

## Test and contribute

```sh
go test ./...
go vet ./...
gofmt -l .
go test -race ./...
```

The race detector needs a C toolchain/cgo on platforms where it is not
available by default. The Ubuntu CI job runs `go test -race ./...`.

The opt-in live Docker test runs the real adapter, all structural trials, and
cleanup checks against the pinned Alpine image:

```sh
docker pull alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
go test -tags live -p 1 -v ./internal/runtime/docker -run '^TestLive' -timeout 8m
```

GitHub Actions runs formatting, vet, race-enabled unit tests, the live Docker
tests, an end-to-end CLI run, and artifact upload; see
[ci.yml](../.github/workflows/ci.yml).

## Current scope

The Docker adapter creates a direct-image fixture; it does not yet import an
existing Compose project or arbitrary sandbox provisioning template. The
initial trial library checks configuration only and does not send packets, run
in-sandbox probes, place canaries, or test shared channels. See
[trials.md](trials.md) and [security.md](security.md) before extending it.
