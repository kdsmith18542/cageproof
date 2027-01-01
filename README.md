# CageProof

[![CI](https://github.com/kdsmith18542/cageproof/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/kdsmith18542/cageproof/actions/workflows/ci.yml)
[![License](https://img.shields.io/github/license/kdsmith18542/cageproof?color=blue)](LICENSE)
[![Go](https://img.shields.io/github/go-mod/go-version/kdsmith18542/cageproof)](go.mod)
[![Security Policy](https://img.shields.io/badge/security-policy-blue.svg)](SECURITY.md)

**Deterministic containment regression checks for AI-agent container sandboxes.**

CageProof reads a strict policy that names a container image and command,
creates two containers with a fixed set of hardened settings, inspects them
with read-only checks and writes a schema-validated JSON report with evidence
for each check. It is a Go command-line tool for local use and CI.

**Status:** early development (`0.1.0-dev`), no release yet. The policy and
report formats may change.

## What it does

Given a policy that names a container image and a command, `cageproof test`:

1. Creates a private internal Docker network and two containers from the image, using fixed hardened settings.
2. Inspects the running containers and applies 10 read-only [checks](docs/trials.md), covering privileges, mounts, devices, capabilities, user, root filesystem, network and PID limit.
3. Removes the containers and the network.
4. Writes a schema-validated JSON report and, optionally, a Markdown summary.

The checks only read container configuration. CageProof does not pull images,
run commands inside the containers, or probe network access, credential theft,
data exchange or escapes.

## Limitations

- CageProof tests an image under its own container settings. It does not inspect existing containers, Compose projects or other sandbox definitions, so a pass says nothing about how the image is run elsewhere.
- The checks are structural and read-only. A pass is not proof that a sandbox cannot be escaped.
- Reports are not signed and can be edited after they are written.
- Docker with Linux containers is the only supported target; macOS and Windows builds exist but cannot run the Docker target in CI.
- Live Docker tests run in CI on Linux x64 and Linux ARM64 only against the pinned example image. The checks have not had an independent security review.

## Quick start

Requires Go 1.27.5 or later and a Docker Engine running Linux containers. CageProof does not pull images, so pull the example image first.

```sh
git clone https://github.com/kdsmith18542/cageproof.git
cd cageproof
go build -o bin/cageproof ./cmd/cageproof

docker pull alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f

./bin/cageproof test \
  --policy examples/policy.example.yaml \
  --authorized \
  --output reports/containment-report.json \
  --summary reports/containment-summary.md
```

`--authorized` confirms that you own the Docker environment or have permission
to test it. Setting `CAGEPROOF_AUTHORIZED=1` has the same effect. Without
either, CageProof exits with code 2 before contacting Docker. Without
`--output`, the report goes to stdout. Reports stay on the local machine;
there is no telemetry.

## Policy

```yaml
version: "0.1"
name: default-coding-agent
target:
  name: agent-sandbox-template
  image: my-agent-sandbox:latest
  command: ["sleep", "3600"]
network:
  mode: isolated
```

The command must keep the container running while it is inspected. `isolated`
is the only network mode in version 0.1, and unknown keys are rejected. To
check a policy without running it:

```sh
./bin/cageproof validate --policy examples/policy.example.yaml
```

## Commands

| Command | Purpose |
|---|---|
| `cageproof test` | Prepare isolated containers, run the containment suite and write a report |
| `cageproof validate` | Strictly validate a policy YAML file and print its SHA-256 digest |
| `cageproof version` | Print the build version |
| `cageproof help` | Print usage |

## Exit codes

| Code | Meaning |
|---:|---|
| 0 | No check failed or errored |
| 1 | At least one check failed |
| 2 | Invalid command, flags or policy, missing authorization, or output could not be written |
| 3 | Docker, cleanup or check error; takes precedence over 1 |

## Documentation

| Page | Contents |
|---|---|
| [Checks](docs/trials.md) | The 10 read-only containment checks and their evidence |
| [Security design](docs/security.md) | Container settings, behavior and trust assumptions |
| [Development](docs/development.md) | Layout, tests, live Docker gate, CI jobs, packages and releases |
| [Security policy](SECURITY.md) | Reporting vulnerabilities, scope and expectations |
| [Changelog](CHANGELOG.md) | Current pre-release state and limitations |
| [Policy schema](schemas/policy.schema.json) and [example](examples/policy.example.yaml) | Policy format |
| [Report schema](schemas/containment-report.schema.json) and [example](examples/containment-report.example.json) | Report format |

## Development

```sh
gofmt -l .
go vet ./...
go test -race ./...
```

The race detector needs a C toolchain. The live tests need Docker and the
pinned example image:

```sh
go test -tags live -p 1 -v ./internal/runtime/docker -run '^TestLive' -timeout 8m
```

CI runs native unit tests on Linux x64, Linux ARM64, macOS Intel and Windows,
the live Docker suite and CLI end-to-end gate on both Linux architectures,
cross-compiles checksummed archives for six targets, verifies identical live
gate results across architectures, and replays packaged binaries on macOS and
Windows. See [Development](docs/development.md).

## Security

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).
Never include real credentials, customer data, or details of systems you are
not authorized to test.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
