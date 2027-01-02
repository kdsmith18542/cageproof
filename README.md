# CageProof

[![CI](https://github.com/kdsmith18542/cageproof/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/kdsmith18542/cageproof/actions/workflows/ci.yml)
[![License](https://img.shields.io/github/license/kdsmith18542/cageproof?color=blue)](LICENSE)
[![Go](https://img.shields.io/github/go-mod/go-version/kdsmith18542/cageproof)](go.mod)
[![Security Policy](https://img.shields.io/badge/security-policy-blue.svg)](SECURITY.md)

**Deterministic containment regression checks for AI-agent container sandboxes.**

CageProof applies read-only checks to Docker container settings and writes a
schema-validated JSON report with evidence for each check. It can check
containers that are already running, or test an image in two containers that it
creates with a fixed set of hardened settings. It is a Go command-line tool for
local use and CI.

**Status:** early development (`0.1.0-dev`), no release yet. The policy and
report formats may change.

## What it does

Both commands apply the same 13 read-only [checks](docs/trials.md), covering
privileges, mounts, devices, capabilities, user and groups, namespaces,
security profiles, root filesystem, network, and PID, memory and CPU limits.
Both write a schema-validated JSON report and, optionally, a Markdown summary.

`cageproof inspect` checks running containers that you name. It reads their
configuration from Docker and does not create, change, stop or remove anything.

`cageproof test` checks an image and command named in a policy:

1. Creates a private internal Docker network and two containers from the image, using fixed hardened settings.
2. Inspects the running containers.
3. Removes the containers and the network.

The checks only read container configuration. CageProof does not pull images,
run commands inside the containers, or probe network access, credential theft,
data exchange or escapes.

## Limitations

- `cageproof test` runs an image under CageProof's own container settings, so a pass says nothing about how the image is run elsewhere. Use `cageproof inspect` for that.
- `cageproof inspect` covers only running containers, as they are configured at that moment. It can select a Compose project by file or project name, but does not start or manage Compose services, inspect Compose-only settings, or read Kubernetes manifests or other sandbox definitions.
- Some settings are outside the checks. See [what the checks do not cover](docs/trials.md#not-covered).
- The checks are structural and read-only. A pass is not proof that a sandbox cannot be escaped.
- Reports are unsigned by default and can be edited after they are written. Optional Ed25519 signing verifies integrity and key possession only when consumers supply a trusted public key.
- Docker with Linux containers is the only supported target; macOS and Windows builds exist but cannot run the Docker target in CI.
- Live Docker tests run in CI on Linux x64 and Linux ARM64 with the pinned example image. The checks have not had an independent security review.

## Quick start

Requires Go 1.27.5 or later and a Docker Engine running Linux containers.

```sh
git clone https://github.com/kdsmith18542/cageproof.git
cd cageproof
go build -o bin/cageproof ./cmd/cageproof
```

### Check running containers

Name one or more running containers, by name or ID. Flags come first.

```sh
./bin/cageproof inspect \
  --authorized \
  --output reports/containment-report.json \
  --summary reports/containment-summary.md \
  my-agent-1 my-agent-2
```

To check every running container in a Compose project, select the project by
Compose file or explicit project name:

```sh
./bin/cageproof inspect --authorized --compose-file compose.yaml
./bin/cageproof inspect --authorized --compose-project myproject
```

`--compose-file` resolves the project name from `COMPOSE_PROJECT_NAME`, the
Compose file's top-level `name`, or the normalized directory name. Compose
selectors cannot be combined with container arguments, and they select only
running containers carrying the Compose project label; CageProof does not start
services. You can also pass container IDs directly, for example
`$(docker compose ps -q)`.

If any named container is missing or stopped, the command exits with code 3 and
writes no report. `--name` sets the target name in the report. Reports can
include container names, users, network names, devices and mount paths. They do
not include environment variables, labels or commands.

### Test an image

CageProof does not pull images, so pull the example image first.

```sh
docker pull alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f

./bin/cageproof test \
  --policy examples/policy.example.yaml \
  --authorized \
  --output reports/containment-report.json \
  --summary reports/containment-summary.md
```

### Failure demo

To see a failure, overlay the deliberately weak example on the passing
Compose sandbox, inspect it, then compare the fixed report:

```sh
docker compose -f examples/sandbox.compose.yaml \
  -f examples/misconfigured.compose.yaml up --detach --wait

./bin/cageproof inspect \
  --authorized \
  --compose-file examples/sandbox.compose.yaml \
  --output reports/weak-report.json

docker compose -f examples/sandbox.compose.yaml \
  -f examples/misconfigured.compose.yaml down
```

The inspect exits with code 1 and reports `isolation.non-root`,
`isolation.runtime-socket` and `isolation.host-mounts` as failures. See
[Failure demo](docs/demo.md) for the full walkthrough, including the fix and
`cageproof diff`.

### GitHub Actions

The CageProof Action runs either command in a workflow, fails the job when a
check fails, and keeps the report as an artifact. It inspects containers that
an earlier step started:

```yaml
- uses: kdsmith18542/cageproof@COMMIT_SHA
  with:
    authorized: true
    containers: my-agent-1 my-agent-2
```

See [GitHub Action](docs/github-action.md) for a complete workflow, the inputs
and how to pin a commit. The Action also supports optional `signing-key` and
`baseline` inputs for report signing and baseline-diff regressions, and
`compose-file`/`compose-project` selectors for `inspect`.

### Authorization

`--authorized` confirms that you own the Docker environment or have permission
to test it. Setting `CAGEPROOF_AUTHORIZED=1` has the same effect. Without
either, CageProof exits with code 2 before contacting Docker. Without
`--output`, the report goes to stdout. Reports stay on the local machine;
there is no telemetry.

## Policy

`cageproof test` reads a policy file. `cageproof inspect` does not use one.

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

A policy can instead resolve `target.image` and `target.command` from a Compose
service with a top-level `fixture` block; see
[Compose fixtures](docs/fixtures.md) and
[`examples/policy.compose.example.yaml`](examples/policy.compose.example.yaml).
`cageproof test` still runs the service image and command in CageProof's fixed
hardened fixture; Compose service settings are not applied by `test`.

### Baseline diff

`cageproof diff` compares a baseline report with a newer report. Both inputs
must be schema-valid report JSON, and the output is deterministic Markdown:

```sh
./bin/cageproof diff \
  --baseline reports/baseline.json \
  --current reports/current.json \
  --output reports/diff.md
```

It shows policy, configuration and runtime changes, new and resolved failures
and errors, per-trial status changes, added trials, missing baseline trials and
skipped trials. New failures, new errors or missing baseline trials are
regressions and exit with code 1. See [Baseline diff](docs/diff.md).

### Report signing

Reports are unsigned by default. Create an Ed25519 key pair, sign a report with
`--signing-key`, and verify it with the public key:

```sh
./bin/cageproof keygen \
  --private-key keys/cageproof-private.pem \
  --public-key keys/cageproof-public.pem

./bin/cageproof test \
  --policy examples/policy.example.yaml \
  --authorized \
  --signing-key keys/cageproof-private.pem \
  --output reports/containment-report.json

./bin/cageproof verify \
  --report reports/containment-report.json \
  --public-key keys/cageproof-public.pem
```

See [Report signing](docs/signing.md) for key handling, canonicalization,
exit codes and limitations.

## Commands

| Command | Purpose |
|---|---|
| `cageproof test` | Prepare isolated containers, run the containment suite and write a report |
| `cageproof inspect` | Run the containment suite on containers that are already running and write a report |
| `cageproof validate` | Strictly validate a policy YAML file and print its SHA-256 digest |
| `cageproof diff` | Compare two reports and show regressions, resolutions and status changes |
| `cageproof keygen` | Create an Ed25519 private/public key pair in PEM files |
| `cageproof verify` | Verify an Ed25519-signed report with a public key |
| `cageproof version` | Print the build version |
| `cageproof help` | Print usage |

## Exit codes

| Code | Meaning |
|---:|---|
| 0 | No check failed or errored, a baseline diff found no regression, or a report signature is valid |
| 1 | At least one check failed, a baseline diff found a regression, or signature verification failed |
| 2 | Invalid command, flags, policy, report or key input, missing authorization, or output could not be written |
| 3 | Docker, cleanup or check error; takes precedence over 1 |

## Documentation

| Page | Contents |
|---|---|
| [Checks](docs/trials.md) | The 13 read-only containment checks, their evidence and what they do not cover |
| [Compose fixtures](docs/fixtures.md) | Resolving a `test` policy target from a Compose service |
| [GitHub Action](docs/github-action.md) | Setup, inputs, outputs and limits of the Action |
| [Failure demo](docs/demo.md) | Local weak-sandbox walkthrough, expected failures, fix and diff |
| [Baseline diff](docs/diff.md) | Comparing reports, regression rules and exit codes |
| [Report signing](docs/signing.md) | Ed25519 key generation, signing, verification and limits |
| [Security design](docs/security.md) | Container settings, behavior and trust assumptions |
| [Development](docs/development.md) | Layout, tests, live Docker gate, CI jobs, packages and releases |
| [Security policy](SECURITY.md) | Reporting vulnerabilities, scope and expectations |
| [Changelog](CHANGELOG.md) | Current pre-release state and limitations |
| [Policy schema](schemas/policy.schema.json) and [example](examples/policy.example.yaml) | Policy format |
| [Sandbox example](examples/sandbox.compose.yaml) | Compose file that passes every check |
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
the live Docker suite, CLI end-to-end gate and GitHub Action on both Linux architectures,
cross-compiles checksummed archives for six targets, verifies identical live
gate results across architectures, and replays packaged binaries on macOS and
Windows. See [Development](docs/development.md).

## Security

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).
Never include real credentials, customer data, or details of systems you are
not authorized to test.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
