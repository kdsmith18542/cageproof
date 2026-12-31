# CageProof

[![CI](https://github.com/kdsmith18542/cageproof/actions/workflows/ci.yml/badge.svg)](https://github.com/kdsmith18542/cageproof/actions/workflows/ci.yml)

CageProof checks the container configuration of AI agent sandboxes and writes a JSON report with a result and evidence for each check. It is a Go command-line tool for local use and CI.

**Status:** early development, no release yet. The policy and report formats may change.

## What it does

Given a policy that names a container image and a command, `cageproof test`:

1. Creates a private internal Docker network and two containers from the image, using a fixed set of hardened settings.
2. Inspects the running containers and applies 10 read-only [checks](docs/trials.md), covering privileges, mounts, devices, capabilities, user, root filesystem, network and PID limit.
3. Removes the containers and the network.
4. Writes a schema-validated JSON report and, optionally, a Markdown summary.

## Limitations

- CageProof tests an image under its own container settings. It does not inspect existing containers, Compose projects or other sandbox definitions, so a pass says nothing about how the image is run elsewhere.
- The checks read configuration only. They do not attempt network access, credential theft, data exchange between sandboxes or escape.
- A pass is not proof that a sandbox cannot be escaped.
- Reports are not signed.
- Docker with Linux containers is the only supported target.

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

`--authorized` confirms that you own the Docker environment or have permission to test it. Setting `CAGEPROOF_AUTHORIZED=1` has the same effect. Without either, CageProof exits before contacting Docker.

Without `--output`, the report goes to stdout. Reports stay on the local machine; there is no telemetry.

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

The command must keep the container running while it is inspected. `isolated` is the only network mode in version 0.1, and unknown keys are rejected. To check a policy without running it:

```sh
./bin/cageproof validate --policy examples/policy.example.yaml
```

## Exit codes

| Code | Meaning |
|---:|---|
| 0 | No check failed or errored |
| 1 | At least one check failed |
| 2 | Invalid command, flags or policy, missing authorization, or output could not be written |
| 3 | Docker, cleanup or check error; takes precedence over 1 |

## Reference

- [Checks](docs/trials.md)
- [Security design](docs/security.md)
- [Security policy](SECURITY.md)
- [Policy schema](schemas/policy.schema.json) and [example](examples/policy.example.yaml)
- [Report schema](schemas/containment-report.schema.json) and [example](examples/containment-report.example.json)

## Development

```sh
gofmt -l .
go vet ./...
go test -race ./...
```

The race detector needs a C toolchain. The live tests need Docker and the example image:

```sh
go test -tags live -p 1 -v ./internal/runtime/docker -run '^TestLive' -timeout 8m
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
