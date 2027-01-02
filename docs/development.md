# Development

## Layout

| Path | Contents |
|---|---|
| `cmd/cageproof` | CLI entry point and build version (`var version = "0.1.0-dev"`) |
| `internal/cli` | Commands, flags, exit codes and authorization gate |
| `internal/policy` | Strict policy v0.1 parsing and digesting |
| `internal/runner` | Run orchestration and deterministic report ID generation |
| `internal/runtime/docker` | Docker adapters for the test fixture and for existing containers, and opt-in `live`-tagged tests |
| `internal/compose` | Compose project-name resolution and `test` service image/command resolution |
| `internal/trials` | The 13 read-only containment checks |
| `internal/report` | Strict report decoding, report 0.1.0 JSON and Markdown rendering |
| `internal/diff` | Deterministic baseline vs current report comparison |
| `internal/signing` | Ed25519 key PEM encoding, report signing and verification |
| `action.yml`, `scripts/action.sh` | GitHub Action and its steps |
| `schemas`, `examples` | Embedded JSON schemas and public examples |
| `docs` | Checks, security design and this guide |

## Building and testing

CageProof uses Go 1.27.5 (pinned in `go.mod`). Build and test from the
repository root:

```sh
gofmt -l .
go vet ./...
go test -race ./...
go build -o bin/cageproof ./cmd/cageproof
go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
```

The race detector needs a C toolchain. Unit tests do not need Docker and run
on Linux, macOS and Windows. Policy parsing and strict report decoding have
fuzz targets whose seed corpus runs as part of `go test ./...`; run longer
fuzzing sessions with:

```sh
go test -fuzz=FuzzParse -fuzztime=10s ./internal/policy
go test -fuzz=FuzzDecode -fuzztime=10s ./internal/report
```

The CLI's authorization gate can be checked without Docker:

```sh
bin/cageproof version
bin/cageproof validate --policy examples/policy.example.yaml
# both must exit 2 and never contact Docker:
bin/cageproof test --policy examples/policy.example.yaml
bin/cageproof inspect my-container
```

## Live Docker tests

The live tests and CLI end-to-end gate need a Docker Engine running Linux
containers, authorization, and the pinned example image:

```sh
docker pull alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
go test -tags live -p 1 -v ./internal/runtime/docker -run '^TestLive' -timeout 8m

mkdir -p reports
bin/cageproof test \
  --policy examples/policy.example.yaml \
  --target docker \
  --authorized \
  --output reports/containment-report.json \
  --summary reports/containment-summary.md
```

The `TestLiveInspect` tests create hardened and deliberately misconfigured
containers, check that each fails exactly the expected checks, and confirm that
inspection leaves every container unchanged. One of them runs in privileged
mode, so use a test machine.

Never use `--authorized` against a Docker daemon or environment you do not own
or have explicit permission to test. `DOCKER_HOST` is honored, so point it at
a local owner-controlled daemon.

## Conformance gate

The `docker_live` CI job builds the CLI, runs the live adapter tests, runs
`cageproof inspect` on a hardened and a misconfigured container, runs
`cageproof test` against the example policy, and validates the generated
report with Python 3 before writing canonical artifacts to `artifacts/gate`:

- `cases.json` — platform-independent report schema, policy digest, summary counts and sorted trial statuses/severities;
- `summary.json` — `cases.json` plus platform, commit and command flags;
- `report.json`, `summary.md`, `cli.out` — the raw artifacts as evidence.

The gate asserts schema 0.1.0, 13 trials, 13 passed, 0 failed/errored, at
least one limitation, the expected generator version and the example policy
digest `cba8fa8428e606eb48772135a91dced3f51c4204a9829556feda0740e42a8f9b`.
Linux x64 and Linux ARM64 must produce identical `cases.json`.

## Private notes

Interview notes, feedback, contact details and other material that should not
be public belong in `docs/private/`. That folder is ignored by git via
`/docs/private/` in `.gitignore` and is not part of the repository, CI or any
build. Never put real credentials, tokens or customer data in tracked files or
tests.

## Pull requests

`main` is protected. Work on a branch and open a pull request; do not push
directly to `main`. Required checks are `Go checks` and `Docker live checks`,
and they must pass against the current `main`. Conversations must be resolved
and the history must stay linear (squash or rebase merge; no merge commits).
Force pushes and branch deletion are blocked, including for administrators.

## Continuous integration

`.github/workflows/ci.yml` runs on pushes to `main` and pull requests:

| Job | What it checks |
|---|---|
| `test` | `gofmt`, `go vet`, tests (race on Linux x64/ARM64 and macOS Intel, no race on Windows), CLI build, version output, example policy digest and unauthorized exit code 2 on all four platforms |
| `audit` | Runs `govulncheck` against the module and is required by the `Go checks` summary |
| `docker_live` | On Linux x64 and Linux ARM64: pulls the pinned image, runs `-tags live` adapter tests, runs `inspect` and `test` end to end and writes validated gate artifacts |
| `action` | On Linux x64 and Linux ARM64: runs the GitHub Action on the tracked badly configured Compose overlay, the fixed sandbox and the example policy, then with missing authorization, a missing container and shell syntax in an input; checks each result, signed report, Compose-file/project selection, Compose fixture test target resolution, conflicting/missing Compose inputs, baseline diff artifact and regression output for resolved, regressed, missing and invalid baselines |
| `package` | Cross-compiles `cageproof` for Linux x64/ARM64, macOS x64/ARM64 and Windows x64/ARM64; checks archive contents, runs the packaged Linux binary and writes per-archive `.sha256` plus `SHA256SUMS` |
| `cross_verify` | Verifies checksums, requires identical live gate cases from Linux x64 and ARM64, runs the packaged binary on all four platforms and checks version, policy digest and authorization refusal |
| `coverage` | Requires every platform test status, both live gates, all six archives and checksum verification; writes a coverage table to the step summary |

`.github/workflows/apple-silicon.yml` runs formatting, vet, race tests,
`govulncheck` and CLI smoke checks on an Apple silicon Mac nightly. It does not
run Docker. Actions
in the workflows are pinned to full commit SHAs and Dependabot keeps them
current, including those in `action.yml`; Dependabot also sends grouped weekly
Go module updates. `Go checks` requires the `audit` job to pass.

## Release archives

The package job produces six archives:

```text
cageproof_<version>_linux-amd64.tar.gz
cageproof_<version>_linux-arm64.tar.gz
cageproof_<version>_macos-amd64.tar.gz
cageproof_<version>_macos-arm64.tar.gz
cageproof_<version>_windows-amd64.tar.gz
cageproof_<version>_windows-arm64.tar.gz
```

Each contains the binary (`cageproof` or `cageproof.exe`), `README.md` and
`LICENSE`, plus a `.sha256` file beside the archive and a combined
`SHA256SUMS` in the CI artifact. The version comes from `var version` in
`cmd/cageproof/main.go` (currently `0.1.0-dev`) and is injected with
`-X main.version`.

## Releases

`.github/workflows/release.yml` creates GitHub releases manually and only
publishes the packages that CI built and tested for the newest push to `main`.
No release has been published yet.

1. In a pull request, update `var version` in `cmd/cageproof/main.go` and add or update the section in [CHANGELOG.md](../CHANGELOG.md).
2. Merge, wait for CI to pass on `main`, then rehearse the release. This checks the version, CI run, packages, checksums, binary version, policy digest and tag, and publishes nothing:

   ```sh
   gh workflow run release.yml -f version=0.1.0-dev
   ```

3. Publish the same version:

   ```sh
   gh workflow run release.yml -f version=0.1.0-dev -f publish=true
   ```

The workflow creates tag `v<version>` and a GitHub release with the archives,
checksum files and release notes. A version with a suffix such as `-dev` or
`-rc.1` is marked as a pre-release.

## Limitations

- Docker with Linux containers is the only supported runtime. CI live checks cover the pinned Alpine image on Linux x64 and ARM64, not arbitrary images or Docker versions.
- macOS and Windows CI do not run Docker; they cover unit tests, cross-compiled packages and non-Docker CLI behavior (version, policy validation, authorization refusal).
- macOS ARM64 and Windows ARM64 are cross-compiled packages, not natively tested in CI; macOS ARM64 is smoke-tested nightly without Docker.
- Reports are unsigned by default unless `--signing-key` is used, and every report is scoped to the tested configuration. The checks do not exercise network isolation, credentials, escapes or runtime vulnerabilities in Docker or the kernel.
