# GitHub Action

The CageProof Action runs `cageproof inspect` or `cageproof test` in a
workflow. The job fails when a check fails or cannot be completed. The report
is added to the run summary and kept as an artifact in both cases. An optional
`baseline` input compares the new report against an earlier report and fails
the job when the diff finds a regression.

It needs a Linux runner with Docker, such as `ubuntu-latest`.

## Check your sandbox on pull requests

This workflow starts a sandbox with Docker Compose and checks its containers.
It runs only when the files listed under `paths` change. Save it as
`.github/workflows/cageproof.yml` and replace:

- `COMMIT_SHA` with the [commit to use](#choose-a-commit);
- `compose.yaml` and `sandbox/**` with the files that define your sandbox.

```yaml
name: CageProof

on:
  pull_request:
    paths:
      - compose.yaml
      - sandbox/**
      - .github/workflows/cageproof.yml

permissions:
  contents: read

jobs:
  sandbox:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false

      - name: Start the sandbox
        id: sandbox
        run: |
          docker compose up --detach --wait
          echo "containers=$(docker compose ps --all --quiet | tr '\n' ' ')" >> "$GITHUB_OUTPUT"

      - uses: kdsmith18542/cageproof@COMMIT_SHA
        with:
          authorized: true
          containers: ${{ steps.sandbox.outputs.containers }}
```

`docker compose ps --all` includes stopped containers, so a service that
exited makes the Action report an error instead of being left out. If your
Compose project has services that are meant to exit or are not part of the
sandbox, list the containers to check by name instead.

Any other way of starting the sandbox works too, as long as the containers are
running when the Action starts and use the settings you deploy with.
[`examples/sandbox.compose.yaml`](../examples/sandbox.compose.yaml) is a
sandbox that passes every check.

For `inspect`, pass `compose-file` or `compose-project` instead of
`containers`. `compose-file` resolves the project name from
`COMPOSE_PROJECT_NAME`, the file's top-level `name`, or the normalized directory
name; `compose-project` names the project directly. Both select running
containers with that Compose project label and do not start Compose services.
Use `containers` when the running project name differs or the file is not
available. Use only one of `containers`, `compose-file` or `compose-project`.

```yaml
      - uses: kdsmith18542/cageproof@COMMIT_SHA
        with:
          authorized: true
          compose-file: compose.yaml
```

```yaml
      - uses: kdsmith18542/cageproof@COMMIT_SHA
        with:
          authorized: true
          compose-project: myproject
```

If this is a required status check, remove the `paths` filter. GitHub leaves a
required check pending when a path filter skips its workflow.

## Test an image

`test` checks an image under CageProof's own container settings, as described
in the [README](../README.md#test-an-image). Build or pull the image in an
earlier step, because CageProof does not pull images. A policy can also
resolve its image and command from a Compose service with a `fixture` block;
see [Compose fixtures](fixtures.md).

```yaml
      - run: docker build --tag my-agent-sandbox:latest sandbox

      - uses: kdsmith18542/cageproof@COMMIT_SHA
        with:
          authorized: true
          command: test
          policy: sandbox/cageproof.yaml
```

## Compare with a baseline

Set `baseline` to a schema-valid baseline report JSON on the runner. The Action
runs `cageproof diff` against the new report, keeps `containment-diff.md` in
the report artifact, and exposes the comparison through the `diff` and
`regression` outputs.

```yaml
      - uses: kdsmith18542/cageproof@COMMIT_SHA
        with:
          authorized: true
          containers: ${{ steps.sandbox.outputs.containers }}
          baseline: reports/baseline.json
```

A new failure, a new error or a baseline trial missing from the current report
is a regression: the Action fails even if all current checks passed, and sets
`regression` to `true`. Resolved failures, added trials, skipped trials,
changed policy/configuration digests and runtime changes are shown in the diff
but do not by themselves fail the job. If the baseline is missing or invalid,
the result is `error` and the job fails; the current report is still kept, but
no diff file is written.

## Choose a commit

CageProof has no release or version tag yet, so refer to the Action by the full
SHA of a commit on `main`. This prints the newest one:

```sh
git ls-remote https://github.com/kdsmith18542/cageproof refs/heads/main
```

The Action builds CageProof from the commit you choose.

## Inputs

| Input | Default | Description |
|---|---|---|
| `authorized` | none, required | `true` confirms that you own the Docker environment or have permission to test it. With any other value the Action fails before it contacts Docker |
| `command` | `inspect` | `inspect` or `test` |
| `containers` | none | Names or IDs of running containers, separated by spaces or new lines. Required for `inspect` unless `compose-file` or `compose-project` is set; cannot be combined with either |
| `compose-file` | none | Path to a Compose file on the runner. For `inspect`, selects running containers in that Compose project instead of `containers`; cannot be combined with `compose-project` |
| `compose-project` | none | Docker Compose project name. For `inspect`, selects running containers in that project instead of `containers` or `compose-file` |
| `name` | `existing-containers` | Target name in an `inspect` report |
| `policy` | none | Path to the policy file, relative to the workspace. Required for `test` |
| `timeout` | `2m` | Time limit for the checks |
| `signing-key` | none | Optional path on the runner to an Ed25519 PKCS#8 private key PEM used to sign the report |
| `baseline` | none | Optional path on the runner to a baseline report JSON. Runs `cageproof diff` and fails on a regression |
| `artifact-name` | `cageproof-report` | Name of the report artifact. Use a different name for each use of the Action in a workflow run, including matrix jobs |

## Results

| Situation | Job | `result` | Report kept |
|---|---|---|---|
| No check failed and baseline had no regression | Passes | `pass` | Yes |
| At least one check failed, or checks passed but the baseline diff found a regression | Fails | `fail` | Yes |
| A check could not be completed, or the baseline diff could not be completed | Fails | `error` | Yes when the checks wrote a report |
| Invalid input, missing authorization, missing or stopped container, or no Docker | Fails | `error` | No report is written |

The job also fails if the report cannot be stored as an artifact.

| Output | Description |
|---|---|
| `result` | `pass`, `fail` or `error` |
| `report` | Path to the JSON report, or empty |
| `summary` | Path to the Markdown summary, or empty |
| `diff` | Path to the Markdown baseline diff, or empty when `baseline` was not supplied or no diff was written |
| `regression` | `true` when the baseline diff found a regression, otherwise `false` |
| `signed` | `true` when `signing-key` was supplied and the report was signed, otherwise `false` |
| `artifact-url` | URL of the report artifact, or empty |

When `baseline` is supplied and the diff completes, the artifact contains
`containment-report.json`, `containment-summary.md` and `containment-diff.md`.

To read the outputs after a failure, give the step an `id` and use
`if: ${{ !cancelled() }}` on the later step.

## Security

- **Forks:** without `signing-key`, the Action needs no secrets and no token permissions, so it works on pull requests from forks. Use the `pull_request` event. Do not use `pull_request_target` to start a sandbox from a pull request, because that runs the contributor's files with access to your secrets. Do not make signing keys available to workflows triggered by untrusted fork code; sign in a trusted workflow or after the pull request is merged.
- **Signing keys:** the Action passes the `signing-key` path to CageProof as data and never reads or prints the key itself. Store the key as a repository/environment secret file on the runner, restrict who can read it, and verify the report with the matching public key. See [Report signing](signing.md).
- **Self-hosted runners:** starting a sandbox from a pull request runs the contributor's code on the runner. Use GitHub-hosted runners for public repositories.
- **Report visibility:** anyone who can read the repository can read the run summary and download the artifact. Reports can include container names, users, network names, devices and mount paths, but not environment variables, labels or commands.
- **Pinned dependencies:** the Action uses `actions/setup-go` and `actions/upload-artifact`, each pinned to a full commit SHA.

## Limits

- The Action checks only the containers you name. A pull request can also change the workflow or what it starts, so review changes to those files.
- A baseline report must be on the runner before the Action runs. It is compared by trial status and metadata only; see [Baseline diff](diff.md).
- `compose-file` and `compose-project` only select running containers by Compose project label; the Action does not run Docker Compose or alter containers.
- It checks the sandbox that the workflow starts. Settings that differ in production are not covered.
- The Action installs the Go version CageProof needs, and that version stays on the `PATH` for later steps in the job. If the job builds Go code, set up Go again afterwards or use a separate job.
- GitHub Enterprise Server is not supported.
- The limits of the [checks](trials.md#not-covered) apply.
