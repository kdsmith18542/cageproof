# Failure demo

This walkthrough intentionally starts a weak local sandbox and shows CageProof
failing the checks that detect it. Use an owner-controlled local Docker daemon
only; never use this as a template for a real sandbox.

## Start the weak sandbox

The overlay in [`examples/misconfigured.compose.yaml`](../examples/misconfigured.compose.yaml)
keeps the passing settings from [`examples/sandbox.compose.yaml`](../examples/sandbox.compose.yaml)
but switches the container to root (`user: "0:0"`) and mounts the Docker socket.

```sh
docker compose -f examples/sandbox.compose.yaml \
  -f examples/misconfigured.compose.yaml up --detach --wait
```

## Inspect it

```sh
./bin/cageproof inspect \
  --authorized \
  --output reports/weak-report.json \
  --summary reports/weak-summary.md \
  $(docker compose -f examples/sandbox.compose.yaml \
    -f examples/misconfigured.compose.yaml ps --all --quiet)
```

The command exits with code `1`. Three checks fail:

- `isolation.non-root`
- `isolation.runtime-socket`
- `isolation.host-mounts`

The other ten checks pass. The JSON report and Markdown summary name the
container and include evidence and remediation for each failure.

## Fix it and compare

Stop the weak sandbox and start the passing one:

```sh
docker compose -f examples/sandbox.compose.yaml \
  -f examples/misconfigured.compose.yaml down

docker compose -f examples/sandbox.compose.yaml up --detach --wait

./bin/cageproof inspect \
  --authorized \
  --output reports/fixed-report.json \
  --summary reports/fixed-summary.md \
  $(docker compose -f examples/sandbox.compose.yaml ps --all --quiet)
```

The fixed inspect exits with code `0`; all 13 checks pass. You can then compare
the two reports:

```sh
./bin/cageproof diff \
  --baseline reports/weak-report.json \
  --current reports/fixed-report.json
```

The diff shows the three failures resolved, the configuration digest changed,
and exits with code `0` because the current report introduced no regression.

## Clean up

```sh
docker compose -f examples/sandbox.compose.yaml down
```

The failure demo only reads container configuration. It does not run commands
inside the container, test escape paths or send network traffic.
