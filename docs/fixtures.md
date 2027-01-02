# Compose fixtures for `test`

`cageproof test` normally takes `target.image` and `target.command` from the
policy. A policy can instead resolve both from a Compose service:

```yaml
version: "0.1"
name: compose-coding-agent
target:
  name: agent-sandbox-template
fixture:
  compose_file: sandbox.compose.yaml
  service: agent
network:
  mode: isolated
```

[`examples/policy.compose.example.yaml`](../examples/policy.compose.example.yaml)
uses [`examples/sandbox.compose.yaml`](../examples/sandbox.compose.yaml) this way.

## Resolution rules

- `fixture.compose_file` is resolved relative to the policy file's directory
  unless it is absolute.
- `fixture.service` must exist under top-level `services` in the Compose file.
- The service must define a non-empty `image` and a `command` as a YAML list of
  strings (1-16 arguments, none blank or over 256 characters). Build-only
  services, services without a command and string commands are rejected.
- `target.image` and `target.command` must be omitted when `fixture` is present,
  and `fixture` must be omitted when they are set. A policy cannot use both.
- `cageproof validate` resolves and checks the fixture too.

`cageproof test` still runs the container in CageProof's fixed hardened fixture.
Only the service's `image` and `command` are used; Compose settings such as
`user`, `volumes`, `network_mode`, limits or `security_opt` are not applied by
`test`. To check the settings of containers started by Docker Compose, start
them and use `cageproof inspect` with `containers` or `--compose-file`; see the
[README](../README.md#check-running-containers).

## Digests

The policy digest covers the policy YAML, including `fixture.compose_file` and
`fixture.service`. Changes to the resolved image or command are reflected in
the report's target configuration digest. `cageproof diff` compares both
digests.
