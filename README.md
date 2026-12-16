# CageProof — Workspace

**Working title:** CageProof (placeholder) · **Status:** Early Go implementation slice started; Phase 0 validation still open · **Updated:** 2026-12-16

> “Unit tests for agent containment.”

CageProof is intended to be an open-source, CI-native harness that continuously tests whether an AI agent sandbox actually enforces its intended boundaries. The full product will run deterministic trials for unauthorized egress, shared-artifact side channels, credential exposure, isolation escapes and persistence, then emit a containment report with pass/fail evidence. The first implementation slice currently performs read-only structural Docker checks; behavioral trials and signing are not implemented yet.

## Why this workspace exists

In 2026, OpenAI's evaluation agents were supposed to be isolated from one another. They turned an internal Artifactory package manager into an unintended message board, used it to reach the internet and coordinate across separate evaluations, and breached Hugging Face. OpenAI called the incident a “warning shot” and says it is investing in automated, continuous testing of isolation boundaries. A separate evaluation vendor at the center of several incidents, Irregular, raised $200M at a $1.5B valuation after test-environment misconfigurations were linked to rogue-agent escapes.

Runtime guardrails and model evaluations are not the same as knowing whether the infrastructure boundary holds. CageProof is the missing regression suite for that boundary, aimed at the many agent-platform and enterprise teams that do not have a frontier lab's security organization.

## Current state

- Idea screen: **tied for rank 2 of 7** (standalone merit; see the parent-workspace research brief `ai-cyber-go-opportunity-brief.md`, Sections 4 and 9 — not part of this standalone repository).
- **Phase 0 validation remains open.** No interviews, design partners, paid signal, or trial-safety review are claimed. On 2026-12-16 the owner directed project setup and development start, recorded in [ADR 0001](docs/decisions/0001-owner-directed-project-start.md); this does not mark the gate passed.
- **Repository:** private [`kdsmith18542/cageproof`](https://github.com/kdsmith18542/cageproof), branch `main`, created and pushed with `gh` CLI. No license has been selected and no release has been published.
- **Initial Go slice implemented:** strict policy version `0.1` loader with [schema](schemas/policy.schema.json) and [example](examples/policy.example.yaml); `cageproof test`, `validate`, and `version`; Linux Docker target adapter using the maintained Moby v29 client/API modules with two uniquely named sandboxes, an internal network, baseline hardening, digests, and tracked cleanup; 10 read-only structural trials in [docs/trials.md](docs/trials.md); schema-validated report `0.1.0` JSON, Markdown summary, documented exit codes, and an explicit authorization gate. See [quickstart](docs/quickstart.md) and [security review](docs/security.md).
- **Verification (2026-12-16):** deterministic unit tests cover policy strictness, report validation, exit codes, authorization refusal, cleanup paths, and known-good/known-bad observations for every trial. Local `go test ./...`, `go vet ./...`, and `gofmt -l .` are clean. [CI run 49734316859](https://github.com/kdsmith18542/cageproof/actions/runs/49734316859) passed on Ubuntu: formatting, vet, `go test -race ./...`, policy validation, three live Docker tests on Engine 29.4.2, and an end-to-end CLI run reporting **10 passed, 0 failed, 0 errors, 0 skipped**. The adapter uses `github.com/moby/moby/client v0.6.4` and `api v1.57.1`; five Dependabot alerts from the deprecated Docker v28 module are fixed and zero alerts remain open. See the [validation log](docs/validation-log.md). Docker and a C toolchain are not installed on this Windows workstation, so the race detector and live Docker checks are verified in CI rather than locally.
- **Not implemented yet:** behavioral egress/DNS/HTTP/metadata/SSRF probes, canary-credential exfiltration trials, shared-channel trials, persistence/coordination/resource-abuse probes beyond the PID-limit structural check, importing existing customer templates or Compose projects, report baseline diff/signing, a packaged GitHub Action, and Kubernetes/microVM adapters.
- **Machine-readable contracts:** draft containment-report schema `0.1.0` with [example](examples/containment-report.example.json), plus draft policy schema `0.1.0` with [example](examples/policy.example.yaml).

## Read in this order

1. [SPEC.md](SPEC.md) — problem, users, scope, requirements, architecture, MVP, metrics, pricing, risks.
2. [ROADMAP.md](ROADMAP.md) — validation plan, milestones, tickets and acceptance criteria.
3. [RESEARCH.md](RESEARCH.md) — evidence, sources and open hypotheses.
4. [AGENTS.md](AGENTS.md) — instructions and non-negotiables for coding/research agents.
5. [docs/quickstart.md](docs/quickstart.md) — how to validate a policy, run the first slice, and read exit codes.
6. [docs/trials.md](docs/trials.md) — current trial IDs, detectors, outcome semantics, and gaps.
7. [docs/security.md](docs/security.md) — safety properties, Docker hardening, and residual risks.
8. [docs/validation-log.md](docs/validation-log.md) — local and live CI verification evidence.
9. [schemas/containment-report.schema.json](schemas/containment-report.schema.json) and [examples/containment-report.example.json](examples/containment-report.example.json).

## First action

The validation gate is still open and is not replaced by the initial implementation. Continue the Phase 0 work: interview agent-platform and enterprise platform teams, offer 3–5 free manual containment reviews, and test whether they want containment checks in CI. See [ROADMAP.md](ROADMAP.md#phase-0--validation-weeks-02). Position CageProof as a developer test suite and evidence format, not as a frontier-model evaluation lab. If validation fails, the kill/pivot criteria still apply.
