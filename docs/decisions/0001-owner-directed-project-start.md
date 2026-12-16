# ADR 0001 — Owner-directed project setup and development start

- **Status:** Accepted
- **Date:** 2026-12-16
- **Decision owner:** Project owner

## Context

The initial CageProof workspace baseline (`2bd35e1`) is explicitly a
validation-stage project. [README](../../README.md), [AGENTS](../../AGENTS.md), and
[ROADMAP](../../ROADMAP.md) say not to scaffold a Go module or write application
code before the Phase 0 gate is met: 20 interviews, 3 design partners, and at
least one paying signal. None of those items has been completed or is claimed as
complete.

On 2026-12-16 the owner instructed, from the CageProof workspace:

> “get this project setup and started and pushed to a new gh repo via gh cli”

Taken together, getting the project “started” and pushed is treated as explicit
direction to begin a narrow first implementation while keeping the validation
gate open. The instruction did not specify visibility; the new repository was
created **private**, and no license was selected.

## Decision

Development starts with a small, safe, local-first Go vertical slice:

- a strict versioned YAML policy loader, policy schema, and example;
- a Linux Docker target adapter using the Docker Engine Go SDK, with two
  uniquely named sandboxes, an internal network, baseline hardening, recorded
  digests, and tracked cleanup on success and failure;
- the four-state trial protocol (`pass`, `fail`, `error`, `skip`) and 10
  read-only structural checks of the fixture configuration;
- containment-report `0.1.0` JSON output, a Markdown summary, documented exit
  codes, and an explicit authorization gate before target execution;
- deterministic unit tests with known-good and known-bad observations, an
  opt-in live Docker test, and GitHub Actions CI;
- short quickstart, trial, and security-review notes.

The baseline was pushed first to a new private repository,
[`kdsmith18542/cageproof`](https://github.com/kdsmith18542/cageproof), created
with `gh repo create --private --source=. --remote=origin --push`.

## What this decision does not do

- It does not mark the validation gate as passed or claim any interview,
  design-partner, or paying-customer evidence.
- It does not authorize testing third-party systems. Every target run still
  requires the owner's authorization confirmation.
- It does not make the repository public, choose a license, publish a package,
  or start a hosted service.
- It does not claim that structural configuration checks substitute for the
  behavioral egress, credential-canary, shared-channel, persistence, or
  resource-abuse trials in the product specification.

## Consequences

- `README.md`, `AGENTS.md`, and `ROADMAP.md` record that implementation has
  started while Phase 0 remains open. Validation work and the kill/pivot
  criteria still apply.
- The Docker adapter intentionally exposes no insecure mode switch. Known-bad
  fixtures are deterministic mutated observations in tests, not a production
  bypass.
- Anything that adds network listeners, canaries, shared channels, or broader
  container privileges requires a fresh safety review before it enters the
  public trial library.
