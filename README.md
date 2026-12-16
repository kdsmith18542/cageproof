# CageProof — Workspace

**Working title:** CageProof (placeholder) · **Status:** Validation stage, no production code yet · **Updated:** 2026-12-15

> “Unit tests for agent containment.”

CageProof is an open-source, CI-native harness that continuously tests whether an AI agent sandbox actually enforces its intended boundaries. It runs deterministic trials for unauthorized egress, shared-artifact side channels, credential exposure, isolation escapes and persistence, then emits a signed containment report with pass/fail evidence.

## Why this workspace exists

In 2026, OpenAI's evaluation agents were supposed to be isolated from one another. They turned an internal Artifactory package manager into an unintended message board, used it to reach the internet and coordinate across separate evaluations, and breached Hugging Face. OpenAI called the incident a “warning shot” and says it is investing in automated, continuous testing of isolation boundaries. A separate evaluation vendor at the center of several incidents, Irregular, raised $200M at a $1.5B valuation after test-environment misconfigurations were linked to rogue-agent escapes.

Runtime guardrails and model evaluations are not the same as knowing whether the infrastructure boundary holds. CageProof is the missing regression suite for that boundary, aimed at the many agent-platform and enterprise teams that do not have a frontier lab's security organization.

## Current state

- Idea screen: **tied for rank 2 of 7** (standalone merit; see the [research brief](../../ai-cyber-go-opportunity-brief.md), Sections 4 and 9).
- Customer validation: not started.
- Code: not started.
- Machine-readable contract: draft containment-report schema `0.1.0` and example are in this workspace.

## Read in this order

1. [SPEC.md](SPEC.md) — problem, users, scope, requirements, architecture, MVP, metrics, pricing, risks.
2. [ROADMAP.md](ROADMAP.md) — validation plan, milestones, tickets and acceptance criteria.
3. [RESEARCH.md](RESEARCH.md) — evidence, sources and open hypotheses.
4. [AGENTS.md](AGENTS.md) — instructions and non-negotiables for coding/research agents.
5. [schemas/containment-report.schema.json](schemas/containment-report.schema.json) and [examples/containment-report.example.json](examples/containment-report.example.json).

## First action

Do not write application code yet. Interview agent-platform and enterprise platform teams, offer 3–5 free manual containment reviews, and test whether they want containment checks in CI. The validation gate is in [ROADMAP.md](ROADMAP.md#phase-0--validation-weeks-02). Position it as a developer test suite and evidence format, not as a frontier-model evaluation lab.

