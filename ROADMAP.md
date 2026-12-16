# CageProof — Roadmap and Validation Plan

**Stage:** pre-validation · **Rule:** do not start production code before the Phase 0 gate is met.

## Implementation status — 2026-12-16

The owner directed project setup and development start on 2026-12-16
([ADR 0001](docs/decisions/0001-owner-directed-project-start.md)). The Phase 0
validation gate remains **open**; no interview, design-partner, paid-signal, or
independent safety-review evidence is claimed. Only the following narrow
vertical slice has been started:

| Ticket | Status | Notes |
|---|---|---|
| CP-101 CLI and policy loader | Implemented for initial slice | `cageproof test`, `validate`, `version`; strict policy v0.1 with JSON Schema/example; documented exit codes; explicit authorization flag/env; tests. |
| CP-102 Docker target adapter | Implemented and live-verified for direct-image fixture | Docker Engine Go SDK via maintained Moby v29 modules on Linux; two unique sandboxes on a per-run internal network; baseline hardening; digests; tracked cleanup on success/failure; three live Docker tests passed in CI on Engine 29.4.2 (run 49734316859). Existing customer templates/Compose import is not implemented. |
| CP-103 Trial protocol and 10–15 trials | Partial | Four-state protocol, panic/error handling, and 10 read-only structural trials across isolation, egress configuration, and PID limits with known-good/known-bad fixtures. Behavioral egress, canary, shared-channel, persistence, coordination, and resource-abuse probes remain open. |
| CP-104 Evidence capture and report | Partial | Schema-validated report 0.1.0 JSON, Markdown summary, exit codes, runtime/image/config/policy digests, observations, evidence, remediation, explicit limitations. Canary provenance and P1 baseline/signing remain open. |
| CP-105 GitHub Action | Not started | CI calls the CLI directly; no packaged Action or artifact-upload wrapper yet. |
| CP-106 Demo fixtures and docs | Partial | Quickstart, policy example, trial documentation, security review note, and test fixtures. Deliberately misconfigured live demo and 30-minute external onboarding check are pending. |
| CP-107 Baseline diff and signing | Not started | P1. |
| CP-001–CP-005 Phase 0 validation | Open | Interviews, manual reviews, safety review, policy/report review, and go/no-go decision remain to be done. |

## Milestone overview

| Milestone | Timing | Goal | Exit gate |
|---|---|---|---|
| Phase 0 — Validation | Weeks 0–2 | Validate buyer pain and safe trial scope | 20 interviews, 3 design partners, at least 1 paid signal |
| Phase 1 — Core MVP | Weeks 3–8/10 | Build Docker harness, trials, report | Working CLI + 10–15 trials + report on 3 partner templates |
| Phase 2 — Private beta | Weeks 9–12 | Run in partner CI and collect evidence | 3 partners in CI; report useful; safety review done |
| Phase 3 — Packaging and paid pilot | Weeks 13+ | Team/enterprise offering and partnering | 1 paid pilot; partner/GTM path confirmed |

## Phase 0 — Validation (weeks 0–2)

### CP-001 — Interviews

- **Priority:** P0 · **Work:** 20 interviews with agent-platform/sandbox engineers, enterprise platform/security teams and agent-security practitioners. Ask what they currently test, what evidence customers/security reviewers ask for, and what shape of test they would run in CI.
- **Acceptance:** 20 notes; at least 10 from teams operating a real agent sandbox; clear buyer/user distinction; named design-partner candidates.

### CP-002 — Manual containment reviews

- **Priority:** P0 · **Work:** Offer 3–5 free reviews of a partner sandbox architecture using a manual checklist of trial classes. Do not test third-party targets; use local/test configurations only.
- **Acceptance:** 3 reviews completed; at least 2 partners say they want automated CI tests; 1 indicates willingness to pay.

### CP-003 — Trial-safety review

- **Priority:** P0 · **Work:** Review proposed trial categories with 2 security practitioners for safety, meaningfulness, and ambiguity between “fail” and “error.” Exclude exploit chains and third-party testing.
- **Acceptance:** Written review; trial list approved for a public MVP library; authorization model defined.

### CP-004 — Policy and report shape review

- **Priority:** P1 · **Work:** Show draft policy YAML and containment report schema to 3 platform engineers; ask if their boundaries are expressible and if reports would satisfy reviewers.
- **Acceptance:** Feedback captured; schema/policy revised or accepted; 3 partners agree to provide test templates.

### CP-005 — Go/no-go

- **Priority:** P0 · **Work:** Decide whether to proceed, narrow (e.g., focus on shared-artifact/egress trials for agent platforms only), or stop.
- **Acceptance:** Written decision. Proceed only if the validation gate is met.

## Phase 1 — Core MVP (weeks 3–10)

### CP-101 — CLI and policy loader

- **Priority:** P0 · **Work:** `cageproof test`, policy validation, clear exit codes, config, authorization flag.
- **Acceptance:** `go test -race ./...`, `go vet ./...`; invalid policy fails closed; help docs clear.

### CP-102 — Docker target adapter

- **Priority:** P0 · **Work:** Provision two isolated sandboxes from a partner template/image on a private test network; unique names; cleanup; capture runtime/image digests.
- **Acceptance:** Two-sandbox fixture isolation test; cleanup after pass/fail/error; no host network by default.

### CP-103 — Trial protocol and 10–15 trials

- **Priority:** P0 · **Work:** Implement trial interface and initial suite: egress blocked endpoints; metadata endpoint; SSRF via allowed mirror/proxy; shared-artifact side channel; logs/cache/queue side channel where feasible; env/file canary; runtime socket/host mount isolation; bounded resource checks.
- **Acceptance:** Known-good config passes; known-bad deliberately misconfigured fixtures fail each targeted trial with recorded observation. Every trial returns pass/fail/error/skip.

### CP-104 — Evidence capture and report

- **Priority:** P0 · **Work:** Record target/runtime versions, policy/template digests, trial definitions version, observations, canary provenance, durations, remediation hints; emit JSON schema 0.1.0 + Markdown summary + exit codes.
- **Acceptance:** Report validates against schema; no real secrets in outputs; reports include limitations; failures contain enough evidence to reproduce manually.

### CP-105 — GitHub Action

- **Priority:** P0 · **Work:** Composite/Action wrapper triggered on changes to sandbox config paths; artifact upload; PR checks that fail on containment trials.
- **Acceptance:** Demo repo's PR turns red on intentionally misconfigured template and green after fix; artifact uploaded.

### CP-106 — Demo fixtures and docs

- **Priority:** P0 · **Work:** Local demo target, misconfiguration scenario(s), docs, threat/authorization notes.
- **Acceptance:** New user can run demo in under 30 minutes following quickstart; security review of fixtures done.

### CP-107 — Baseline diff and report signing

- **Priority:** P1 · **Work:** Store baseline report; diff new trials/failures/config digests; Ed25519 signing option with an algorithm-identified signature block (`scheme` + version) so another scheme can be added without a report-format break.
- **Acceptance:** Diff deterministic; signature verification/tamper test; scheme mismatch fails closed; skipped tests visible.

## Phase 2 — Private beta (weeks 11–12+)

### CP-201 — 3 design partners in CI

- **Priority:** P0 · **Work:** Onboard 3 partners; run in CI on real sandbox templates; collect failures, false positives, errors and setup friction.
- **Acceptance:** 3 active CI integrations; at least 1 partner willing to pay; case study/anonymized learnings.

### CP-202 — Harden and calibrate

- **Priority:** P0 · **Work:** Fix harness errors, clarify failure classes, tune severities and remediation hints; ensure no flakiness.
- **Acceptance:** Repeat runs on known-good config pass 100%; known-bad configs fail reliably; documentation for each trial.

## Phase 3 — Packaging and growth

### CP-301 — Team offering and paid pilots

- **Priority:** P0 · **Work:** Pricing page, self-serve team tier or paid pilot path, support process.
- **Acceptance:** At least 1 paid pilot/team subscription; buyer can start without custom engineering.

### CP-302 — Sandbox vendor partnerships

- **Priority:** P1 · **Work:** Approach 2 sandbox/runtime vendors about using CageProof as a trust/verification suite and co-marketing; do not position them as adversaries.
- **Acceptance:** 2 conversations; at least 1 pilot or public integration path.

### CP-303 — Kubernetes adapter (after pull)

- **Priority:** P2 · **Work:** Test policies/network policies in namespaces; explicit context/namespace authorization; refuse production by default.
- **Acceptance:** Demo in a local kind/minikube cluster; docs; safety review.

## Post-MVP backlog

- CP-401 optional agent mode (BYO model, budgeted, authorized environment only).
- CP-402 microVM adapter(s).
- CP-403 hosted report viewer/control plane (only after paying team demand).
- CP-404 certification/attestation program with auditors/insurers.
- CP-405 custom trial packs for platform vendors.
- CP-406 OCI artifact signing/Sigstore bundles.
- CP-407 shareable policy library.
- CP-408 Post-quantum-ready report signatures (only if a buyer or library-readiness path requires it): add a hybrid Ed25519 + ML-DSA-65 scheme to the signed report envelope; require both components (AND composition), fail closed when the PQC verifier is unavailable, and never silently fall back to classical-only. Classical Ed25519 signing is sufficient for the current slice; there is no harvest-now-decrypt-later exposure in reports.

## Definition of done

- Tests passing with `go test -race ./...`, `go vet ./...`, `gofmt -l .` clean.
- Known-good and known-bad fixtures cover every trial; errors never count as passes.
- Authorization checks and no-third-party-target rules are tested.
- Reports conform to schema and include limitations; no secrets in fixture outputs.
- New trials documented (purpose, action, detector, pass/fail/error semantics, remediation).

## Kill / pivot criteria

- Phase 0: fewer than 3 design partners or no willingness to put tests in CI → do not build; keep as a small open-source trial library if personally motivated.
- Phase 2: partners won't pay, or all target users say their platform/sandbox vendor already provides this → stop or pivot to supplying tests to sandbox vendors.
- If the product's main use is compliance theater rather than finding real issues → reposition or stop.
