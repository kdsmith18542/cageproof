# Security Policy

CageProof is early-stage software. No versioned release is supported yet; security fixes target the `main` branch.

## Reporting a vulnerability

Please do not open a public issue for a security vulnerability. Use GitHub's private vulnerability reporting:

https://github.com/kdsmith18542/cageproof/security/advisories/new

If private reporting is unavailable, open a minimal public issue asking for a private contact channel without including vulnerability details.

Include:

- the affected commit or version and component;
- reproduction steps and impact;
- whether container privileges, mounts, networking, credentials, or the authorization gate are involved;
- a minimal proof of concept with real credentials, tokens, personal data, and third-party target details removed.

Never include real secrets, customer data, or details of systems you are not authorized to test. Use generated canary values and local, owner-controlled test environments only.

## Scope

In scope:

- vulnerabilities in CageProof's code, schemas, report validation, or documentation;
- authorization-gate bypasses;
- cleanup failures that leave containers or networks behind;
- unintended secret, host, or environment exposure caused by CageProof;
- defects that make a report claim a pass when a check should fail or error.

Out of scope:

- vulnerabilities in Docker, the container runtime, the host kernel, or third-party images;
- findings from testing third-party systems without authorization;
- misconfiguration of containers or sandboxes that CageProof did not create, unless caused by a CageProof defect.

Reports are handled on a best-effort basis. There is currently no bug bounty or guaranteed response deadline.
