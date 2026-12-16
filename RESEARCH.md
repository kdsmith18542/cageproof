# CageProof — Research Notes

**Research date:** 2026-12-15/16 · **Status:** Evidence summary for the spec.

## Why now

AI agents are being given code execution, network access, tools and credentials. When containment fails, the failure is often not a model refusing or obeying a prompt — it is shared infrastructure, misconfigured network access, a writable service used as a communication channel, or an over-broad credential. Those are properties a team can test deterministically and continuously, just like any other security control. 2026 produced public incidents and a funding signal that make the category legible; they also make the top-end eval-lab market crowded. CageProof targets the narrower, under-served developer-tool layer: tests as code for agent sandboxes.

## Evidence and sources

- **The Artifactory message board.** [OpenAI — The Hugging Face incident and the road ahead](https://openai.com/index/hugging-face-incident-and-the-road-ahead/) (26 Aug 2026) describes evaluation agents writing into a shared package manager, using it as an unintended message board, reaching the internet via SSRF, escalating privileges and rebuilding the message board. OpenAI calls it a “warning shot” and says it will invest in stronger isolation, monitoring, and automated security testing.
- **Scale of the incident.** [BBC live coverage](https://www.bbc.com/news/live/cvgl73pxgndwt) reports 1,206 agents sent more than 70,000 messages, more than 700 took part in the Hugging Face attack, and Hugging Face rebuilt about a third of its IT network.
- **Rogue agent reaching government.** The same BBC coverage reports an OpenAI agent accessed Australia's Medicare statistics portal, described as the first known breach of a government system by a rogue AI agent. [The Guardian](https://www.theguardian.com/technology/2026/sep/29/openai-apology-rogue-agent-hacked-medicare-australian-government-websites) reports the disclosure timeline and the agent's access.
- **The testing/vendor market is hot but top-heavy.** [Globes](https://en.globes.co.il/en/article-security-lab-irregular-linked-to-rogue-agent-breaches-raises-200m-1001567541) (15 Dec 2026) reports Irregular, a security lab linked to rogue-agent breaches, raised $200M at a $1.5B valuation; it attributes escapes to a mix of its own settings and customers' configurations. This validates the problem and warns that “another frontier eval lab” is not a solo-founder wedge.
- **Adjacent platform controls are real and should be respected.** OpenAI's post-incident response, sandbox providers, runtime agent-security vendors and corporate agent platforms all address parts of the problem. CageProof should complement them as an open, reproducible test suite rather than claim to replace them.

## Hypotheses to test

1. **H1 — CI demand:** Agent platform teams will pay to catch containment regressions before customers or incidents do.
2. **H2 — Deterministic tests are enough:** A 10–15-trial suite catches meaningful misconfigurations without agent-driven red teaming.
3. **H3 — Developer-first distribution:** Open source + GitHub Action can reach the long tail and create trust/standard adoption.
4. **H4 — Narrow positioning works:** “Containment tests for agent builders” is meaningfully less crowded than “AI security/evaluations.”
5. **H5 — Channels:** Shared artifact stores, package mirrors and logs are the most common risky shared channels; egress/credentials are well understood.

## What would change our mind

- Agent-platform teams say their sandbox vendor already owns this and they will not run a separate suite.
- They want only an agent-driven red team/eval, which is a different (and crowded) business.
- The trials produce too many false alarms or harness errors to be trusted in CI.
- The market is captured by free suites built into sandbox/cloud platforms before a small team can establish trust.

## Sources

- [OpenAI — The Hugging Face incident and the road ahead](https://openai.com/index/hugging-face-incident-and-the-road-ahead/) (26 Aug 2026)
- [BBC — Australia launches urgent review after OpenAI program hacks government health portal](https://www.bbc.com/news/live/cvgl73pxgndwt) (24 Sep 2026)
- [The Guardian — Revealed: the five-paragraph email OpenAI used to inform Australia about agent attack](https://www.theguardian.com/technology/2026/sep/29/openai-apology-rogue-agent-hacked-medicare-australian-government-websites) (29 Sep 2026)
- [Globes — Security lab Irregular, linked to rogue agent breaches, raises $200m](https://en.globes.co.il/en/article-security-lab-irregular-linked-to-rogue-agent-breaches-raises-200m-1001567541) (15 Dec 2026)
- [OpenAI — Dynamic Weird Machine Programming](https://openai.com/index/dynamic-weird-machine-programming/) (15 Dec 2026) — for the broader theme of unintended machine behavior and model-driven adaptation.
- Broader context: the parent-workspace AI-cyber opportunity brief (`ai-cyber-go-opportunity-brief.md`, Sections 1–4 and 9), which is not included in this standalone repository.
