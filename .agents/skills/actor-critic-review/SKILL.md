---
name: actor-critic-review
description: >-
  Use this skill when executing multi-model Actor-Critic design or code audits
  (Neon Actor, Carbon/pro Critic, Hydrogen/flash Consistency Checker) or EGM
  fresh-context Goldfish reviews. Don't use for trivial one-line edits.
metadata:
  internal: "true"
---

# Actor-Critic & Model-Tiered Review Workflow

## Role & Model Mapping

- **Actor (`inherit` / Neon):** Authors specifications, code diffs, and targeted fixes (`kest-architect-actor`).
- **Adversarial Critic (`pro` / Carbon):** Fresh-context hostile review (`critic-auditor` or `kest-adversarial-critic`) checking security loopholes, YAGNI scope creep, and broken assumptions.
- **Consistency Checker (`flash` / Hydrogen):** Fast verification of requirement IDs, schema consistency, test coverage, and cross-document sync.

## Execution Steps

1. Produce or update the candidate artifact/diff (Actor).
2. Spawn a **fresh-context** subagent (`invoke_subagent`) using `.agents/agents/critic-auditor.md` or `egm-*` personas—never review solely inside the same contaminated context.
3. Require findings classified strictly as `BLOCKING`, `MAJOR`, or `MINOR` with exact `file:line` citations.
4. Resolve every `BLOCKING` and `MAJOR` item, record trade-offs in `docs/redesign/ACTOR-CRITIC-LOG.md` (for specs), and re-verify before completion.
