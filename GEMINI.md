---
description: Google Antigravity and Gemini CLI workspace adapter referencing AGENTS.md, model tiering, EGM v0.2.0, and .agents customizations.
---

# GEMINI.md — Antigravity & Gemini CLI Instructions

Inherit and enforce all workspace rules in @[AGENTS.md](./AGENTS.md).

## Antigravity-Specific Conventions

- **Customizations Root:** `.agents/` contains modular rules (`.agents/rules/`), progressive skills (`.agents/skills/`), custom subagents (`.agents/agents/critic-auditor.md`), deterministic lifecycle hooks (`.agents/hooks.json` + `.agents/scripts/`), and the bundled EGM v0.2.0 plugin (`.agents/plugins/egm/`).
- **EGM Plugin (`.agents/plugins/egm/`):**
  - Keep the `/egm:` prefix (`/egm:egm-brainstorm`, `/egm:egm-draft`, `/egm:egm-review`, `/egm:egm-resolve`, `/egm:egm-lite`, `/egm:egm-drift-report`, `/egm:egm-bootstrap`, `/egm:egm-review-loop`)—older `agy` CLI versions do not auto-prefix unprefixed commands.
  - Goldfish reviewers MUST be invoked as fresh-context subagents (`invoke_subagent`); halt rather than faking a review in the parent context if isolated subagents are unavailable. Keep review stages sequential and parallelize only reviewers within the same stage.
- **Model Tiering (Actor-Critic):**
  - **Carbon (`pro`)**: Hostile architectural & security reviews (`critic-auditor`, `egm-design`, `egm-zoom-out`).
  - **Neon (`inherit`)**: Architecture synthesis, requirements refinement, harness integration design.
  - **Hydrogen (`flash`)**: Fast targeted research, feasibility/consistency audits, mechanical file checks.
- **Hook Discipline:** `.agents/hooks.json` enforces deterministic guards against modifying `archived/` or leaking secrets, and gates `Stop` completion checks via cross-platform Node scripts under `.agents/scripts/`.
- **Docs & Examples Parity:** Any breaking or public change MUST update `examples/`, `website/src/content/`, and `README.md`, and pass `proto run moon -- run kest-monorepo:verify-release-docs-and-examples` prior to release.
