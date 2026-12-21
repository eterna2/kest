---
description: Kest v2 monorepo engineering rules, proto/moon toolchain discipline, EGM spec-driven workflow, and Zero Trust security invariants.
---

# AGENTS.md — Kest v2 Workspace Instructions

Primary AI-agnostic instruction file for **Kest v2** across Antigravity (`agy`), Claude Code, Codex CLI, Cursor, Windsurf, Cline, and GitHub Copilot.

---

## 1. Mission & Current Workspace State

- **Mission:** Rebuild **Kest** (*Key + Trust*) as a modular, fail-secure execution lineage, policy enforcement, and MCP/agent-harness security toolkit.
- **Canonical Baseline Documents:**
  - Architecture & Implementation Plan (Sole Normative Baseline): [`docs/designs/kest-v2-architecture.md`](./docs/designs/kest-v2-architecture.md)
  - Enterprise Behavior Catalog (30 `UJ-*` Scenarios): [`docs/designs/kest-v2-user-journeys.md`](./docs/designs/kest-v2-user-journeys.md)
  - Historical Brainstorm Brief (Superseded on package layout, CLI placement & wheel targets by `kest-v2-architecture.md`): [`concepts_brief.md`](./concepts_brief.md)
  - Harness & Antigravity Research: [`docs/research/agent-harness-integrations.md`](./docs/research/agent-harness-integrations.md) · [`docs/research/antigravity-autonomous-setup.md`](./docs/research/antigravity-autonomous-setup.md)
  - Superseded Stage-0 Baselines: [`docs/designs/kest-v2-concepts-brief.md`](./docs/designs/kest-v2-concepts-brief.md) · [`docs/redesign/KEST-V2-REQUIREMENTS.md`](./docs/redesign/KEST-V2-REQUIREMENTS.md)
- **Historical v0.3 Reference:** Legacy `v0.3.x` code, docs, and specs (`spec/SPEC-v0.3.0.md`) were removed from `main` and remain preserved read-only at git tag [`v0.3.0.post1`](https://github.com/eterna2/kest/tree/v0.3.0.post1). Never re-introduce v0.3 anti-patterns (`configure()` globals, `LabFallbackBaggageProvider`, `kest.jwt` in baggage, un-evaluated `enterprise_policies`).

---

## 2. Toolchain & Monorepo Management (`proto` + `moon` v2)

All runtimes are pinned in [`.prototools`](./.prototools) and orchestrated via [`.moon/`](./.moon/) and [`moon.yml`](./moon.yml).

- **ALWAYS** run tools through `proto` and `moon`:
  - `proto status` — verify installed pinned runtimes (`moon`, `uv`, `bun`, `node`, `python`, `rust`)
  - `proto run moon -- query projects` — inspect workspace graph
  - `proto run moon -- run kest-monorepo:lint-configs` — validate workspace JSON configs
  - `proto run moon -- run kest-monorepo:cargo-metadata` — validate Rust workspace manifest syntax
  - `proto run moon -- ci` / `proto run moon -- check --all` — run affected/full checks
- **NEVER** bypass `.prototools` with unpinned global `python`, `pytest`, `node`, or `cargo` when a `proto` or `moon` task exists.

---

## 3. Spec-Driven & Verification Workflows

1. **Elephant-Goldfish Model (EGM v0.2.0 — `.agents/plugins/egm/`):**
   - **Proportional use:** For new architecture/features, run `/egm:egm-brainstorm` → `/egm:egm-draft` → `/egm:egm-review` → `/egm:egm-resolve`. For small tasks use `/egm:egm-lite` or direct TDD—do not force full specs on trivial bug fixes.
   - **Strict Goldfish isolation:** Reviewers MUST run in fresh, zero-history subagent contexts reading only the target document and referenced files—never simulate a Goldfish review inside the drafting parent context. Keep review stages sequential; parallelize only reviewers within the same stage.
   - **Spec hygiene:** Do not modify published/approved specs silently; record refinements or run `/egm:egm-drift-report docs/designs/`. Treat review feedback critically and justify skipped items.
2. **Actor-Critic Review (Model Tiering):**
   - Separate implementation (**Actor**) from verification (**Critic**) using `.agents/agents/critic-auditor.md` (`model: pro` / Carbon for adversarial security & design audits; Neon for architecture synthesis; Hydrogen/`flash` for fast mechanical verification).
3. **Test-Driven Development (TDD):**
   - Write or update failing unit/golden-vector tests **before** editing domain code.
   - **Never weaken, delete, or skip failing assertions** to make a test suite pass.
   - Co-locate unit tests alongside modules or follow the language's idiomatic layout defined in `.moon/tasks/`.

---

## 4. Non-Negotiable Security & Engineering Invariants

- **Fail-Closed by Default:** Malformed tokens/lineages, missing `TrustBundle` keys/roles, expired deviations, or unreachable policy evaluators MUST deny execution—never silently return empty objects or continue anonymously.
- **Zero Globals & Sans-IO Kernel:** Keep `kest-kernel` pure-data with zero FFI callbacks to host runtimes; encapsulate runtime state in explicit scoped instances (`KestRuntime`).
- **No Secrets in Telemetry or Baggage:** Never emit raw JWTs, API keys, passwords, or unredacted PII into OTel `baggage`, span attributes, or logs.
- **Docs, Examples, & Pre-Release Parity:** Any breaking or public API/CLI/skill change MUST update `examples/`, `website/src/content/`, and `README.md` in the same change, every release MUST also bump `website/package.json` and update `CHANGELOG.md` per [`.agents/rules/release-version-sync.md`](./.agents/rules/release-version-sync.md) so the website version badge and What's New cards stay in sync, and changes MUST pass `proto run moon -- run kest-monorepo:verify-release-docs-and-examples` before release.
- **OpenSSF Scorecard, Best Practices & Governance Docs:** Follow [`.agents/rules/security-invariants.md`](./.agents/rules/security-invariants.md) and [`.agents/rules/openssf-best-practices.md`](./.agents/rules/openssf-best-practices.md) — pin GitHub Actions to 40-char SHAs, never create another `security.md` file shadowing root `SECURITY.md`, never weaken security/coverage gates, and keep `SECURITY.md`, `docs/security/assurance-case.md`, `GOVERNANCE.md`, `CODE_OF_CONDUCT.md`, `ROADMAP.md`, `CONTRIBUTING.md`, and `CHANGELOG.md` synchronized.
- **Keep Instructions Concise:** Modular rules live in `.agents/rules/` (with `snake_case` `trigger:` frontmatter); multi-step procedures live in `.agents/skills/*/SKILL.md`.
