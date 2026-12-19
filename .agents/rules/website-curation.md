---
trigger: model_decision
description: Kest website (kest.sh) curation rules covering guides, runnable examples, API references, engineering blogs, navigation, sync scripts, and critic verification.
---

# Website Curation Rules (`kest.sh`)

Follow these guardrails whenever creating, editing, or reviewing content under `website/`, `examples/`, or `README.md`. For the step-by-step runbook, activate the internal skill [`.agents/skills/website-curation/SKILL.md`](../skills/website-curation/SKILL.md).

- **Source-of-Truth Parity:** Every API signature, parameter name, default value, CLI flag, exit code, Cedar attribute, `DenialCode`, manifest field, and invariant precedence rule published on `kest.sh` MUST be verified directly against `crates/kest-kernel/`, `packages/kest/`, `packages/kest-runtime/`, and `packages/kest-devtools/` before publishing.
- **Runnable Example Backing:** Every developer guide walkthrough and multi-scenario engineering blog MUST link to offline-runnable code under `examples/` that passes `ruff check`, `ruff format --check`, `mypy --strict`, and runtime execution in CI. Never edit generated files under `website/src/content/docs/examples/*.md` directly — edit `examples/` and run `website:sync-docs`.
- **Multi-File Sync on Example Changes:** Adding or renaming an example requires updating all 7 places in the same change: `examples/<slug>/{main.py,moon.yml}`, `examples/README.md`, `moon.yml` (`verify-release-docs-and-examples`), `website/scripts/sync-docs.mjs` (`INTERNAL_MAP`, `EXAMPLE_PAGES`, and `SYNC_TARGETS` overview description count), `website/astro.config.mjs`, `website/src/content/docs/guides/examples.md`, `website/src/pages/index.astro`, and `README.md`.
- **Manifest Schema Sync:** Whenever the manifest spec or validation rules change, update `schemas/manifest.v2.schema.json` (synced automatically to `website/public/schemas/manifest.v2.schema.json` by `website:sync-docs`), `packages/kest-devtools/skills/kest-policy-draft/references/manifest.v2.schema.json`, `website/src/content/docs/reference/manifest-schema.md`, and `packages/kest-devtools/tests/test_manifest_schema.py` in the same change.
- **Anchor & Navigation Preservation:** Never break existing Starlight slugs or `#fragment` anchors (notably `/guides/stage-1b-invariants/#3-lethal-trifecta-lethal_trifecta_block`). Keep `Engineering Blog` accessible from the Starlight top bar (`website/src/components/StarlightSocialIcons.astro`), the collapsed sidebar group (`website/astro.config.mjs`), and matching guide `Engineering Deep Dive` links.
- **Critic Agent Audit & Build Gate:** For major guide, blog, or API-reference updates, run a fresh-context `research` Critic Agent audit against the actual Rust/Python source code and fix all blocking/major findings. Always pass `proto run moon -- run website:sync-docs website:typecheck website:build website:verify-links` (plus `kest-monorepo:verify-release-docs-and-examples` whenever examples, skills, or docs change).
