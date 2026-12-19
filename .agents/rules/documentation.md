---
trigger: model_decision
description: Documentation synchronization, EGM spec hygiene, and plain-English standards.
---

# Documentation & Spec Hygiene

- **EGM Artifact Discipline:** Treat [`docs/designs/kest-v2-architecture.md`](../../docs/designs/kest-v2-architecture.md) as the sole normative architecture and implementation baseline (superseding `concepts_brief.md` on package layout, CLI placement, and wheel targets), paired with [`docs/designs/kest-v2-user-journeys.md`](../../docs/designs/kest-v2-user-journeys.md) for the 30 `UJ-*` scenarios and [`docs/redesign/KEST-V2-REQUIREMENTS.md`](../../docs/redesign/KEST-V2-REQUIREMENTS.md) as historical redesign context.
- **Single Normative Source:** Avoid duplicating normative protocol/state tables across multiple prose sections; cross-reference sections in `docs/designs/kest-v2-architecture.md` and scenario IDs (`UJ-*`).
- **Plain-English Standard:** Write specifications and docs in direct, concrete language without promotional fluff (`seamless`, `robust`, `blazingly fast`).
- **Breaking-Change Example & Doc Sync:** Any breaking or public API, CLI, schema, or skill change MUST update matching examples in `examples/` and documentation in `website/src/content/` and `README.md` in the same change—never merge or tag a release with stale examples.
- **Manifest JSON Schema Sync:** Any change to manifest structs/validation (`crates/kest-kernel/src/{types,manifest,zone_extract,quarantine}.rs`) or the manifest spec (`docs/designs/kest-v2-architecture.md`) MUST update [`schemas/manifest.v2.schema.json`](../../schemas/manifest.v2.schema.json), its bundled skill copy [`packages/kest-devtools/skills/kest-policy-draft/references/manifest.v2.schema.json`](../../packages/kest-devtools/skills/kest-policy-draft/references/manifest.v2.schema.json), [`website/src/content/docs/reference/manifest-schema.md`](../../website/src/content/docs/reference/manifest-schema.md), and [`packages/kest-devtools/tests/test_manifest_schema.py`](../../packages/kest-devtools/tests/test_manifest_schema.py) in the same change, then verify via `proto run moon -- run kest-devtools:test website:sync-docs website:verify-links`.
- **Pre-Release Validation Gate:** Verify every doc, website build/link, skill, and runnable example before release with `proto run moon -- run kest-monorepo:verify-release-docs-and-examples`.
- **Verify Links & Paths:** Ensure every referenced file path, CLI flag, and symbol name exists in the workspace.
