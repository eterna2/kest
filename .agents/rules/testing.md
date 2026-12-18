---
trigger: model_decision
description: Test-Driven Development (TDD), Golden Test Vector conformance, and anti-assertion-weakening rules.
---

# Testing & Verification Rules

- **Test-First (TDD):** Write or update a failing unit or Golden Vector test *before* implementing domain code.
- **Anti-Weakening Gate:** Never delete, skip (`@pytest.mark.skip`, `#[ignore]`), or relax existing assertions to make failing tests pass.
- **Golden Vector Parity:** Every `kest-kernel` change affecting JCS canonicalization, JWS `typ` headers, `HandoffOut`/`HandoffIn`/`ResultReturn` propagation, or lattice narrowing MUST pass the cross-language Golden Test Vector Suite (`crates/kest-kernel/fixtures/golden_vectors/01..10.json`) and relevant `UJ-*` BDD tests.
- **Async & Cache Hygiene:** Test async code with `contextvars.copy_context()` and bounded single-writer executors; explicitly reset any caches or `ContextVar` state between tests.
- **Examples & Pre-Release Gate:** All 7 runnable examples in `examples/` and the Astro site (`website:build` + `website:verify-links`) are first-class test targets; breaking or public changes MUST update `examples/` and pass `proto run moon -- run kest-monorepo:verify-release-docs-and-examples` before release.
- **Pre-Completion Check:** Run `proto run moon -- ci` (or affected `test` + `lint` + `lint-configs` tasks) after the final edit.
