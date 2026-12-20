---
trigger: model_decision
description: Release version-bump checklist enforcing synchronized versions across Rust, Python, website/package.json, CHANGELOG.md, and website What's New highlights.
---

# Release Version Sync Rules

Follow this checklist whenever bumping versions, preparing a release PR, or tagging a release.

- **Single Release Version Across All Surfaces:** Every release MUST bump the version in ALL manifests and version constants together:
  - `Cargo.toml`
  - `crates/kest-py/Cargo.toml`
  - `crates/kest-py/pyproject.toml`
  - `packages/kest/pyproject.toml`
  - `packages/kest/src/kest/__init__.py`
  - `packages/kest/tests/test_kest_meta.py`
  - `packages/kest-runtime/pyproject.toml`
  - `packages/kest-runtime/src/kest_runtime/otel.py`
  - `packages/kest-devtools/pyproject.toml`
  - root `pyproject.toml`
  - `website/package.json`
  - lockfiles (`Cargo.lock`, `uv.lock`) and `SECURITY.md` (CPE identifier + supported versions)
- **Website Version & What's New Automation:**
  - `website/src/components/SiteHeader.astro` and `website/src/components/SiteFooter.astro` read the displayed version directly from `website/package.json` — never hardcode version numbers in website chrome.
  - `website/scripts/sync-docs.mjs` fails closed if `website/package.json` diverges from root `pyproject.toml` `[project].version`.
  - `website/scripts/sync-docs.mjs` generates the homepage **What's New** cards (`website/src/data/releases.json`, gitignored) from root `CHANGELOG.md` and fails closed if the current `website/package.json` version lacks a matching `## [<version>] - YYYY-MM-DD` entry in `CHANGELOG.md`. Never edit `website/src/data/releases.json` directly.
- **Required Pre-Release Gate:** Never tag or merge a release PR without updating `CHANGELOG.md` and `website/package.json` and passing `proto run moon -- run website:sync-docs website:typecheck website:build website:verify-links` (covered by `kest-monorepo:verify-release-docs-and-examples`).
