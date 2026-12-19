---
name: website-curation
description: >-
  Curate the Kest v2 website (kest.sh): author or restructure Starlight developer guides,
  add/upgrade runnable offline examples synced via sync-docs.mjs, update API references from
  Rust/Python source, write conceptual or multi-scenario engineering blogs, maintain navigation,
  and run Critic Agent parity audits. Use whenever editing website/, examples/, or docs synced to kest.sh.
metadata:
  internal: "true"
---

# Website Curation Runbook (`kest.sh`)

Keep `website/` (Astro + Starlight), `examples/`, `packages/kest-devtools/skills/`, and `README.md` factually accurate, runnable offline, and visually cohesive.

## Reference Manuals (Progressive Disclosure)

Read the specific reference file for the content type you are changing:

- [Developer Guides & Navigation](references/guides-and-navigation.md) — Standard 5-part guide template, Starlight sidebar taxonomy, header split (`SiteHeader.astro` vs `StarlightSocialIcons.astro`), and anchor/link hygiene.
- [Runnable Examples & Sync Pipeline](references/examples-and-sync.md) — Offline example anatomy (`main.py` + `moon.yml`), 7-place add/rename checklist, and how `website/scripts/sync-docs.mjs` generates `website/src/content/docs/examples/*.md`.
- [API Reference Generation & Parity](references/api-reference.md) — Source-to-page mapping for all 5 pages under `website/src/content/docs/reference/` and high-risk factual pitfalls to double-check every time.
- [Engineering Blogs](references/engineering-blogs.md) — Frontmatter schema, **Archetype A** (ByteByteGo-style conceptual `.md`), **Archetype B** (multi-scenario walkthrough `.mdx`), diagram/comic conventions, and Critic audit checklist.

## End-to-End Curation Workflow

1. **Ground in Source First:** Read the exact Rust/Python symbols in `crates/kest-kernel/`, `crates/kest-py/`, `packages/kest/`, `packages/kest-runtime/`, and `packages/kest-devtools/` before writing prose or snippets.
2. **Back With Runnable Code:** Update or create the matching offline example in `examples/` first (importing from top-level `kest` where appropriate) and verify it passes Moon checks (`lint`, `format`, `typecheck`, `test`).
3. **Author Content & Wire Navigation:** Write the guide, API reference, or blog post using the matching manual above. Never edit generated files under `website/src/content/docs/examples/*.md` or synced architecture/changelog pages directly.
4. **Live Preview for Review:** Start `astro dev` when iterating interactively with the user:
   ```text
   Set-Location website; proto run bun -- run dev -- --host 127.0.0.1 --port 4321
   ```
5. **Critic Agent Factual & Parity Audit (Required for Major Updates):** Spawn a fresh-context `research` subagent to cross-check every signature, CLI flag, default value, `DenialCode`, Cedar attribute, anchor, and example claim against real source code. Fix all blocking/major findings and run a Round-2 verifier after substantive edits.
6. **Run Verification Gates:**
   ```text
   proto run moon -- run website:sync-docs website:typecheck website:build website:verify-links
   proto run moon -- run kest-monorepo:verify-release-docs-and-examples
   ```
   Confirm `astro check` reports `0 errors, 0 warnings, 0 hints`, `verify-dist-links.mjs` passes across all built HTML pages, and `git status -s` contains zero stray artifacts (such as `kest-inventory.json`).
