# Engineering Blogs Reference (`website/src/content/blog/`)

## 1. Frontmatter Schema

Every post (`.md` or `.mdx`) starts with:

```yaml
---
title: "Clear, Specific Technical Title"
description: "1–2 sentence concrete summary connecting the problem to Kest v2."
pubDate: 2026-12-19T12:00:00Z
author: "Kest Core Engineering"
tags: ["devsecops", "langgraph", "mcp"]
readingTime: "10 min read"
---
```

## 2. Two Supported Blog Archetypes

### Archetype A — Conceptual / Architecture Deep Dive (`.md`, ByteByteGo-inspired)
Use for security concepts, research bridges (e.g., Lethal Trifecta, CaMeL, FIDES, Brewer-Nash), cryptography, or kernel internals:
- Open with `<div class="takeaways">` (`Key Engineering Takeaways (TL;DR)` bullet list).
- Use interactive step-through `<figure class="bbg-diagram" data-bbg-diagram data-steps="N" data-active-step="1" data-paused="false" data-caption-1="...">` diagrams with `.bbg-bar` controls and crisp SVG/HTML visuals.
- Bridge external papers/standards explicitly to exact Kest v2 files, invariants, and `DenialCode`s.
- Avoid promotional adjectives (`seamless`, `robust`, `blazingly fast`).

### Archetype B — Multi-Scenario Agent Walkthrough (`.mdx`)
Use for end-to-end engineering walkthroughs backed by a real agent in `examples/` and `tests/bdd/`:
- **Write it like a real operational story** (e.g., a 2:14 AM PagerDuty alert or M&A diligence desk). **Never narrate "the emulator"** — describe the real-world systems (PagerDuty, GitHub, Cloud IAM, IMDS, CRM).
- Optional full-width editorial comic strip at the top (`<figure class="blog-figure">`, assets stored in `website/src/assets/`).
- **Environment Setup Overview:** `<div class="prose-wide">` overview map component (`DevSecOpsOverviewMap`, `ResearchOverviewMap`, etc.) + component/authority table + concise 3-stage evaluation summary.
- **One scenario at a time:** For each 1–2 key steps, show a focused `<StepFlowDiagram>` inside `<div class="prose-wide">` (keep diagram width visually matched to text width) and ground it in the **exact** `manifest.json`, `policy.cedar`, and Python code snippets.
- Show **why** an agent attempts a blocked action (e.g., rollback PR `#41` sitting open in GitHub) so non-security readers follow the story effortlessly.
- Optionally embed `<KestCliDemo />` to illustrate real offline `kest verify` / `kest explain` output.

## 3. Wiring & Mandatory Critic Review

1. Add every new post to the collapsed `Engineering Blog` group in `website/astro.config.mjs`.
2. Add a 1-line `Engineering Deep Dive` link in the matching guide page(s) under `website/src/content/docs/guides/`.
3. **Critic Agent audit before committing:** Launch a fresh-context `research` subagent to verify:
   - Every config snippet, Cedar rule ID, `DenialCode`, ledger `seq` count (`INTENT` + `OUTCOME` = 2 rows per allowed call, 1 `DENY` row per denied call), and Python call matches the backing `examples/` and `crates/kest-kernel/` code.
   - Tone stays factual and accessible to a typical technical reader who is not a security specialist.
4. Run `proto run moon -- run website:typecheck website:build website:verify-links` (and note: `astro-expressive-code` emits harmless warnings for `cedar`/`cedarschema` fenced blocks falling back to `txt`).
