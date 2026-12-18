# Kest v2 Design Index

| Document | Status | Description |
|---|---|---|
| [`kest-v2-architecture.md`](./kest-v2-architecture.md) | Approved — Implementation Baseline | Formal Kest v2 enterprise contextual-policy & lineage architecture design (pure-data Rust `crates/kest-kernel` + Stage 1B pure-Rust invariants + Org Cedar `4.15.0` + RFC 8785 JCS + single-file coalesced SQLite WAL `kest.db` + Python SDK + `packages/kest-devtools` CLI/audit/skills + 32-scenario Outside-In TDD plan; supersedes `KEST-V2-REQUIREMENTS.md`). |
| [`kest-v2-user-journeys.md`](./kest-v2-user-journeys.md) | Behavior Spec Baseline (`UJ-*`) | 32 Given-When-Then enterprise behavior scenarios across 5 tracks (Research Agent & DevSecOps Agent) driving Outside-In BDD/TDD with 5-surface assertions. |
| [`../../concepts_brief.md`](../../concepts_brief.md) | Finalized Brainstorm Brief (Partially Superseded) | Finalized enterprise backend/SDK concepts brief (14 Goldfish reviews across 2 passes, all 6 scope decisions locked; partially superseded by [`kest-v2-architecture.md`](./kest-v2-architecture.md)). |
| [`kest-v2-concepts-brief.md`](./kest-v2-concepts-brief.md) | Legacy RFC Brief (Superseded) | Earlier Stage-0 local-CLI concepts brief superseded by [`../../concepts_brief.md`](../../concepts_brief.md) and [`kest-v2-architecture.md`](./kest-v2-architecture.md). |
| [`../redesign/KEST-V2-REQUIREMENTS.md`](../redesign/KEST-V2-REQUIREMENTS.md) | Superseded by `kest-v2-architecture.md` | Earlier Stage-0 requirements baseline superseded by [`kest-v2-architecture.md`](./kest-v2-architecture.md). |
| [`../redesign/ACTOR-CRITIC-LOG.md`](../redesign/ACTOR-CRITIC-LOG.md) | Audit Log | Traceability log of `SEC-01..SEC-07`, Brainstorm Goldfish rounds, Phases 1A–2B implementations, website/CI/CD, and release verification audits. |
