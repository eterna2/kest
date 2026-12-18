---
title: Auditing & Offline Forensics
description: Verify SQLite ledger integrity, explain denials offline, and catch unwrapped egress with static and runtime audits.
---

Kest separates production execution from offline security forensics. Auditors only need `kest.db` and the public `trust_bundle.json`.

## 1. Ledger Cryptographic Verification (`kest verify`)

Verify every JWS ledger entry signature and causal Merkle chain:

```bash
kest verify --ledger primary.db --trust-bundle trust_bundle.json --json
```

When multiple cooperating agents maintain independent ledgers (e.g., orchestrator + downstream MCP worker), supply `--witness-ledger` to detect silent tail truncation:

```bash
kest verify \
  --ledger primary.db \
  --witness-ledger worker.db \
  --trust-bundle trust_bundle.json \
  --json
```

## 2. Causal Session Timeline (`kest explain`)

Reconstruct why a session was allowed or blocked—without exposing sensitive tool arguments or payloads:

```bash
kest explain \
  --ledger primary.db \
  --session-id sess-ma-diligence \
  --trust-bundle trust_bundle.json \
  --limit 50 \
  --json
```

## 3. Pre-Deployment Application Audits (`kest audit`)

Dogfood Kest against your own repository before shipping:

```bash
# Detect unwrapped tools, unclassified registry entries, and banned raw HTTP/socket imports
kest audit static \
  --target ./my-agent \
  --manifest manifest.jws \
  --policy policy.jws \
  --trust-bundle trust_bundle.json \
  --inventory kest-inventory.json \
  --json

# Run test suite with active runtime egress & tool tripwire enabled
kest audit runtime tests/ -v
```
