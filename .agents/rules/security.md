---
trigger: always_on
description: Non-negotiable Zero Trust, fail-closed, secret hygiene, and cryptographic role-separation invariants.
---

# Security Invariants

- **Fail-Closed Always:** Never return empty objects or continue execution on malformed lineages, missing/untrusted `TrustBundle` keys, expired shadow windows or approval receipts, or unreachable policy/state stores.
- **Role-Separated Cryptography:** Enforce disjoint `TrustBundle` roles (`manifest_signers`, `policy_signers`, `approval_signers`, `ledger_verifiers`) and verify explicit JWS `typ` headers (`alg` allowlist: `EdDSA`, `ES256`, RFC 8785 JCS canonical payloads).
- **Zero Secrets in Baggage, Telemetry, or Commits:** Never place bearer JWTs, API keys, passwords, raw payloads, or unredacted PII into OTel `baggage`, span attributes (`gen_ai.tool.*`), `ledger_entries`, or git-tracked files.
- **Strict PoP, SSRF & MCP v2 Pinning:** Always enforce workload PoP `aud`, `exp`, and `request_sha256`; disable HTTP redirects (`follow_redirects=False`) and pin validated non-private IPs on `KestAsyncTransport`; enforce `Mcp-Method`/`Mcp-Name` matching and reject JSON-RPC batches in `mcp_v2`.
