---
title: Rust Kernel FFI (kest_kernel)
description: Reference for the PyO3 abi3-py311 native extension exposed by crates/kest-py and crates/kest-kernel.
---

`kest_kernel` is compiled from `crates/kest-kernel` and `crates/kest-py` as an `abi3-py311` native extension (`>=3.11,<3.16`). Heavy evaluation and cryptographic calls release the Python GIL.

> **When to install directly:** `kest` and `kest-runtime` pull `kest-kernel` automatically. Only `pip install kest-kernel` directly if you are building a custom policy runtime or evaluator bypassing `kest_runtime`.

Type stub source: `crates/kest-py/python/kest_kernel/_kest_kernel.pyi`

---

## `CompiledBundle`

Compiled, signature-verified representation of a `TrustBundle`, `AgentManifest`, and Cedar `4.15` policy set.

```python
from kest_kernel import CompiledBundle

bundle = CompiledBundle.from_bundles(
    trust_bundle_json: str,
    manifest_jws: str,
    policy_jws: str,
    now_utc: int,
)
```

### Methods & Properties

| Symbol | Return Type | Description |
| :--- | :--- | :--- |
| `evaluate(now_utc, session_snapshot_json, event_json, raw_proofs_json)` | `KernelEffect` | Evaluates Stage 1A crypto/protocol + Stage 1B hard invariants + Stage 2 Cedar rules with zero I/O. |
| `charter_effective_limits_json(agent_id)` | `str` | Validates agent existence in the manifest and returns resolved charter limits JSON. |
| `bundle_epoch` | `int` | Monotonic bundle version epoch from the signed manifest. |
| `revocation_epoch` | `int` | Monotonic key/charter revocation epoch. |
| `manifest_digest` | `str` | SHA-256 hex digest of the canonical manifest payload. |
| `policy_digest` | `str` | SHA-256 hex digest of the compiled Cedar policy payload. |

---

## `KernelEffect`

Immutable evaluation verdict returned by `CompiledBundle.evaluate(...)`:

- `decision: str` (`"Allow"`, `"ShadowAllow"`, or `"Deny"`)
- `denial_code: DenialCode | None`
- `matched_cedar_rule_ids: list[str]`
- `intent_draft_json: str | None`
- `permit_spec: ExecutionPermitSpec | None`
- `lineage_claims_out_json: str | None`
- `state_mutations_json: str`
- `consumed_pop_jti: tuple[str, int] | None`
- `consumed_approval_jti: tuple[str, int] | None`

## `ExecutionPermitSpec`

Kernel-issued single-use permit specification bound to canonical request digests:

- `permit_id: str`
- `session_id: str`
- `scope_id: str`
- `tool_id: str`
- `bound_request_sha256: str`
- `allow_private_egress: bool`
- `max_response_bytes: int`
- `expires_at_utc: int`

---

## Cryptographic & Canonicalization Functions

```python
def generate_keypair(alg: str = "EdDSA") -> tuple[str, str]:
    """Generate (private_pkcs8_pem, public_jwk_json) for EdDSA or ES256."""

def sign_jws_jcs(
    typ: str,
    kid: str,
    alg: str,
    private_pkcs8_pem: str,
    payload_json: str,
) -> str:
    """Canonicalize payload_json with RFC 8785 JCS and emit compact JWS."""

def canonicalize_jcs(payload_json: str) -> bytes:
    """Produce deterministic RFC 8785 canonical JSON UTF-8 bytes."""

def compute_http_request_sha256(
    method: str,
    origin: str,
    path_query: str,
    body_bytes: bytes,
) -> str:
    """Deterministic SHA-256 digest binding HTTP requests across hops."""

def compute_mcp_request_sha256(
    method: str,
    target: str,
    params_json: str,
) -> str:
    """Deterministic SHA-256 digest binding MCP JSON-RPC calls after stripping Kest _meta."""

def verify_manifest_only(
    trust_bundle_json: str,
    manifest_jws: str,
    now_utc: int,
) -> str:
    """Verify manifest signature, epoch, and expiry offline without evaluating Cedar."""

def verify_ledger_chain(
    trust_bundle_json: str,
    ledger_entries_jws: list[str],
    witness_entries_jws: list[list[str]],
) -> str:
    """Verify ledger JWS signatures, per-session Merkle DAG links, and peer witness tails."""
```
