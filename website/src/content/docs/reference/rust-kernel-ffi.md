---
title: Rust Kernel FFI (kest_kernel)
description: Reference for the PyO3 abi3-py311 native extension exposed by crates/kest-py and crates/kest-kernel.
---

`kest_kernel` is compiled from `crates/kest-kernel` and `crates/kest-py` as an `abi3-py311` native extension (`>=3.11,<3.16`). The 5 heavy evaluation/verification calls release the Python GIL via `py.detach` (`CompiledBundle.from_bundles`, `CompiledBundle.evaluate`, `verify_manifest_only`, `verify_ledger_chain`, and `verify_segment_meta`).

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
    allow_archived_prefix: bool = False,
) -> str:
    """Verify ledger JWS signatures, per-session Merkle DAG links, and peer witness tails.

    When allow_archived_prefix=True, sessions whose earliest entries were archived in earlier
    rotated generations may start at base_seq > 0 with contiguous sequence numbers and a valid
    64-char lowercase hex parent hash (plus witnessed_peer tip_hash when present).
    """

def verify_segment_meta(
    trust_bundle_json: str,
    segment_meta_jws: str,
) -> str:
    """Verify a signed segment_meta JWS (application/kest-segment-meta+jws) against
    TrustBundle.ledger_verifiers and return JSON-serialized SegmentMetaClaims.
    Raises ValueError ("<DenialCode>: <detail>") on invalid signatures or claim violations.
    """
```

---

## Segment Rotation Verification (`crates/kest-kernel`)

Whole-DB Generation Rotation keeps all segment-seal verification inside the zero-I/O Rust kernel (`crates/kest-kernel`):

### Constants & Rust Signatures

```rust
pub const JWS_TYP_SEGMENT_META: &str = "application/kest-segment-meta+jws";

pub fn verify_segment_meta(
    trust_bundle: &TrustBundle,
    segment_meta_jws: &str,
) -> Result<SegmentMetaClaims, KernelError>;

pub fn verify_ledger_chain_with_options(
    trust_bundle: &TrustBundle,
    ledger_entries_jws: &[String],
    witness_entries_jws: &[Vec<String>],
    allow_archived_prefix: bool,
) -> Result<VerifyLedgerResult, KernelError>;
```

`verify_ledger_chain(...)` in Rust delegates to `verify_ledger_chain_with_options(..., false)`. The Python FFI `verify_ledger_chain(..., allow_archived_prefix=False)` binds directly to `verify_ledger_chain_with_options` and releases the GIL via `py.detach`.

### `SegmentMetaClaims` (16 Fields, `#[serde(deny_unknown_fields)]`)

| Field | Rust Type | Validation Rules |
| :--- | :--- | :--- |
| `schema_version` | `String` | Must equal `"1.0"`. |
| `kid` | `String` | Must match the verified `TrustBundle.ledger_verifiers` key `kid`. |
| `issuer_id` | `String` | Must match `key.issuer_id`. |
| `store_id` | `String` | Matches `^[A-Za-z0-9._-]{1,64}$`; rejects `"."`, `".."`, and trailing `"."`. |
| `agent_id` | `String` | Non-empty after `trim()`, UTF-8 length `<= 256` bytes. |
| `worker_instance_id` | `String` | Non-empty after `trim()`, UTF-8 length `<= 256` bytes. |
| `generation` | `u64` | Must be `>= 1`. |
| `segment_id` | `String` | Must equal `format!("{}-gen-{:06}", store_id, generation)`. |
| `prev_generation` | `Option<u64>` | `None` when `generation == 1`; `Some(generation - 1)` when `generation > 1`. |
| `prev_segment_id` | `Option<String>` | `None` when `generation == 1`; `Some(format!("{}-gen-{:06}", store_id, generation - 1))` when `generation > 1`. |
| `prev_segment_sha256` | `Option<String>` | `None` when `generation == 1`; 64-char lowercase ASCII hex SHA-256 of sealed `gen-(N-1).db` when `generation > 1`. |
| `entry_count` | `u64` | `0` requires `(None, None)` timestamps; `n > 0` requires `Some(min) <= Some(max)`. |
| `min_created_at_utc` | `Option<i64>` | `None` iff `entry_count == 0`; else `<= max_created_at_utc`. |
| `max_created_at_utc` | `Option<i64>` | `None` iff `entry_count == 0`; else `>= min_created_at_utc`. |
| `merkle_entries_digest` | `String` | 64-char lowercase ASCII hex SHA-256 over canonical `entry_sha256` rows (`ORDER BY session_id ASC, seq ASC`). |
| `sealed_at_utc` | `i64` | Must satisfy `sealed_at_utc <= key.not_after`. |
