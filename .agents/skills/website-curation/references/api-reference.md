# API Reference Generation & Parity

## 1. Source-to-Page Map (`website/src/content/docs/reference/`)

Always derive signatures, defaults, exports, and error codes directly from source:

| Reference Page | Authoritative Source Files | Extra Verification |
| :--- | :--- | :--- |
| `python-sdk.md` | `packages/kest/src/kest/__init__.py`, `packages/kest-runtime/src/kest_runtime/{__init__,runtime,permit,session,errors,steering,otel}.py`, `stores/*.py`, `identity/*.py` | Note both `from kest import ...` and `from kest_runtime import ...` |
| `adapters.md` | `packages/kest-runtime/src/kest_runtime/adapters/{fastapi,httpx_transport,langgraph,mcp_v2}.py` | Verify exact kw-only params & defaults |
| `rust-kernel-ffi.md` | `crates/kest-py/src/*.rs`, `crates/kest-py/python/kest_kernel/_kest_kernel.pyi` | `proto run moon -- run kest-py:stubtest` |
| `manifest-schema.md` | `schemas/manifest.v2.schema.json` (synced to `website/public/schemas/`), `crates/kest-kernel/src/{types,manifest,zone_extract,quarantine}.rs` | `packages/kest-devtools/tests/test_manifest_schema.py` |
| `denial-codes.md` | `crates/kest-kernel/src/types.rs` (exact 30 `DenialCode` variants), `crates/kest-kernel/src/invariants.rs` | Verify precedence & approval override matrix |
| `cli.mdx` | `packages/kest-devtools/src/kest_devtools/cli.py`, `keygen.py`, `verify.py`, `explain.py`, `skills_install.py`, `audit/{policy_check,static_scan,runtime_tripwire}.py` | Verify flags, exit codes (`0`/`1`/`2`), and JSON keys |

## 2. High-Risk Factual Checks (Verify Every Time)

- **`KestMcpClient.prepare_call_headers`:** `params` is the tool arguments dict (`params=call_args`), **NOT** the outer JSON-RPC `{"name": ..., "arguments": ...}` envelope (`mcp_v2.py:112,271-273`).
- **`wrap_fastmcp_server` denials:** returns `CallToolResult(is_error=True, content=[TextContent(type="text", text="CAPABILITY_UNAVAILABLE")])` (`content` is a list, not a bare string).
- **Approval Override Matrix (`invariants.rs`):** `CONFUSED_DEPUTY_BLOCK` is the **only** Stage 1B invariant clearable once by a single-use `application/kest-approval+jws` receipt (when Cedar also permits it). `SESSION_LOCKED`, `MANIFEST_CEILING_EXCEEDED`, `CHINESE_WALL_CONFLICT`, and `LETHAL_TRIFECTA_BLOCK` fail with `APPROVAL_CANNOT_OVERRIDE_INVARIANT`.
- **Stage 1B runtime precedence:** `SESSION_LOCKED` → `MANIFEST_CEILING_EXCEEDED` → `CHINESE_WALL_CONFLICT` → `CONFUSED_DEPUTY_BLOCK` → `LETHAL_TRIFECTA_BLOCK` → handoff/quarantine.
- **Session-lock modes (`engine.rs`):** `POST_RESPONSE_ZONE_VIOLATION` locks in `enforce` mode; `UNTAGGED_MULTITENANT_RESPONSE` locks in **both `shadow` and `enforce` modes**.
- **Cedar 4.15 `Kest::Tool` attributes:** `tool_id`, `egress_class`, `mutation_class`, `zone_id`, `coi_group` (all strings; unscoped tools use `""`). `sensitivity` is **NOT** exposed on `Kest::Tool`.
- **`DEFAULT_MAX_RESPONSE_BYTES`:** `1_048_576` (`crates/kest-kernel/src/types.rs`).
- **`quarantine_schemas` (`quarantine.rs`):** root/node types `boolean`, `integer`, `number`, `string`, `array`, `object` (`additionalProperties: false` required on `object` nodes); 10 forbidden keywords (`$ref`, `$defs`, `definitions`, `oneOf`, `anyOf`, `allOf`, `not`, `patternProperties`, `unevaluatedProperties`, `additionalItems`); max depth `4`; enum 1–64 entries (1–64 bytes, no mixing with `pattern`); anchored `^...$` pattern ≤ 64 chars (no top-level `|`, no trivial wildcards, 256-byte runtime cap); homogeneous array `items` + `maxItems` 1–32; finite numeric `minimum`/`maximum`.
- **`kest audit static` JSON keys:** `unwrapped_tools`, `unclassified_tools`, `wildcard_findings`, `fail_open_excepts`, `unguarded_permits`, `missing_max_depth`, `findings` (no `"errors"` key; `--trust-bundle` required for signed `.jws`).
- **`kest skills install`:** `--dest` must already exist (exits `2` otherwise); `--force` required to overwrite.
- **Fixtures JSON (`fixtures.json`):** Rust `SessionSnapshot` fields (`tip_hash`, `state_version`, `pinned_bundle_epoch`) and `KernelEvent::ToolCall` (`target_aud`) have no `#[serde(default)]` — always show complete objects (`scope_limits` has `#[serde(default)]` but requires the active `scope_id` entry at runtime).
