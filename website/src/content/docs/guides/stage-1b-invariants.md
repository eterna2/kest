---
title: Stage 1B Security Invariants
description: Deep dive into Lethal Trifecta, Confused Deputy, Chinese Wall, and non-override rules in kest-kernel.
---

**Stage 1B invariants** are compiled Rust security checks evaluated *unconditionally* in deterministic priority order **after** Stage 1A crypto/protocol gates and **before** Stage 2 Cedar evaluation inside `crates/kest-kernel` (`invariants.rs`). No organization Cedar policy can waive them, and no human approval token can waive them except `CONFUSED_DEPUTY_BLOCK`, which can be cleared once by a signed single-use `application/kest-approval+jws` receipt bound to `(session_id, agent_id, tool_id, args_sha256, jti)`.

## 1. Session Lock (`SESSION_LOCKED`)

Evaluated first: once a session sets `is_locked = true` (due to `POST_RESPONSE_ZONE_VIOLATION`, expired shadow mode with conflicting `observed_zones`, or ambiguous crash recovery) — or when an `enforce` session observes conflicting zones within the same COI group — all subsequent `ToolCall`, `HandoffOut`, `HandoffIn`, and `ResultReturn` operations fail closed immediately.

## 2. Manifest Capability Ceilings (`MANIFEST_CEILING_EXCEEDED`)

Ensures requested `tool_id`, `egress_class`, `mutation_class`, and resolved `zone` stay within the active agent's signed Manifest ceiling (intersected with any parent `HandoffOut` / ephemeral bounds). Passing a signed human approval receipt cannot raise a Manifest ceiling (`APPROVAL_CANNOT_OVERRIDE_INVARIANT`).

## 3. Lethal Trifecta (`LETHAL_TRIFECTA_BLOCK`)

Triggers when a single session trajectory accumulates all three properties:
1. `untrusted_input` taint (e.g. `read_external_pr`, `read_email`, `http_get`)
2. `sensitive_data` taint (committed pre-execution by tools declaring `"adds_taints": ["sensitive_data"]`)
3. Attempted external egress (`egress_class != "none"`, such as `"explicit_egress"` or `"implicit_egress"`)

Attempting to pass a signed approval JWS for an egress call blocked by the Lethal Trifecta raises `APPROVAL_CANNOT_OVERRIDE_INVARIANT`.

## 4. Confused Deputy (`CONFUSED_DEPUTY_BLOCK`)

Triggers when a session holding `untrusted_input` taint attempts any tool marked `mutation_class == "privileged_mutation"` (such as `grant_iam_role`, `rotate_prod_secret`, or `restart_service`), protecting downstream APIs even if the agent identity itself holds charter permission. Confused Deputy is the only Stage 1B rule clearable by an explicit single-use `application/kest-approval+jws` receipt bound to `(session_id, agent_id, tool_id, args_sha256, jti)`.

## 5. Chinese Wall & Two-Phase Zones (`CHINESE_WALL_CONFLICT`, `POST_RESPONSE_ZONE_VIOLATION`)

Tools in `tool_registry` declare either:
- **Static zones** (`zone_mode: { kind: "static", zone: "Client_A" }`) — accessing `Client_A` locks the `"clients"` `coi_group` in that session so later calls to `Client_B` fail before execution with `CHINESE_WALL_CONFLICT`.
- **Two-phase zones** (`zone_mode: { kind: "two_phase", request_arg_pointer: "/account_id", pointer: "/records/*/account_id", zone_map: ... }`) — extracts the tenant zone dynamically from JSON payloads during `await permit.inspect_response(body)` and blocks mismatched or untagged multi-tenant responses (`POST_RESPONSE_ZONE_VIOLATION`, `UNTAGGED_MULTITENANT_RESPONSE`).

## 6. Subagent & Quarantine Guards (`SUBAGENT_UNCHARTERED`, `MAX_DEPTH_EXCEEDED`, `UPWARD_TAINT_REJECTED`)

- Unregistered ephemeral subagents fail with `SUBAGENT_UNCHARTERED` unless explicitly permitted with remaining depth > 0.
- Child callers cannot promote untainted status across unquarantined results (`UPWARD_TAINT_REJECTED`).
- Quarantine schemas allowing missing `additionalProperties: false`, forbidden schema keywords (`$ref`, `oneOf`, `anyOf`, `allOf`), nesting depth > 4, or unconstrained string patterns fail at bundle validation with `UNSAFE_QUARANTINE_SCHEMA`.
- Child charters cannot exceed parent depth (`MAX_DEPTH_EXCEEDED`) or parent allowed tools/zones (`MANIFEST_CEILING_EXCEEDED`).
