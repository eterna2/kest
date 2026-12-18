from __future__ import annotations

import gc
import json
import sys
import tracemalloc
import typing

import kest_kernel
import pytest
from conftest import make_bundle_fixture, sha256_hex
from hypothesis import given, settings
from hypothesis import strategies as st

BOUNDARY_NOW_UTC: tuple[int, ...] = (
    0,
    1,
    -1,
    -(2**63),
    2**63 - 1,
    -(2**64),
    2**64,
)

JSON_VALUES: st.SearchStrategy[typing.Any] = st.recursive(
    st.none()
    | st.booleans()
    | st.integers(min_value=-(2**53), max_value=2**53)
    | st.floats(allow_nan=False, allow_infinity=False, width=64)
    | st.text(),
    lambda children: (
        st.lists(children, max_size=5) | st.dictionaries(st.text(), children, max_size=5)
    ),
    max_leaves=12,
)

BOUNDARY_INT_STRATEGY: st.SearchStrategy[int] = st.one_of(
    st.sampled_from(BOUNDARY_NOW_UTC),
    st.integers(min_value=-(2**70), max_value=2**70),
)


def _signed_ledger_entry(fx_priv: str, manifest_digest: str, now_utc: int) -> str:
    return kest_kernel.sign_jws_jcs(
        "application/kest-entry+jws",
        "l-kid",
        "EdDSA",
        fx_priv,
        json.dumps(
            {
                "schema_version": "2.0",
                "kid": "l-kid",
                "issuer_id": "svc-py",
                "entry_id": "le-mem-0",
                "parent_hashes": [],
                "session_id": "sess-py-mem",
                "scope_id": "root",
                "seq": 0,
                "event_kind": "INTENT",
                "action_kind": "ToolCall",
                "denial_code": None,
                "tool_id": "read_email",
                "zone_id": None,
                "bundle_epoch": 12,
                "manifest_digest": manifest_digest,
                "enforcement_mode": "enforce",
                "matched_cedar_rule_ids": ["org:allow-safe"],
                "payload_sha256": sha256_hex(b"mem-0"),
                "approval_jti": None,
                "approver_kid": None,
                "witnessed_peer": None,
                "created_at_utc": now_utc,
            }
        ),
    )


@settings(max_examples=50, deadline=None)
@given(raw=st.text())
def test_fuzz_canonicalize_jcs_arbitrary_text(raw: str) -> None:
    try:
        canon = kest_kernel.canonicalize_jcs(raw)
    except ValueError:
        return
    assert isinstance(canon, bytes)
    assert kest_kernel.canonicalize_jcs(canon.decode("utf-8")) == canon


@settings(max_examples=50, deadline=None)
@given(payload=st.dictionaries(st.text(), JSON_VALUES, max_size=6))
def test_fuzz_canonicalize_jcs_valid_objects_idempotent(payload: dict[str, typing.Any]) -> None:
    canon = kest_kernel.canonicalize_jcs(json.dumps(payload))
    assert isinstance(canon, bytes)
    assert kest_kernel.canonicalize_jcs(canon.decode("utf-8")) == canon


@settings(max_examples=50, deadline=None)
@given(alg=st.text())
def test_fuzz_generate_keypair_arbitrary_alg(alg: str) -> None:
    try:
        priv, jwk = kest_kernel.generate_keypair(alg)
    except ValueError:
        assert alg not in {"EdDSA", "ES256"}
        return
    assert alg in {"EdDSA", "ES256"}
    assert "BEGIN PRIVATE KEY" in priv
    assert isinstance(json.loads(jwk), dict)


@settings(max_examples=50, deadline=None)
@given(method=st.text(), origin=st.text(), path_query=st.text(), body=st.binary())
def test_fuzz_compute_http_request_sha256(
    method: str,
    origin: str,
    path_query: str,
    body: bytes,
) -> None:
    try:
        digest = kest_kernel.compute_http_request_sha256(method, origin, path_query, body)
    except ValueError:
        return
    assert len(digest) == 64
    assert all(ch in "0123456789abcdef" for ch in digest)


@settings(max_examples=50, deadline=None)
@given(method=st.text(), target=st.text(), params_json=st.text())
def test_fuzz_compute_mcp_request_sha256(method: str, target: str, params_json: str) -> None:
    try:
        digest = kest_kernel.compute_mcp_request_sha256(method, target, params_json)
    except ValueError:
        return
    assert len(digest) == 64
    assert all(ch in "0123456789abcdef" for ch in digest)


@settings(max_examples=50, deadline=None)
@given(code=st.text())
def test_fuzz_denial_code_from_str(code: str) -> None:
    try:
        member = kest_kernel.DenialCode.from_str(code)
    except ValueError:
        return
    assert member.value == code


@settings(max_examples=50, deadline=None)
@given(
    trust_json=st.text(),
    manifest_jws=st.text(),
    policy_jws=st.text(),
    now_utc=BOUNDARY_INT_STRATEGY,
)
def test_fuzz_manifest_and_bundle_loading(
    trust_json: str,
    manifest_jws: str,
    policy_jws: str,
    now_utc: int,
) -> None:
    try:
        verified = kest_kernel.verify_manifest_only(trust_json, manifest_jws, now_utc)
        assert isinstance(json.loads(verified), dict)
    except (ValueError, OverflowError):
        pass

    try:
        bundle = kest_kernel.CompiledBundle.from_bundles(
            trust_json, manifest_jws, policy_jws, now_utc
        )
    except (ValueError, OverflowError):
        return
    assert isinstance(bundle.bundle_epoch, int)


@settings(max_examples=50, deadline=None)
@given(
    now_utc=BOUNDARY_INT_STRATEGY,
    snapshot_json=st.text(),
    event_json=st.text(),
    raw_proofs_json=st.text(),
    agent_id=st.text(),
)
def test_fuzz_compiled_bundle_evaluate_and_charter(
    now_utc: int,
    snapshot_json: str,
    event_json: str,
    raw_proofs_json: str,
    agent_id: str,
) -> None:
    fx = make_bundle_fixture()
    bundle = kest_kernel.CompiledBundle.from_bundles(
        fx.trust_bundle_json, fx.manifest_jws, fx.policy_jws, fx.now_utc
    )

    try:
        effect = bundle.evaluate(now_utc, snapshot_json, event_json, raw_proofs_json)
        assert effect.decision in {"Allow", "Deny", "ShadowAllow"}
    except (ValueError, OverflowError):
        pass

    try:
        limits = bundle.charter_effective_limits_json(agent_id)
        assert isinstance(json.loads(limits), dict)
    except ValueError:
        pass


@settings(max_examples=50, deadline=None)
@given(
    typ=st.text(),
    kid=st.text(),
    alg=st.text(),
    priv=st.text(),
    payload_json=st.text(),
    ledger_entries=st.lists(st.text(), max_size=4),
    witness_entries=st.lists(st.lists(st.text(), max_size=3), max_size=4),
)
def test_fuzz_sign_jws_and_verify_ledger_chain(
    typ: str,
    kid: str,
    alg: str,
    priv: str,
    payload_json: str,
    ledger_entries: list[str],
    witness_entries: list[list[str]],
) -> None:
    try:
        jws = kest_kernel.sign_jws_jcs(typ, kid, alg, priv, payload_json)
        assert len(jws.split(".")) == 3
    except ValueError:
        pass

    try:
        report = kest_kernel.verify_ledger_chain(payload_json, ledger_entries, witness_entries)
        assert isinstance(json.loads(report), dict)
    except ValueError:
        pass


def test_ffi_wrong_types_and_int_overflow_raise_clean_python_errors() -> None:
    fx = make_bundle_fixture()
    bundle = kest_kernel.CompiledBundle.from_bundles(
        fx.trust_bundle_json, fx.manifest_jws, fx.policy_jws, fx.now_utc
    )

    canonicalize_any = typing.cast(typing.Any, kest_kernel.canonicalize_jcs)
    http_hash_any = typing.cast(typing.Any, kest_kernel.compute_http_request_sha256)
    from_bundles_any = typing.cast(typing.Any, kest_kernel.CompiledBundle.from_bundles)
    evaluate_any = typing.cast(typing.Any, bundle.evaluate)
    verify_ledger_any = typing.cast(typing.Any, kest_kernel.verify_ledger_chain)

    for bad_str in (None, 123, ["a"], b"{}"):
        with pytest.raises(TypeError):
            canonicalize_any(bad_str)
        with pytest.raises(TypeError):
            from_bundles_any(bad_str, fx.manifest_jws, fx.policy_jws, fx.now_utc)
        with pytest.raises(TypeError):
            evaluate_any(fx.now_utc, bad_str, "{}", "{}")

    for bad_bytes in (None, 123, "not-bytes", ["a"]):
        with pytest.raises(TypeError):
            http_hash_any("GET", "https://example.com", "/", bad_bytes)

    with pytest.raises(TypeError):
        verify_ledger_any(fx.trust_bundle_json, "not-a-list", [])
    with pytest.raises(TypeError):
        verify_ledger_any(fx.trust_bundle_json, [123], [])
    with pytest.raises(TypeError):
        verify_ledger_any(fx.trust_bundle_json, [], ["not-a-nested-list"])

    for overflow_ts in (2**64, -(2**64), 2**100):
        with pytest.raises(OverflowError):
            kest_kernel.verify_manifest_only(fx.trust_bundle_json, fx.manifest_jws, overflow_ts)
        with pytest.raises(OverflowError):
            kest_kernel.CompiledBundle.from_bundles(
                fx.trust_bundle_json, fx.manifest_jws, fx.policy_jws, overflow_ts
            )
        with pytest.raises(OverflowError):
            bundle.evaluate(overflow_ts, fx.snapshot_json, "{}", "{}")


def test_ffi_refcount_stability() -> None:
    fx = make_bundle_fixture()
    bundle = kest_kernel.CompiledBundle.from_bundles(
        fx.trust_bundle_json, fx.manifest_jws, fx.policy_jws, fx.now_utc
    )

    trust_bundle_json = json.dumps(json.loads(fx.trust_bundle_json))
    manifest_jws = str(fx.manifest_jws)
    snapshot_json = json.dumps(json.loads(fx.snapshot_json))
    event_json = json.dumps(
        {
            "kind": "ToolCall",
            "entry_id": "e-refcount",
            "scope_id": "root",
            "tool_id": "crm_search",
            "args_json": {"account_id": "a1"},
            "target_aud": "local",
        }
    )
    bad_event_json = json.dumps({"kind": "InvalidEventKind", "pad": "refcount"})
    raw_proofs_json = json.dumps({"pop_jws": None})
    body_bytes = b"refcount-body-" + b"x" * 64
    ledger_entry = _signed_ledger_entry(fx.ledger_priv, fx.manifest_digest, fx.now_utc)
    ledger_entries_jws: list[str] = [ledger_entry]
    witness_entries_jws: list[list[str]] = []

    def _exercise_once() -> None:
        eff = bundle.evaluate(fx.now_utc, snapshot_json, event_json, raw_proofs_json)
        assert eff.decision == "Allow"
        with pytest.raises(ValueError):
            bundle.evaluate(fx.now_utc, snapshot_json, bad_event_json, raw_proofs_json)
        assert kest_kernel.canonicalize_jcs(event_json)
        assert kest_kernel.compute_http_request_sha256(
            "POST", "https://api.example.com", "/v1/tools", body_bytes
        )
        assert kest_kernel.verify_manifest_only(trust_bundle_json, manifest_jws, fx.now_utc)
        assert kest_kernel.verify_ledger_chain(
            trust_bundle_json, ledger_entries_jws, witness_entries_jws
        )

    _exercise_once()
    gc.collect()

    tracked: tuple[object, ...] = (
        trust_bundle_json,
        manifest_jws,
        snapshot_json,
        event_json,
        bad_event_json,
        raw_proofs_json,
        body_bytes,
        ledger_entries_jws,
        witness_entries_jws,
    )
    before_counts = [sys.getrefcount(obj) for obj in tracked]

    for _ in range(500):
        _exercise_once()

    gc.collect()
    after_counts = [sys.getrefcount(obj) for obj in tracked]
    assert after_counts == before_counts


def test_ffi_tracemalloc_memory_stability() -> None:
    fx = make_bundle_fixture()
    bundle = kest_kernel.CompiledBundle.from_bundles(
        fx.trust_bundle_json, fx.manifest_jws, fx.policy_jws, fx.now_utc
    )
    event_json = json.dumps(
        {
            "kind": "ToolCall",
            "entry_id": "e-mem",
            "scope_id": "root",
            "tool_id": "crm_search",
            "args_json": {"account_id": "a1"},
            "target_aud": "local",
        }
    )
    body_bytes = b"tracemalloc-body-" + b"y" * 64

    def _run_hot_calls() -> None:
        bundle.evaluate(fx.now_utc, fx.snapshot_json, event_json, "{}")
        kest_kernel.canonicalize_jcs(event_json)
        kest_kernel.compute_http_request_sha256(
            "POST", "https://api.example.com", "/v1/tools", body_bytes
        )

    for _ in range(200):
        _run_hot_calls()

    gc.collect()
    tracemalloc.start()
    try:
        snap_before = tracemalloc.take_snapshot()
        for _ in range(3_000):
            _run_hot_calls()
        gc.collect()
        snap_after = tracemalloc.take_snapshot()
    finally:
        tracemalloc.stop()

    total_diff = sum(stat.size_diff for stat in snap_after.compare_to(snap_before, "filename"))
    assert total_diff < 256 * 1024, f"tracemalloc retained {total_diff} bytes over 3,000 FFI calls"
