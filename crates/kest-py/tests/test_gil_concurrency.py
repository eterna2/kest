from __future__ import annotations

import json
import os
import threading
import time

import kest_kernel
from conftest import make_bundle_fixture, sha256_hex


def test_gil_released_4_thread_throughput_and_p99_slo() -> None:
    fx = make_bundle_fixture()
    bundle = kest_kernel.CompiledBundle.from_bundles(
        fx.trust_bundle_json, fx.manifest_jws, fx.policy_jws, fx.now_utc
    )
    event_json = json.dumps(
        {
            "kind": "ToolCall",
            "entry_id": "e-bench",
            "scope_id": "root",
            "tool_id": "read_email",
            "args_json": {"folder": "inbox"},
            "target_aud": "local",
        }
    )

    for _ in range(100):
        assert bundle.evaluate(fx.now_utc, fx.snapshot_json, event_json, "{}").decision == "Allow"

    # 1. Per-call p99 latency SLO pass (< 1ms) under single-thread and 4-thread contention
    p99_calls_per_thread = 2_000
    latencies_1t: list[int] = []
    for _ in range(p99_calls_per_thread):
        t0 = time.perf_counter_ns()
        eff = bundle.evaluate(fx.now_utc, fx.snapshot_json, event_json, "{}")
        latencies_1t.append(time.perf_counter_ns() - t0)
        assert eff.decision == "Allow"
    latencies_1t.sort()
    p99_1t_ns = latencies_1t[(len(latencies_1t) * 99) // 100]
    assert p99_1t_ns < 1_000_000, f"1-thread p99 {p99_1t_ns}ns exceeded 1ms"

    num_threads = 4
    p99_barrier = threading.Barrier(num_threads)
    thread_latencies: list[list[int]] = [[] for _ in range(num_threads)]
    p99_errors: list[BaseException] = []

    def p99_worker(slot: int) -> None:
        local_lats: list[int] = []
        try:
            p99_barrier.wait(timeout=10.0)
            for _ in range(p99_calls_per_thread):
                t0 = time.perf_counter_ns()
                eff = bundle.evaluate(fx.now_utc, fx.snapshot_json, event_json, "{}")
                local_lats.append(time.perf_counter_ns() - t0)
                if eff.decision != "Allow":
                    raise AssertionError(f"unexpected decision {eff.decision}")
            thread_latencies[slot] = local_lats
        except BaseException as exc:  # noqa: BLE001
            p99_errors.append(exc)

    p99_threads = [threading.Thread(target=p99_worker, args=(i,)) for i in range(num_threads)]
    for th in p99_threads:
        th.start()
    for th in p99_threads:
        th.join(timeout=30.0)

    assert not p99_errors
    all_4t_lats = [lat for sub in thread_latencies for lat in sub]
    assert len(all_4t_lats) == num_threads * p99_calls_per_thread
    all_4t_lats.sort()
    p99_4t_ns = all_4t_lats[(len(all_4t_lats) * 99) // 100]
    assert p99_4t_ns < 1_000_000, f"4-thread p99 {p99_4t_ns}ns exceeded 1ms"

    # 2. Post-barrier throughput pass without per-call timing overhead
    throughput_calls = 5_000

    def _measure_throughput_trial() -> tuple[float, float]:
        t_start_1 = time.perf_counter_ns()
        for _ in range(throughput_calls):
            if bundle.evaluate(fx.now_utc, fx.snapshot_json, event_json, "{}").decision != "Allow":
                raise AssertionError("unexpected decision in 1-thread throughput loop")
        dt_1 = time.perf_counter_ns() - t_start_1

        tp_barrier = threading.Barrier(num_threads)
        t_starts = [0] * num_threads
        t_ends = [0] * num_threads
        tp_errors: list[BaseException] = []

        def throughput_worker(slot: int) -> None:
            try:
                tp_barrier.wait(timeout=10.0)
                t_starts[slot] = time.perf_counter_ns()
                for _ in range(throughput_calls):
                    if (
                        bundle.evaluate(fx.now_utc, fx.snapshot_json, event_json, "{}").decision
                        != "Allow"
                    ):
                        raise AssertionError("unexpected decision in 4-thread throughput loop")
                t_ends[slot] = time.perf_counter_ns()
            except BaseException as exc:  # noqa: BLE001
                tp_errors.append(exc)

        tp_threads = [
            threading.Thread(target=throughput_worker, args=(i,)) for i in range(num_threads)
        ]
        for th in tp_threads:
            th.start()
        for th in tp_threads:
            th.join(timeout=30.0)

        assert not tp_errors
        dt_4 = max(t_ends) - min(t_starts)
        rate_1t = throughput_calls / (dt_1 / 1e9)
        rate_4t = (num_threads * throughput_calls) / (dt_4 / 1e9)
        return rate_1t, rate_4t

    best_speedup = 0.0
    last_1t = 0.0
    last_4t = 0.0
    for _attempt in range(3):
        last_1t, last_4t = _measure_throughput_trial()
        best_speedup = max(best_speedup, last_4t / last_1t)
        if best_speedup >= 2.0:
            break

    min_speedup = 1.6 if (os.cpu_count() or 1) <= 4 else 2.0
    assert best_speedup >= min_speedup, (
        f"4-thread throughput speedup {best_speedup:.2f}x below {min_speedup:.1f}x "
        f"(1t={last_1t:.0f}/s, 4t={last_4t:.0f}/s)"
    )


def test_gil_released_verify_ledger_chain_multithread() -> None:
    fx = make_bundle_fixture()
    e0 = kest_kernel.sign_jws_jcs(
        "application/kest-entry+jws",
        "l-kid",
        "EdDSA",
        fx.ledger_priv,
        json.dumps(
            {
                "schema_version": "2.0",
                "kid": "l-kid",
                "issuer_id": "svc-py",
                "entry_id": "le-0",
                "parent_hashes": [],
                "session_id": "sess-py-1",
                "scope_id": "root",
                "seq": 0,
                "event_kind": "INTENT",
                "action_kind": "ToolCall",
                "denial_code": None,
                "tool_id": "read_email",
                "zone_id": None,
                "bundle_epoch": 12,
                "manifest_digest": fx.manifest_digest,
                "enforcement_mode": "enforce",
                "matched_cedar_rule_ids": ["org:allow-safe"],
                "payload_sha256": sha256_hex(b"p0"),
                "approval_jti": None,
                "approver_kid": None,
                "witnessed_peer": None,
                "created_at_utc": fx.now_utc,
            }
        ),
    )

    barrier = threading.Barrier(4)
    results: list[bool] = []
    thread_errors: list[BaseException] = []
    lock = threading.Lock()

    def verify_worker() -> None:
        try:
            barrier.wait(timeout=10.0)
            for _ in range(25):
                rep = json.loads(kest_kernel.verify_ledger_chain(fx.trust_bundle_json, [e0], []))
                with lock:
                    results.append(bool(rep["merkle_verified"]))
        except BaseException as exc:  # noqa: BLE001
            with lock:
                thread_errors.append(exc)

    threads = [threading.Thread(target=verify_worker) for _ in range(4)]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout=30.0)

    assert not thread_errors
    assert len(results) == 100
    assert all(results)
