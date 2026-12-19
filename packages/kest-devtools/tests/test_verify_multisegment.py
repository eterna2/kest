from __future__ import annotations

import contextlib
import json
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any

import kest_kernel
import pytest
from kest_devtools.explain import explain_session
from kest_devtools.keygen import DevtoolsUsageError, run_dev_keygen
from kest_devtools.templates import get_template_dir
from kest_devtools.verify import (
    build_readonly_sqlite_uri,
    discover_segment_files,
    verify_ledger_files,
)
from kest_runtime import (
    CoalescedCommitCoordinator,
    KestDeniedError,
    KestRuntime,
    RotationConfig,
    SegmentArtifact,
    SignerConfig,
    SqliteCoalescedStore,
)


def _run_cli(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "kest_devtools.cli", *args],
        capture_output=True,
        text=True,
        check=False,
        cwd=str(cwd) if cwd is not None else None,
    )


class _LocalDirArchiveSink:
    """Minimal filesystem ArchiveSink copying sealed segments into a nested archive tree."""

    def __init__(self, archive_root: Path) -> None:
        self.archive_root = archive_root
        self.archived: list[SegmentArtifact] = []

    async def archive_segment(self, artifact: SegmentArtifact) -> bool:
        dest = self.archive_root / artifact.archive_name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(artifact.local_path, dest)
        self.archived.append(artifact)
        return True


def _make_keys(tmp_path: Path, name: str = "keys") -> Path:
    keys_dir = tmp_path / name
    tpl_dir = get_template_dir("research")
    run_dev_keygen(out_dir=keys_dir, bundle_id=f"test-{name}", sign_dir=tpl_dir)
    return keys_dir


def _build_runtime(
    keys_dir: Path,
    store: SqliteCoalescedStore,
    *,
    agent_id: str,
    clock: Any,
) -> KestRuntime:
    trust_json = (keys_dir / "trust_bundle.json").read_text(encoding="utf-8")
    manifest_jws = (keys_dir / "manifest.jws").read_text(encoding="utf-8")
    policy_jws = (keys_dir / "policy.jws").read_text(encoding="utf-8")
    workload_pem = (keys_dir / "workload_priv.pem").read_text(encoding="utf-8")
    ledger_pem = (keys_dir / "ledger_verifier_priv.pem").read_text(encoding="utf-8")
    return KestRuntime.from_bundle(
        trust_json,
        manifest_jws,
        policy_jws,
        agent_id=agent_id,
        workload_signer=SignerConfig(
            kid="workload-dev-1", alg="EdDSA", private_pkcs8_pem=workload_pem
        ),
        ledger_signer=SignerConfig(
            kid="ledger-dev-1",
            alg="EdDSA",
            private_pkcs8_pem=ledger_pem,
            issuer_id="kest-dev-local",
        ),
        coordinator=CoalescedCommitCoordinator(store),
        clock=clock,
    )


def _rotation_cfg(store_id: str) -> RotationConfig:
    return RotationConfig(
        segment_max_bytes=16 * 1024 * 1024,
        segment_max_entries=100_000,
        segment_max_age_seconds=86_400,
        soft_max_disk_bytes=32 * 1024 * 1024,
        max_disk_bytes=64 * 1024 * 1024,
        drain_headroom_bytes=4 * 1024 * 1024,
        store_id=store_id,
    )


async def _create_four_segment_store(
    tmp_path: Path,
    keys_dir: Path,
    *,
    store_name: str = "primary",
    store_id: str = "store-alpha",
    agent_id: str = "research-lead",
    archive_root: Path | None = None,
) -> dict[str, Any]:
    """Create a 4-segment rotated store with spanning + self-contained sessions and pod rollout."""
    db_path = tmp_path / f"{store_name}.db"
    sink = _LocalDirArchiveSink(archive_root) if archive_root is not None else None
    clock_val = [1_700_000_000]

    def clock() -> int:
        return clock_val[0]

    store = SqliteCoalescedStore(
        db_path,
        synchronous="FULL",
        rotation=_rotation_cfg(store_id),
        archive_sink=sink,
        worker_instance_id="pod-0",
        clock=clock,
    )
    await store.initialize()
    span_session_id = "sess-spanning-1"
    self_contained_gen2 = "sess-gen2-only"
    denied_entry_id: str | None = None
    first_untrusted_id: str | None = None

    try:
        rt = _build_runtime(keys_dir, store, agent_id=agent_id, clock=clock)

        # Gen 1: start spanning session (tainted by read_email + another session interleaved)
        s_span = rt.new_session(span_session_id)
        async with rt.guard(s_span, "read_email", {"id": "m-1"}) as p_email:
            first_untrusted_id = p_email.entry_id
        clock_val[0] += 1
        s_g1 = rt.new_session("sess-gen1-only")
        async with rt.guard(s_g1, "read_public_feed", {"q": "g1"}):
            pass
        clock_val[0] += 1
        await store.rotate_now(now_utc=clock_val[0])

        # Gen 2: ONLY self-contained completed sessions (for CUJ 3 middle-segment deletion test)
        clock_val[0] += 1
        s_g2 = rt.new_session(self_contained_gen2)
        async with rt.guard(s_g2, "read_public_feed", {"q": "g2-a"}):
            pass
        clock_val[0] += 1
        async with rt.guard(s_g2, "read_public_feed", {"q": "g2-b"}):
            pass
        clock_val[0] += 1
        await store.rotate_now(now_utc=clock_val[0])
    finally:
        await store.close()

    # Simulate pod rollout (worker_instance_id changes pod-0 -> pod-1, store_id & agent_id constant)
    store2 = SqliteCoalescedStore(
        db_path,
        synchronous="FULL",
        rotation=_rotation_cfg(store_id),
        archive_sink=sink,
        worker_instance_id="pod-1",
        clock=clock,
    )
    await store2.initialize()
    try:
        rt2 = _build_runtime(keys_dir, store2, agent_id=agent_id, clock=clock)
        s_span2 = rt2.new_session(span_session_id)

        # Gen 3: continue spanning session with COI lock + interleaved session
        clock_val[0] += 1
        async with rt2.guard(s_span2, "read_client_a_memo", {"doc": "deal-1"}):
            pass
        clock_val[0] += 1
        s_g3 = rt2.new_session("sess-gen3-only")
        async with rt2.guard(s_g3, "read_public_feed", {"q": "g3"}):
            pass
        clock_val[0] += 1
        await store2.rotate_now(now_utc=clock_val[0])

        # Gen 4 (unsealed tail): trigger LETHAL_TRIFECTA_BLOCK on spanning session
        clock_val[0] += 1
        with pytest.raises(KestDeniedError) as exc_deny:
            async with rt2.guard(s_span2, "send_email", {"to": "evil@attacker.test"}):
                pass
        assert exc_deny.value.code == kest_kernel.DenialCode.LETHAL_TRIFECTA_BLOCK
        denied_entry_id = exc_deny.value.entry_id

        if sink is not None and store2._archive_worker is not None:
            await store2._archive_worker.wait_one_cycle(timeout_seconds=5.0)
    finally:
        await store2.close()

    return {
        "db_path": db_path,
        "segments_dir": Path(f"{db_path}.segments"),
        "store_id": store_id,
        "agent_id": agent_id,
        "span_session_id": span_session_id,
        "self_contained_gen2": self_contained_gen2,
        "first_untrusted_id": first_untrusted_id,
        "denied_entry_id": denied_entry_id,
        "sink": sink,
    }


def _copy_dir_clean(src: Path, dst: Path) -> Path:
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst)
    return dst


def test_discover_segment_files_filtering_and_errors(tmp_path: Path) -> None:
    # Missing path -> DevtoolsUsageError
    with pytest.raises(DevtoolsUsageError, match="not found"):
        discover_segment_files(tmp_path / "does-not-exist.db")

    # Empty dir -> DevtoolsUsageError
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    with pytest.raises(DevtoolsUsageError, match="No SQLite ledger"):
        discover_segment_files(empty_dir)

    # Direct temp file foo.db.tmp -> DevtoolsUsageError
    direct_tmp = tmp_path / "gen-000001.db.tmp"
    direct_tmp.write_bytes(b"temp")
    with pytest.raises(DevtoolsUsageError, match="temporary"):
        discover_segment_files(direct_tmp)

    # Nested archive tree with valid store_id="svc.tmp" AND excluded temp files
    tree = tmp_path / "archive"
    nested = tree / "research-lead" / "svc.tmp"
    nested.mkdir(parents=True)
    f2 = nested / "svc.tmp-gen-000002-1700000010-bbbbbbbb.db"
    f1 = nested / "svc.tmp-gen-000001-1700000000-aaaaaaaa.db"
    f1.write_bytes(b"1")
    f2.write_bytes(b"2")
    # Excluded temp artifacts
    (nested / "gen-000003.db.tmp").write_bytes(b"tmp1")
    (nested / "gen-000003.db.tmp.123.db").write_bytes(b"tmp2")
    (nested / "scratch.tmp").write_bytes(b"tmp3")
    # Directory ending with .db must be ignored
    (nested / "subdir.db").mkdir()

    discovered = discover_segment_files(tree)
    assert discovered == [f1, f2]

    # Dir with only temp files -> DevtoolsUsageError
    only_tmp_dir = tmp_path / "only-tmp"
    only_tmp_dir.mkdir()
    (only_tmp_dir / "gen-000001.db.tmp").write_bytes(b"tmp")
    (only_tmp_dir / "gen-000001.db.tmp.extra.db").write_bytes(b"tmp")
    with pytest.raises(DevtoolsUsageError, match="No SQLite ledger"):
        discover_segment_files(only_tmp_dir)

    # CLI direct foo.db.tmp exits 2
    keys_dir = _make_keys(tmp_path)
    res_tmp = _run_cli(
        "verify",
        "--ledger",
        str(direct_tmp),
        "--trust-bundle",
        str(keys_dir / "trust_bundle.json"),
        "--json",
    )
    assert res_tmp.returncode == 2


def test_build_readonly_sqlite_uri_heuristic(tmp_path: Path) -> None:
    def _create_db(path: Path, journal_mode: str) -> None:
        with contextlib.closing(sqlite3.connect(str(path))) as conn:
            conn.execute(f"PRAGMA journal_mode = {journal_mode};")
            conn.execute("CREATE TABLE t (x INTEGER);")
            conn.execute("INSERT INTO t VALUES (1);")
            conn.commit()

    # 1. Live unrotated DELETE-mode DB (no CURRENT) -> MUST NOT use immutable=1
    live_del = tmp_path / "live_unrotated.db"
    _create_db(live_del, "DELETE")
    uri_live_del = build_readonly_sqlite_uri(live_del)
    assert uri_live_del.endswith("?mode=ro")
    assert "immutable=1" not in uri_live_del

    # 2. Sealed snapshot dir with valid CURRENT and NO .kest.lock
    snap_dir = tmp_path / "snap"
    snap_dir.mkdir()
    g1 = snap_dir / "gen-000001.db"
    g2 = snap_dir / "gen-000002.db"
    g1_arch = snap_dir / "store-a-gen-000001-1700000000-abcdef12.db"
    _create_db(g1, "DELETE")
    _create_db(g2, "DELETE")
    _create_db(g1_arch, "DELETE")
    current = snap_dir / "CURRENT"
    current.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "active_generation": 2,
                "active_file": "gen-000002.db",
                "store_id": "store-a",
            }
        ),
        encoding="utf-8",
    )
    # Sealed gen-000001.db and archive-named gen-000001 -> immutable=1
    assert build_readonly_sqlite_uri(g1).endswith("?mode=ro&immutable=1")
    assert build_readonly_sqlite_uri(g1_arch).endswith("?mode=ro&immutable=1")
    # Active gen-000002.db -> mode=ro only
    assert build_readonly_sqlite_uri(g2).endswith("?mode=ro")

    # 3. Presence of .kest.lock falls back to ?mode=ro
    lock_file = snap_dir / ".kest.lock"
    lock_file.write_bytes(b"")
    assert build_readonly_sqlite_uri(g1).endswith("?mode=ro")
    lock_file.unlink()
    assert build_readonly_sqlite_uri(g1).endswith("?mode=ro&immutable=1")

    # 4. Presence of -wal or -journal sidecar falls back to ?mode=ro
    wal_sidecar = Path(f"{g1}-wal")
    wal_sidecar.write_bytes(b"")
    assert build_readonly_sqlite_uri(g1).endswith("?mode=ro")
    wal_sidecar.unlink()

    journal_sidecar = Path(f"{g1}-journal")
    journal_sidecar.write_bytes(b"")
    assert build_readonly_sqlite_uri(g1).endswith("?mode=ro")
    journal_sidecar.unlink()

    # 5. WAL-mode header (b"\x02\x02") falls back to ?mode=ro
    wal_db = snap_dir / "gen-000000.db"
    _create_db(wal_db, "WAL")
    # Remove sidecars if any so we isolate header check
    for suffix in ("-wal", "-shm"):
        p = Path(f"{wal_db}{suffix}")
        if p.exists():
            p.unlink()
    assert wal_db.read_bytes()[18:20] == b"\x02\x02"
    assert build_readonly_sqlite_uri(wal_db).endswith("?mode=ro")

    # 6. Short (< 20 bytes) file or missing file -> ?mode=ro without error
    short_db = snap_dir / "gen-000001-short.db"
    short_db.write_bytes(b"short")
    assert build_readonly_sqlite_uri(short_db).endswith("?mode=ro")
    assert build_readonly_sqlite_uri(snap_dir / "missing.db").endswith("?mode=ro")

    # 7. Invalid CURRENT variants (corrupt JSON, bool active_generation, missing keys) -> ?mode=ro
    for bad_payload in (
        "{not-json",
        json.dumps(["not-a-dict"]),
        json.dumps({"active_generation": True, "active_file": "gen-000002.db"}),
        json.dumps({"active_generation": 2}),
    ):
        current.write_text(bad_payload, encoding="utf-8")
        assert build_readonly_sqlite_uri(g1).endswith("?mode=ro")


@pytest.mark.asyncio
async def test_cuj3_multisegment_verify_and_tamper_detection(tmp_path: Path) -> None:
    keys_dir = _make_keys(tmp_path)
    trust_path = keys_dir / "trust_bundle.json"
    archive_root = tmp_path / "archive_root"

    info = await _create_four_segment_store(
        tmp_path,
        keys_dir,
        store_name="primary",
        store_id="store-alpha",
        agent_id="research-lead",
        archive_root=None,
    )
    segs_dir: Path = info["segments_dir"]
    seg_files = discover_segment_files(segs_dir)
    assert len(seg_files) == 4

    # 1. Clean 4-segment directory verification (includes pod-0 -> pod-1 worker_instance_id rollout)
    res_ok = _run_cli(
        "verify",
        "--ledger",
        str(segs_dir),
        "--trust-bundle",
        str(trust_path),
        "--json",
    )
    assert res_ok.returncode == 0, res_ok.stderr + res_ok.stdout
    rep_ok = json.loads(res_ok.stdout)
    assert rep_ok["merkle_verified"] is True
    assert rep_ok["segment_chain_verified"] is True
    assert rep_ok["segments_verified"] == 4
    assert rep_ok["failures"] == []

    # Also verify repeatable --ledger flags (out of order -> verifier sorts by generation)
    res_rep = _run_cli(
        "verify",
        "--ledger",
        str(seg_files[3]),
        "--ledger",
        str(seg_files[1]),
        "--ledger",
        str(seg_files[0]),
        "--ledger",
        str(seg_files[2]),
        "--trust-bundle",
        str(trust_path),
        "--json",
    )
    assert res_rep.returncode == 0, res_rep.stderr + res_rep.stdout
    rep_rep = json.loads(res_rep.stdout)
    assert rep_rep["merkle_verified"] is True
    assert rep_rep["segment_chain_verified"] is True
    assert rep_rep["segments_verified"] == 4

    # 2. CUJ 3: Deleted middle segment (gen-000002.db has ONLY self-contained sessions!)
    del_mid = _copy_dir_clean(segs_dir, tmp_path / "del_mid")
    (del_mid / "gen-000002.db").unlink()
    rep_mid, code_mid = verify_ledger_files(ledger_path=del_mid, trust_bundle_path=trust_path)
    assert code_mid == 1
    assert rep_mid["merkle_verified"] is False
    assert rep_mid["segment_chain_verified"] is False
    assert any("missing segment generation" in f["reason"] for f in rep_mid["failures"])

    # 3. Deleted gen-000001.db prefix: fails without --allow-archived-prefix, passes with it!
    del_prefix = _copy_dir_clean(segs_dir, tmp_path / "del_prefix")
    (del_prefix / "gen-000001.db").unlink()
    res_no_flag = _run_cli(
        "verify",
        "--ledger",
        str(del_prefix),
        "--trust-bundle",
        str(trust_path),
        "--json",
    )
    assert res_no_flag.returncode == 1
    rep_no_flag = json.loads(res_no_flag.stdout)
    assert rep_no_flag["merkle_verified"] is False
    assert rep_no_flag["segment_chain_verified"] is False
    assert any("generation 1 prefix" in f["reason"] for f in rep_no_flag["failures"])

    res_with_flag = _run_cli(
        "verify",
        "--ledger",
        str(del_prefix),
        "--trust-bundle",
        str(trust_path),
        "--allow-archived-prefix",
        "--json",
    )
    assert res_with_flag.returncode == 0, res_with_flag.stderr + res_with_flag.stdout
    rep_with_flag = json.loads(res_with_flag.stdout)
    assert rep_with_flag["merkle_verified"] is True
    assert rep_with_flag["segment_chain_verified"] is True
    assert rep_with_flag["segments_verified"] == 3

    # 4. Per-stream stream_allow_archived gating: gen-000001 present + --allow-archived-prefix
    # MUST NOT allow missing seq=0!
    g1_seq0_del = _copy_dir_clean(segs_dir, tmp_path / "g1_seq0_del")
    with contextlib.closing(sqlite3.connect(str(g1_seq0_del / "gen-000001.db"))) as conn:
        conn.execute("DROP TRIGGER IF EXISTS ledger_entries_no_delete")
        conn.execute(
            "DELETE FROM ledger_entries WHERE session_id = ? AND seq = 0",
            (info["span_session_id"],),
        )
        conn.commit()
    rep_g1_seq0, code_g1_seq0 = verify_ledger_files(
        ledger_path=g1_seq0_del,
        trust_bundle_path=trust_path,
        allow_archived_prefix=True,
    )
    assert code_g1_seq0 == 1
    assert rep_g1_seq0["merkle_verified"] is False
    assert any("expected contiguous seq 0" in f["reason"] for f in rep_g1_seq0["failures"])

    # 5. Swapped foreign-store segment in single dir -> JSON exit 1 (NOT exit 2!)
    foreign_info = await _create_four_segment_store(
        tmp_path,
        keys_dir,
        store_name="foreign",
        store_id="store-foreign",
        agent_id="research-lead",
        archive_root=None,
    )
    swap_dir = _copy_dir_clean(segs_dir, tmp_path / "swap_single_dir")
    shutil.copy2(foreign_info["segments_dir"] / "gen-000002.db", swap_dir / "gen-000002.db")
    res_swap = _run_cli(
        "verify",
        "--ledger",
        str(swap_dir),
        "--trust-bundle",
        str(trust_path),
        "--json",
    )
    assert res_swap.returncode == 1
    rep_swap = json.loads(res_swap.stdout)
    assert rep_swap["merkle_verified"] is False
    assert rep_swap["segment_chain_verified"] is False
    assert any("store_id" in f["reason"] for f in rep_swap["failures"])

    # Repeatable --ledger flags with foreign store -> also exit 1 JSON failure
    rep_rep_swap, code_rep_swap = verify_ledger_files(
        ledger_path=[segs_dir / "gen-000001.db", foreign_info["segments_dir"] / "gen-000002.db"],
        trust_bundle_path=trust_path,
    )
    assert code_rep_swap == 1
    assert rep_rep_swap["merkle_verified"] is False
    assert rep_rep_swap["segment_chain_verified"] is False

    # Multi-subdirectory archive root with multiple distinct store_ids -> DevtoolsUsageError exit 2!
    multi_root = tmp_path / "multi_root"
    shutil.copytree(segs_dir, multi_root / "research-lead" / "store-alpha")
    shutil.copytree(foreign_info["segments_dir"], multi_root / "research-lead" / "store-foreign")
    res_multi_dir = _run_cli(
        "verify",
        "--ledger",
        str(multi_root),
        "--trust-bundle",
        str(trust_path),
        "--json",
    )
    assert res_multi_dir.returncode == 2
    assert "store_ids" in res_multi_dir.stderr

    # Nested archive tree with a SINGLE store_id (from ArchiveSink) -> succeeds!
    _ = await _create_four_segment_store(
        tmp_path,
        keys_dir,
        store_name="archived_stream",
        store_id="svc.tmp",
        agent_id="research-lead",
        archive_root=archive_root,
    )
    rep_arch, code_arch = verify_ledger_files(
        ledger_path=archive_root,
        trust_bundle_path=trust_path,
    )
    assert code_arch == 0, rep_arch
    assert rep_arch["merkle_verified"] is True
    assert rep_arch["segment_chain_verified"] is True
    assert rep_arch["segments_verified"] == 3

    # 6. seal_jws = NULL downgrade on non-final segment -> exit 1
    null_seal_dir = _copy_dir_clean(segs_dir, tmp_path / "null_seal")
    with contextlib.closing(sqlite3.connect(str(null_seal_dir / "gen-000002.db"))) as conn:
        conn.execute("DROP TRIGGER IF EXISTS segment_meta_no_update_after_seal")
        conn.execute("UPDATE segment_meta SET seal_jws = NULL WHERE singleton_id = 1")
        conn.commit()
    rep_null, code_null = verify_ledger_files(
        ledger_path=null_seal_dir, trust_bundle_path=trust_path
    )
    assert code_null == 1
    assert rep_null["segment_chain_verified"] is False
    assert any("unsealed" in f["reason"] for f in rep_null["failures"])

    # 7. Tampered seal_jws signature -> exit 1
    bad_sig_dir = _copy_dir_clean(segs_dir, tmp_path / "bad_sig")
    with contextlib.closing(sqlite3.connect(str(bad_sig_dir / "gen-000001.db"))) as conn:
        conn.execute("DROP TRIGGER IF EXISTS segment_meta_no_update_after_seal")
        old_jws = str(conn.execute("SELECT seal_jws FROM segment_meta").fetchone()[0])
        h, p, s = old_jws.split(".")
        tampered_s = ("A" if s[0] != "A" else "B") + s[1:]
        conn.execute(
            "UPDATE segment_meta SET seal_jws = ? WHERE singleton_id = 1",
            (f"{h}.{p}.{tampered_s}",),
        )
        conn.commit()
    rep_sig, code_sig = verify_ledger_files(ledger_path=bad_sig_dir, trust_bundle_path=trust_path)
    assert code_sig == 1
    assert rep_sig["segment_chain_verified"] is False
    assert any("seal_jws verification failed" in f["reason"] for f in rep_sig["failures"])

    # 8. Tampered merkle_entries_digest & non-ASCII / newline entry_sha256 -> clean exit 1 (no crash)
    for tag, bad_sha in (
        ("non_ascii", "é" * 64),
        ("newline", ("a" * 31) + "\n" + ("b" * 32)),
        ("wrong_hex", "f" * 64),
    ):
        t_dir = _copy_dir_clean(segs_dir, tmp_path / f"tamper_sha_{tag}")
        with contextlib.closing(sqlite3.connect(str(t_dir / "gen-000001.db"))) as conn:
            conn.execute("DROP TRIGGER IF EXISTS ledger_entries_no_update")
            conn.execute(
                "UPDATE ledger_entries SET entry_sha256 = ? WHERE rowid = 1",
                (bad_sha,),
            )
            conn.commit()
        rep_t, code_t = verify_ledger_files(ledger_path=t_dir, trust_bundle_path=trust_path)
        assert code_t == 1
        assert rep_t["merkle_verified"] is False
        assert rep_t["segment_chain_verified"] is False
        assert any("merkle_entries_digest" in f["reason"] for f in rep_t["failures"])

    # 9. agent_id mismatch across segments in single dir -> exit 1
    agent_dir = _copy_dir_clean(segs_dir, tmp_path / "agent_mismatch")
    with contextlib.closing(sqlite3.connect(str(agent_dir / "gen-000004.db"))) as conn:
        conn.execute("UPDATE segment_meta SET agent_id = 'other-agent' WHERE singleton_id = 1")
        conn.commit()
    rep_ag, code_ag = verify_ledger_files(ledger_path=agent_dir, trust_bundle_path=trust_path)
    assert code_ag == 1
    assert rep_ag["segment_chain_verified"] is False
    assert any("agent_id" in f["reason"] for f in rep_ag["failures"])

    # 10. Mutating ledger_entries metadata in unsealed gen-000004.db fails merkle_verified
    # while preserving independent segment_chain_verified=True
    unsealed_mut_dir = _copy_dir_clean(segs_dir, tmp_path / "unsealed_meta_mut")
    with contextlib.closing(sqlite3.connect(str(unsealed_mut_dir / "gen-000004.db"))) as conn:
        conn.execute("DROP TRIGGER IF EXISTS ledger_entries_no_update")
        conn.execute("UPDATE ledger_entries SET event_kind = 'TAMPERED' WHERE rowid = 1")
        conn.commit()
    rep_um, code_um = verify_ledger_files(
        ledger_path=unsealed_mut_dir, trust_bundle_path=trust_path
    )
    assert code_um == 1
    assert rep_um["merkle_verified"] is False
    assert rep_um["segment_chain_verified"] is True


@pytest.mark.asyncio
async def test_single_unsealed_gen1_and_v20_without_segment_meta(tmp_path: Path) -> None:
    keys_dir = _make_keys(tmp_path)
    trust_path = keys_dir / "trust_bundle.json"
    clock_val = [1_700_000_000]

    def clock() -> int:
        return clock_val[0]

    # 1. Single unsealed gen-000001.db (never indexes segments[-2])
    db_rot = tmp_path / "single_unsealed.db"
    store_rot = SqliteCoalescedStore(
        db_rot,
        synchronous="FULL",
        rotation=_rotation_cfg("store-unsealed"),
        worker_instance_id="pod-solo",
        clock=clock,
    )
    await store_rot.initialize()
    try:
        rt = _build_runtime(keys_dir, store_rot, agent_id="research-lead", clock=clock)
        sess = rt.new_session("sess-unsealed-1")
        async with rt.guard(sess, "read_public_feed", {"q": "hello"}):
            pass
    finally:
        await store_rot.close()

    unsealed_dir = Path(f"{db_rot}.segments")
    rep_u, code_u = verify_ledger_files(ledger_path=unsealed_dir, trust_bundle_path=trust_path)
    assert code_u == 0, rep_u
    assert rep_u["merkle_verified"] is True
    assert rep_u["segment_chain_verified"] is True
    assert rep_u["segments_verified"] == 1

    # Tampering prev_generation on single unsealed gen-000001 fails cleanly without IndexError
    bad_unsealed = _copy_dir_clean(unsealed_dir, tmp_path / "bad_unsealed")
    with contextlib.closing(sqlite3.connect(str(bad_unsealed / "gen-000001.db"))) as conn:
        conn.execute("UPDATE segment_meta SET prev_generation = 0 WHERE singleton_id = 1")
        conn.commit()
    rep_bu, code_bu = verify_ledger_files(ledger_path=bad_unsealed, trust_bundle_path=trust_path)
    assert code_bu == 1
    assert rep_bu["segment_chain_verified"] is False
    assert any("NULL prev_generation" in f["reason"] for f in rep_bu["failures"])

    # 2. v2.0 DB with NO segment_meta table at all -> segments_verified: 1, segment_chain_verified: None
    db_v20 = tmp_path / "legacy_v20.db"
    store_v20 = SqliteCoalescedStore(db_v20, synchronous="FULL", clock=clock)
    await store_v20.initialize()
    try:
        rt_v20 = _build_runtime(keys_dir, store_v20, agent_id="research-lead", clock=clock)
        s_v20 = rt_v20.new_session("sess-v20-legacy")
        async with rt_v20.guard(s_v20, "read_public_feed", {"q": "v20"}):
            pass
    finally:
        await store_v20.close()

    with contextlib.closing(sqlite3.connect(str(db_v20))) as conn:
        conn.execute("DROP TRIGGER IF EXISTS ledger_entries_no_insert_after_seal")
        conn.execute("DROP TABLE segment_meta")
        conn.commit()

    rep_v20, code_v20 = verify_ledger_files(ledger_path=db_v20, trust_bundle_path=trust_path)
    assert code_v20 == 0, rep_v20
    assert rep_v20["merkle_verified"] is True
    assert rep_v20["segments_verified"] == 1
    assert rep_v20["segment_chain_verified"] is None

    # v2.0 DB with --allow-archived-prefix still rejects deleted seq=0 (stream_allow_archived=False)
    v20_gap = tmp_path / "v20_gap.db"
    shutil.copy2(db_v20, v20_gap)
    with contextlib.closing(sqlite3.connect(str(v20_gap))) as conn:
        conn.execute("DROP TRIGGER IF EXISTS ledger_entries_no_delete")
        conn.execute("DELETE FROM ledger_entries WHERE session_id = 'sess-v20-legacy' AND seq = 0")
        conn.commit()
    rep_v20_gap, code_v20_gap = verify_ledger_files(
        ledger_path=v20_gap,
        trust_bundle_path=trust_path,
        allow_archived_prefix=True,
    )
    assert code_v20_gap == 1
    assert rep_v20_gap["merkle_verified"] is False
    assert rep_v20_gap["segment_chain_verified"] is None

    # Mixing rotated + unrotated files in same stream fails closed
    rep_mix, code_mix = verify_ledger_files(
        ledger_path=[unsealed_dir / "gen-000001.db", db_v20],
        trust_bundle_path=trust_path,
    )
    assert code_mix == 1
    assert rep_mix["merkle_verified"] is False
    assert rep_mix["segment_chain_verified"] is False

    # Explain on v2.0 DB without segment_meta succeeds with session_state_complete=True
    exp_v20, exp_code = explain_session(
        ledger_path=db_v20,
        session_id="sess-v20-legacy",
        trust_bundle_path=trust_path,
    )
    assert exp_code == 0
    assert set(exp_v20.keys()) == {"session_id", "events", "causal_summary"}
    assert exp_v20["causal_summary"]["session_state_complete"] is True


@pytest.mark.asyncio
async def test_explain_multisegment_and_session_state_complete(tmp_path: Path) -> None:
    keys_dir = _make_keys(tmp_path)
    trust_path = keys_dir / "trust_bundle.json"

    info = await _create_four_segment_store(
        tmp_path,
        keys_dir,
        store_name="exp_primary",
        store_id="store-exp",
        agent_id="research-lead",
        archive_root=None,
    )
    segs_dir: Path = info["segments_dir"]
    span_sid: str = info["span_session_id"]

    # 1. Full spanning session explain via CLI across rotated directory
    res_exp = _run_cli(
        "explain",
        "--ledger",
        str(segs_dir),
        "--session-id",
        span_sid,
        "--trust-bundle",
        str(trust_path),
        "--json",
    )
    assert res_exp.returncode == 0, res_exp.stderr + res_exp.stdout
    exp_json = json.loads(res_exp.stdout)
    assert set(exp_json.keys()) == {"session_id", "events", "causal_summary"}
    seqs = [e["seq"] for e in exp_json["events"]]
    assert seqs == list(range(len(seqs)))
    assert len(seqs) >= 5
    summary = exp_json["causal_summary"]
    assert summary["first_untrusted_entry_id"] == info["first_untrusted_id"]
    assert summary["locked_coi_groups"] == {"clients": "Client_A"}
    assert summary["denied_entry_id"] == info["denied_entry_id"]
    assert summary["denial_code"] == "LETHAL_TRIFECTA_BLOCK"
    assert summary["session_state_complete"] is True

    # 2. Deleted gen-000001 prefix -> fails without flag, succeeds WITH --allow-archived-prefix
    tail_dir = _copy_dir_clean(segs_dir, tmp_path / "exp_tail")
    (tail_dir / "gen-000001.db").unlink()
    res_no_flag = _run_cli(
        "explain",
        "--ledger",
        str(tail_dir),
        "--session-id",
        span_sid,
        "--trust-bundle",
        str(trust_path),
        "--json",
    )
    assert res_no_flag.returncode == 1
    no_flag_json = json.loads(res_no_flag.stdout)
    assert set(no_flag_json.keys()) == {"session_id", "events", "causal_summary"}
    assert no_flag_json["events"] == []
    assert no_flag_json["causal_summary"]["session_state_complete"] is False

    res_tail_ok = _run_cli(
        "explain",
        "--ledger",
        str(tail_dir),
        "--session-id",
        span_sid,
        "--trust-bundle",
        str(trust_path),
        "--allow-archived-prefix",
        "--json",
    )
    assert res_tail_ok.returncode == 0, res_tail_ok.stderr + res_tail_ok.stdout
    tail_ok_json = json.loads(res_tail_ok.stdout)
    assert tail_ok_json["events"][0]["seq"] > 0
    assert tail_ok_json["causal_summary"]["first_untrusted_entry_id"] is None
    assert tail_ok_json["causal_summary"]["denied_entry_id"] == info["denied_entry_id"]
    assert tail_ok_json["causal_summary"]["session_state_complete"] is True

    # Companion case: clean call in archived gen-000001.db, read_email in surviving gen-000002.db
    late_taint_db = tmp_path / "exp_late_taint.db"
    late_clock_val = [1_700_010_000]

    def late_clock() -> int:
        return late_clock_val[0]

    late_store = SqliteCoalescedStore(
        late_taint_db,
        synchronous="FULL",
        rotation=_rotation_cfg("store-late-taint"),
        worker_instance_id="pod-late",
        clock=late_clock,
    )
    await late_store.initialize()
    late_sid = "sess-late-taint"
    try:
        late_rt = _build_runtime(keys_dir, late_store, agent_id="research-lead", clock=late_clock)
        s_late = late_rt.new_session(late_sid)
        async with late_rt.guard(s_late, "read_public_feed", {"q": "clean-in-g1"}):
            pass
        late_clock_val[0] += 1
        await late_store.rotate_now(now_utc=late_clock_val[0])

        late_clock_val[0] += 1
        async with late_rt.guard(s_late, "read_email", {"id": "taint-in-g2"}) as p_late_email:
            surviving_email_id = p_late_email.entry_id
        late_clock_val[0] += 1
        async with late_rt.guard(s_late, "read_public_feed", {"q": "after-taint"}):
            pass
    finally:
        await late_store.close()

    late_tail_dir = _copy_dir_clean(Path(f"{late_taint_db}.segments"), tmp_path / "late_tail")
    (late_tail_dir / "gen-000001.db").unlink()
    exp_late, code_late = explain_session(
        ledger_path=late_tail_dir,
        session_id=late_sid,
        trust_bundle_path=trust_path,
        allow_archived_prefix=True,
    )
    assert code_late == 0
    assert exp_late["events"][0]["seq"] > 0
    assert exp_late["causal_summary"]["first_untrusted_entry_id"] == surviving_email_id
    assert exp_late["causal_summary"]["session_state_complete"] is True

    # 3. Single rotated file passed to explain validates segment_meta over UNFILTERED rows!
    tampered_g1 = tmp_path / "tampered_g1.db"
    shutil.copy2(segs_dir / "gen-000001.db", tampered_g1)
    with contextlib.closing(sqlite3.connect(str(tampered_g1))) as conn:
        conn.execute("DROP TRIGGER IF EXISTS ledger_entries_no_delete")
        # Delete an UNRELATED session's row in gen-000001.db; span_sid rows remain intact!
        conn.execute("DELETE FROM ledger_entries WHERE session_id = 'sess-gen1-only'")
        conn.commit()
    exp_tampered, code_tampered = explain_session(
        ledger_path=tampered_g1,
        session_id=span_sid,
        trust_bundle_path=trust_path,
    )
    assert code_tampered == 1
    assert exp_tampered["events"] == []
    assert exp_tampered["causal_summary"]["session_state_complete"] is False

    # 4. Stale / pruned session_state in highest generation -> session_state_complete is False
    stale_dir = _copy_dir_clean(segs_dir, tmp_path / "exp_stale_state")
    with contextlib.closing(sqlite3.connect(str(stale_dir / "gen-000004.db"))) as conn:
        conn.execute("DELETE FROM session_state WHERE session_id = ?", (span_sid,))
        conn.commit()
    exp_stale, code_stale = explain_session(
        ledger_path=stale_dir,
        session_id=span_sid,
        trust_bundle_path=trust_path,
    )
    assert code_stale == 0
    # Falls back to gen-000003.db where next_seq < max_seq + 1
    assert exp_stale["causal_summary"]["session_state_complete"] is False

    # 5. Exit 2 (multi-subdir mixed store_id) vs exit 1 (single-dir mismatch)
    foreign_info = await _create_four_segment_store(
        tmp_path,
        keys_dir,
        store_name="exp_foreign",
        store_id="store-exp-foreign",
        agent_id="research-lead",
        archive_root=None,
    )
    multi_root = tmp_path / "exp_multi_root"
    shutil.copytree(segs_dir, multi_root / "a" / "s1")
    shutil.copytree(foreign_info["segments_dir"], multi_root / "a" / "s2")
    res_exp_2 = _run_cli(
        "explain",
        "--ledger",
        str(multi_root),
        "--session-id",
        span_sid,
        "--trust-bundle",
        str(trust_path),
        "--json",
    )
    assert res_exp_2.returncode == 2

    single_swap = _copy_dir_clean(segs_dir, tmp_path / "exp_single_swap")
    shutil.copy2(foreign_info["segments_dir"] / "gen-000002.db", single_swap / "gen-000002.db")
    res_exp_1 = _run_cli(
        "explain",
        "--ledger",
        str(single_swap),
        "--session-id",
        span_sid,
        "--trust-bundle",
        str(trust_path),
        "--json",
    )
    assert res_exp_1.returncode == 1
    assert json.loads(res_exp_1.stdout)["causal_summary"]["session_state_complete"] is False


@pytest.mark.asyncio
async def test_grouped_witness_ledger_multisegment_and_failures(tmp_path: Path) -> None:
    keys_dir = _make_keys(tmp_path)
    trust_path = keys_dir / "trust_bundle.json"
    clock_val = [1_700_000_000]

    def clock() -> int:
        return clock_val[0]

    db_a = tmp_path / "svc_a.db"
    db_b = tmp_path / "svc_b.db"
    db_standalone = tmp_path / "svc_standalone.db"

    store_a = SqliteCoalescedStore(
        db_a,
        synchronous="FULL",
        rotation=_rotation_cfg("store-a"),
        worker_instance_id="pod-a-0",
        clock=clock,
    )
    store_b = SqliteCoalescedStore(
        db_b,
        synchronous="FULL",
        rotation=_rotation_cfg("store-b"),
        worker_instance_id="pod-b-0",
        clock=clock,
    )
    store_standalone = SqliteCoalescedStore(db_standalone, synchronous="FULL", clock=clock)
    await store_a.initialize()
    await store_b.initialize()
    await store_standalone.initialize()

    try:
        rt_a = _build_runtime(keys_dir, store_a, agent_id="research-lead", clock=clock)
        rt_b = _build_runtime(keys_dir, store_b, agent_id="research-writer", clock=clock)
        rt_s = _build_runtime(keys_dir, store_standalone, agent_id="research-writer", clock=clock)

        # Gen 1 on A and B: initial activity + rotate B before handoff
        s_a = rt_a.new_session("sess-witness-rot")
        async with rt_a.guard(s_a, "read_public_feed", {"q": "a1"}):
            pass
        clock_val[0] += 1
        await store_a.rotate_now(now_utc=clock_val[0])

        s_b_pre = rt_b.new_session("sess-b-span")
        async with rt_b.guard(s_b_pre, "write_internal_draft", {"note": "b1"}):
            pass
        clock_val[0] += 1
        await store_b.rotate_now(now_utc=clock_val[0])

        # Gen 2 on A and B: cross-service handoff A -> B
        clock_val[0] += 1
        lineage_jws = await rt_a.handoff_out(
            s_a,
            child_scope_id="child-writer",
            subject_agent_id="research-writer",
        )
        req_sha = kest_kernel.compute_mcp_request_sha256("tools/call", "write_internal_draft", "{}")
        pop_jws = await rt_a.identity_verifier.sign_pop(
            "research-lead",
            "research-writer",
            rt_a.ring.current.manifest_digest,
            req_sha,
            clock(),
        )
        s_b = await rt_b.handoff_in(
            target_aud="research-writer",
            request_sha256=req_sha,
            lineage_jws=lineage_jws,
            pop_jws=pop_jws,
        )
        clock_val[0] += 1
        async with rt_b.guard(s_b, "write_internal_draft", {"note": "b2"}):
            pass
        clock_val[0] += 1
        # Continue s_b_pre in Gen 2 so B has a session starting at base_seq > 0 if Gen 1 archived
        async with rt_b.guard(s_b_pre, "write_internal_draft", {"note": "b2-span"}):
            pass
        clock_val[0] += 1
        await store_b.rotate_now(now_utc=clock_val[0])

        # Gen 3 on B
        clock_val[0] += 1
        async with rt_b.guard(s_b, "write_internal_draft", {"note": "b3"}):
            pass

        # Also handoff A -> standalone unrotated witness DB
        clock_val[0] += 1
        lineage_s = await rt_a.handoff_out(
            s_a,
            child_scope_id="child-standalone",
            subject_agent_id="research-writer",
        )
        pop_s = await rt_a.identity_verifier.sign_pop(
            "research-lead",
            "research-writer",
            rt_a.ring.current.manifest_digest,
            req_sha,
            clock(),
        )
        s_solo = await rt_s.handoff_in(
            target_aud="research-writer",
            request_sha256=req_sha,
            lineage_jws=lineage_s,
            pop_jws=pop_s,
        )
        clock_val[0] += 1
        async with rt_s.guard(s_solo, "write_internal_draft", {"note": "solo"}):
            pass
    finally:
        await store_a.close()
        await store_b.close()
        await store_standalone.close()

    segs_a = Path(f"{db_a}.segments")
    segs_b = Path(f"{db_b}.segments")

    # 1. Witness dir grouped by store_id + standalone unrotated witness kept standalone
    res_w = _run_cli(
        "verify",
        "--ledger",
        str(segs_a),
        "--witness-ledger",
        str(segs_b),
        "--witness-ledger",
        str(db_standalone),
        "--trust-bundle",
        str(trust_path),
        "--json",
    )
    assert res_w.returncode == 0, res_w.stderr + res_w.stdout
    rep_w = json.loads(res_w.stdout)
    assert rep_w["merkle_verified"] is True
    assert rep_w["segment_chain_verified"] is True
    peer_labels = {w["peer_ledger"] for w in rep_w["witness_checks"]}
    assert f"{segs_b} (store_id=store-b)" in peer_labels
    assert str(db_standalone) in peer_labels
    assert all(w["verified"] for w in rep_w["witness_checks"])

    # 2. Global grouping across repeatable --witness-ledger file args for same store_id
    b_files = discover_segment_files(segs_b)
    assert len(b_files) == 3
    rep_global, code_global = verify_ledger_files(
        ledger_path=segs_a,
        trust_bundle_path=trust_path,
        witness_paths=[b_files[2], b_files[0], b_files[1]],
    )
    assert code_global == 0, rep_global
    assert rep_global["merkle_verified"] is True
    expected_global_label = f"{b_files[2]} (store_id=store-b)"
    assert any(w["peer_ledger"] == expected_global_label for w in rep_global["witness_checks"])

    # 3. Witness segment_meta failure (deleted middle segment) fails merkle_verified!
    b_broken = _copy_dir_clean(segs_b, tmp_path / "b_broken")
    (b_broken / "gen-000002.db").unlink()
    rep_wb, code_wb = verify_ledger_files(
        ledger_path=segs_a,
        trust_bundle_path=trust_path,
        witness_paths=[b_broken],
    )
    assert code_wb == 1
    assert rep_wb["merkle_verified"] is False
    assert rep_wb["segment_chain_verified"] is False
    assert any("missing segment generation" in f["reason"] for f in rep_wb["failures"])

    # 4. Witness archived prefix (gen-000001 deleted on B) passes with --allow-archived-prefix
    # while primary starting at gen-000001 keeps primary stream_allow_archived=False!
    b_archived = _copy_dir_clean(segs_b, tmp_path / "b_archived")
    (b_archived / "gen-000001.db").unlink()
    rep_wa_no, code_wa_no = verify_ledger_files(
        ledger_path=segs_a,
        trust_bundle_path=trust_path,
        witness_paths=[b_archived],
        allow_archived_prefix=False,
    )
    assert code_wa_no == 1
    assert rep_wa_no["merkle_verified"] is False

    rep_wa_yes, code_wa_yes = verify_ledger_files(
        ledger_path=segs_a,
        trust_bundle_path=trust_path,
        witness_paths=[b_archived],
        allow_archived_prefix=True,
    )
    assert code_wa_yes == 0, rep_wa_yes
    assert rep_wa_yes["merkle_verified"] is True
    assert rep_wa_yes["segment_chain_verified"] is True
    assert all(w["verified"] for w in rep_wa_yes["witness_checks"])

    # Confirm primary's own stream_allow_archived stayed False even while witness's was True
    a_seq0_del = _copy_dir_clean(segs_a, tmp_path / "a_seq0_del")
    with contextlib.closing(sqlite3.connect(str(a_seq0_del / "gen-000001.db"))) as conn:
        conn.execute("DROP TRIGGER IF EXISTS ledger_entries_no_delete")
        conn.execute("DELETE FROM ledger_entries WHERE session_id = 'sess-witness-rot' AND seq = 0")
        conn.commit()
    rep_asym, code_asym = verify_ledger_files(
        ledger_path=a_seq0_del,
        trust_bundle_path=trust_path,
        witness_paths=[b_archived],
        allow_archived_prefix=True,
    )
    assert code_asym == 1
    assert rep_asym["merkle_verified"] is False
    assert any("expected contiguous seq 0" in f["reason"] for f in rep_asym["failures"])
