from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import sqlite3
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import kest_kernel
from kest_runtime.errors import parse_kernel_value_error

from kest_devtools.keygen import DevtoolsUsageError


def decode_jws_claims_unverified(jws_compact: str) -> dict[str, Any] | None:
    parts = jws_compact.split(".")
    if len(parts) != 3:
        return None
    pad = "=" * ((4 - len(parts[1]) % 4) % 4)
    try:
        raw = base64.urlsafe_b64decode((parts[1] + pad).encode("ascii"))
        loaded = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    return loaded if isinstance(loaded, dict) else None


def read_text_file(path: Path, label: str) -> str:
    if not path.is_file():
        raise DevtoolsUsageError(f"Missing {label}: {path}")
    try:
        return path.read_text(encoding="utf-8")
    except OSError as exc:
        raise DevtoolsUsageError(f"Failed reading {label} at {path}: {exc}") from exc


def validate_trust_bundle_file(path: Path) -> str:
    raw = read_text_file(path, "trust bundle")
    try:
        loaded = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise DevtoolsUsageError(f"Invalid trust bundle JSON at {path}: {exc}") from exc
    if not isinstance(loaded, dict):
        raise DevtoolsUsageError(f"Trust bundle at {path} must be a JSON object")
    try:
        kest_kernel.verify_ledger_chain(raw, [], [])
    except ValueError as exc:
        raise DevtoolsUsageError(f"Invalid TrustBundle schema at {path}: {exc}") from exc
    return raw


def read_ledger_rows_readonly(
    db_path: Path,
    *,
    session_id: str | None = None,
) -> list[dict[str, Any]]:
    if not db_path.is_file():
        raise DevtoolsUsageError(f"Ledger SQLite file not found: {db_path}")
    uri = f"{db_path.resolve().as_uri()}?mode=ro"
    try:
        with contextlib.closing(sqlite3.connect(uri, uri=True)) as conn:
            sql = (
                "SELECT entry_id, session_id, seq, parent_hashes_json, event_kind, "
                "denial_code, entry_sha256, jws_compact, created_at_utc "
                "FROM ledger_entries "
            )
            params: tuple[Any, ...] = ()
            if session_id is not None:
                sql += "WHERE session_id = ? "
                params = (session_id,)
            sql += "ORDER BY session_id ASC, seq ASC"
            raw_rows = conn.execute(sql, params).fetchall()
    except sqlite3.Error as exc:
        raise DevtoolsUsageError(f"Failed reading SQLite ledger {db_path}: {exc}") from exc

    parsed_rows: list[dict[str, Any]] = []
    try:
        for r in raw_rows:
            if not isinstance(r[2], int) or isinstance(r[2], bool):
                raise DevtoolsUsageError(
                    f"Corrupt non-integer 'seq' in SQLite ledger {db_path}: {r[2]!r}"
                )
            if not isinstance(r[8], int) or isinstance(r[8], bool):
                raise DevtoolsUsageError(
                    f"Corrupt non-integer 'created_at_utc' in SQLite ledger {db_path}: {r[8]!r}"
                )
            parsed_rows.append(
                {
                    "entry_id": r[0],
                    "session_id": r[1],
                    "seq": int(r[2]),
                    "parent_hashes_json": r[3],
                    "event_kind": r[4],
                    "denial_code": r[5],
                    "entry_sha256": r[6],
                    "jws_compact": r[7],
                    "created_at_utc": int(r[8]),
                }
            )
    except (ValueError, TypeError) as exc:
        raise DevtoolsUsageError(f"Corrupt SQLite ledger row types in {db_path}: {exc}") from exc

    return parsed_rows


def check_row_column_consistency(
    rows: list[dict[str, Any]],
    *,
    ledger_label: str | None = None,
) -> tuple[list[dict[str, Any]], list[tuple[str, str, str, dict[str, Any]] | None]]:
    """Verify SQLite ledger_entries metadata columns match each row's JWS payload."""
    failures: list[dict[str, Any]] = []
    # Parallel per-row metadata: None means column check failed / unusable row
    verified_rows: list[tuple[str, str, str, dict[str, Any]] | None] = [None] * len(rows)
    seen_keys: set[tuple[str, str]] = set()
    prefix = f"{ledger_label}: " if ledger_label else ""

    for idx, row in enumerate(rows):
        jws = str(row["jws_compact"])
        computed_sha = hashlib.sha256(jws.encode("utf-8")).hexdigest()
        row_sid = str(row["session_id"])
        row_eid = str(row["entry_id"])
        row_seq = int(row["seq"])

        if str(row["entry_sha256"]) != computed_sha:
            failures.append(
                {
                    "session_id": row_sid,
                    "entry_id": row_eid,
                    "seq": row_seq,
                    "reason": f"{prefix}SQLite entry_sha256 column does not match SHA-256(jws_compact)",
                }
            )
            continue

        claims = decode_jws_claims_unverified(jws)
        if claims is None:
            continue

        try:
            col_parents = json.loads(str(row["parent_hashes_json"]))
        except (ValueError, TypeError):
            col_parents = None

        mismatches: list[str] = []
        if claims.get("entry_id") != row_eid:
            mismatches.append("entry_id")
        if claims.get("session_id") != row_sid:
            mismatches.append("session_id")
        if claims.get("seq") != row_seq:
            mismatches.append("seq")
        if claims.get("event_kind") != row["event_kind"]:
            mismatches.append("event_kind")
        if claims.get("denial_code") != row["denial_code"]:
            mismatches.append("denial_code")
        if claims.get("created_at_utc") != row["created_at_utc"]:
            mismatches.append("created_at_utc")
        if claims.get("parent_hashes") != col_parents:
            mismatches.append("parent_hashes_json")

        if mismatches:
            failures.append(
                {
                    "session_id": row_sid,
                    "entry_id": row_eid,
                    "seq": row_seq,
                    "reason": (
                        f"{prefix}SQLite metadata column mismatch ({', '.join(mismatches)}) "
                        "vs signed JWS"
                    ),
                }
            )
            continue

        key = (row_sid, row_eid)
        if key in seen_keys:
            failures.append(
                {
                    "session_id": row_sid,
                    "entry_id": row_eid,
                    "seq": row_seq,
                    "reason": f"{prefix}duplicate (session_id, entry_id) record",
                }
            )
            continue
        seen_keys.add(key)
        verified_rows[idx] = (row_sid, row_eid, computed_sha, claims)

    return failures, verified_rows


def _parse_failed_indices_and_keys(
    failures: Sequence[dict[str, Any]],
    *,
    witness_idx: int | None = None,
) -> tuple[set[int], set[tuple[str, str]]]:
    indices: set[int] = set()
    keys: set[tuple[str, str]] = set()
    peer_prefix = f"witness ledger #{witness_idx}:" if witness_idx is not None else None
    for f in failures:
        reason = str(f.get("reason", ""))
        if peer_prefix is not None:
            if not reason.startswith(peer_prefix):
                continue
        elif reason.startswith("witness ledger #"):
            continue
        eid = str(f.get("entry_id", ""))
        sid = str(f.get("session_id", ""))
        if eid.startswith("index:"):
            try:
                indices.add(int(eid.removeprefix("index:")))
            except ValueError:
                pass
        elif sid and eid:
            keys.add((sid, eid))
    return indices, keys


def verify_ledger_files(
    *,
    ledger_path: Path,
    trust_bundle_path: Path,
    witness_paths: Sequence[Path] = (),
) -> tuple[dict[str, Any], int]:
    trust_bundle_json = validate_trust_bundle_file(trust_bundle_path)
    primary_rows = read_ledger_rows_readonly(ledger_path)
    witness_rows_list = [read_ledger_rows_readonly(wp) for wp in witness_paths]

    primary_jws = [str(r["jws_compact"]) for r in primary_rows]
    witness_jws = [[str(r["jws_compact"]) for r in wr] for wr in witness_rows_list]

    raw_report = kest_kernel.verify_ledger_chain(trust_bundle_json, primary_jws, witness_jws)
    report: dict[str, Any] = dict(json.loads(raw_report))

    failures: list[dict[str, Any]] = list(report.get("failures", []))
    witness_checks: list[dict[str, Any]] = list(report.get("witness_checks", []))

    for check in witness_checks:
        label = check.get("peer_ledger")
        if isinstance(label, str) and label.startswith("witness-"):
            try:
                idx = int(label.removeprefix("witness-"))
            except ValueError:
                continue
            if 0 <= idx < len(witness_paths):
                check["peer_ledger"] = str(witness_paths[idx])

    col_failures, primary_row_info = check_row_column_consistency(primary_rows)
    failures.extend(col_failures)

    bad_primary_idx, bad_primary_keys = _parse_failed_indices_and_keys(failures, witness_idx=None)
    clean_primary_sha: dict[tuple[str, str], str] = {}
    for idx, info in enumerate(primary_row_info):
        if idx in bad_primary_idx or info is None:
            continue
        sid, eid, sha, _claims = info
        if (sid, eid) in bad_primary_keys:
            continue
        clean_primary_sha[(sid, eid)] = sha

    # Track checks per (peer_label, session_id, entry_id, tip_hash) to avoid shadowing across peers
    already_checked: set[tuple[str, str, str, str]] = set()

    for w_idx, w_rows in enumerate(witness_rows_list):
        peer_str = str(witness_paths[w_idx])
        w_jws = witness_jws[w_idx]

        # Independently verify each witness ledger's per-session seq continuity and Merkle DAG
        standalone_raw = kest_kernel.verify_ledger_chain(trust_bundle_json, w_jws, [])
        standalone_report = json.loads(standalone_raw)
        standalone_failures: list[dict[str, Any]] = list(standalone_report.get("failures", []))

        w_col_failures, w_row_info = check_row_column_consistency(w_rows, ledger_label=peer_str)
        failures.extend(w_col_failures)

        seen_failure_msgs = {
            (str(f.get("session_id", "")), str(f.get("entry_id", "")), str(f.get("reason", "")))
            for f in failures
        }
        for sf in standalone_failures:
            s_sid = str(sf.get("session_id", ""))
            s_eid = str(sf.get("entry_id", ""))
            s_seq = int(sf.get("seq", 0))
            s_reason = str(sf.get("reason", ""))
            # Avoid duplicating signature or claim errors already emitted as `witness ledger #<i>:`
            w_prefix = f"witness ledger #{w_idx}:"
            if any(
                str(f.get("session_id", "")) == s_sid
                and str(f.get("entry_id", "")) == s_eid
                and str(f.get("reason", "")).startswith(w_prefix)
                for f in failures
            ):
                continue
            prefixed = f"{peer_str}: {s_reason}"
            sig_tuple = (s_sid, s_eid, prefixed)
            if sig_tuple not in seen_failure_msgs:
                seen_failure_msgs.add(sig_tuple)
                failures.append(
                    {
                        "session_id": s_sid,
                        "entry_id": s_eid,
                        "seq": s_seq,
                        "reason": prefixed,
                    }
                )

        bad_w_idx, bad_w_keys = _parse_failed_indices_and_keys(failures, witness_idx=w_idx)
        bad_standalone_idx, bad_standalone_keys = _parse_failed_indices_and_keys(
            standalone_failures, witness_idx=None
        )
        bad_w_idx |= bad_standalone_idx
        bad_w_keys |= bad_standalone_keys

        # Bidirectional tail truncation & hash check over verified witness entries only:
        for row_idx, info in enumerate(w_row_info):
            if row_idx in bad_w_idx or info is None:
                continue
            sid, eid, _sha, w_claims = info
            if (sid, eid) in bad_w_keys:
                continue
            wp = w_claims.get("witnessed_peer")
            if not isinstance(wp, dict):
                continue
            target_sid = wp.get("session_id")
            target_eid = wp.get("entry_id")
            target_tip = wp.get("tip_hash")
            if not (
                isinstance(target_sid, str)
                and isinstance(target_eid, str)
                and isinstance(target_tip, str)
            ):
                continue
            check_key = (peer_str, target_sid, target_eid, target_tip)
            if check_key in already_checked:
                continue
            already_checked.add(check_key)
            primary_sha = clean_primary_sha.get((target_sid, target_eid))
            if primary_sha == target_tip:
                witness_checks.append(
                    {
                        "peer_ledger": peer_str,
                        "session_id": target_sid,
                        "witnessed_entry_id": target_eid,
                        "verified": True,
                        "reason": None,
                    }
                )
            elif primary_sha is not None:
                witness_checks.append(
                    {
                        "peer_ledger": peer_str,
                        "session_id": target_sid,
                        "witnessed_entry_id": target_eid,
                        "verified": False,
                        "reason": "primary entry tip_hash does not match peer witnessed_peer",
                    }
                )
            else:
                witness_checks.append(
                    {
                        "peer_ledger": peer_str,
                        "session_id": target_sid,
                        "witnessed_entry_id": target_eid,
                        "verified": False,
                        "reason": "primary ledger missing entry witnessed by peer ledger",
                    }
                )

    merkle_verified = len(failures) == 0 and all(bool(w.get("verified")) for w in witness_checks)
    result = {
        "merkle_verified": merkle_verified,
        "verified_entries": int(report.get("verified_entries", 0)),
        "indeterminate_entries": int(report.get("indeterminate_entries", 0)),
        "sessions_verified": int(report.get("sessions_verified", 0)),
        "witness_checks": witness_checks,
        "failures": failures,
    }
    return result, (0 if merkle_verified else 1)


def verify_manifest_file(
    *,
    manifest_path: Path,
    trust_bundle_path: Path,
    policy_path: Path | None = None,
    agent_id: str | None = None,
    now_utc: int | None = None,
) -> tuple[dict[str, Any], int]:
    trust_bundle_json = validate_trust_bundle_file(trust_bundle_path)
    manifest_jws = read_text_file(manifest_path, "manifest JWS").strip()
    now = int(time.time()) if now_utc is None else int(now_utc)

    raw = kest_kernel.verify_manifest_only(trust_bundle_json, manifest_jws, now)
    result: dict[str, Any] = dict(json.loads(raw))

    if policy_path is not None:
        policy_jws = read_text_file(policy_path, "policy JWS").strip()
        if result.get("valid"):
            try:
                kest_kernel.CompiledBundle.from_bundles(
                    trust_bundle_json, manifest_jws, policy_jws, now
                )
            except ValueError as exc:
                code, _msg = parse_kernel_value_error(
                    exc, fallback=kest_kernel.DenialCode.POLICY_SIGNATURE_INVALID
                )
                result = {
                    "valid": False,
                    "bundle_epoch": None,
                    "revocation_epoch": None,
                    "agents": {},
                    "error_code": code.value,
                }

    if result.get("valid") and agent_id is not None:
        agents = dict(result.get("agents", {}))
        charter = agents.get(agent_id)
        if not isinstance(charter, dict):
            result = {
                "valid": False,
                "bundle_epoch": None,
                "revocation_epoch": None,
                "agents": {},
                "error_code": kest_kernel.DenialCode.SUBAGENT_UNCHARTERED.value,
            }
        else:
            shadow_exp = charter.get("shadow_expires_at")
            if (
                charter.get("enforcement_mode") == "shadow"
                and isinstance(shadow_exp, int)
                and now > shadow_exp
            ):
                result = {
                    "valid": False,
                    "bundle_epoch": None,
                    "revocation_epoch": None,
                    "agents": {},
                    "error_code": kest_kernel.DenialCode.SHADOW_WINDOW_EXPIRED.value,
                }
            else:
                result["agents"] = {agent_id: charter}

    payload = {
        "valid": bool(result.get("valid", False)),
        "bundle_epoch": result.get("bundle_epoch"),
        "revocation_epoch": result.get("revocation_epoch"),
        "agents": dict(result.get("agents", {})),
        "error_code": result.get("error_code"),
    }
    return payload, (0 if payload["valid"] else 1)
