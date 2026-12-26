from __future__ import annotations

import contextlib
import json
import sqlite3
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import kest_kernel

from kest_devtools.keygen import DevtoolsUsageError
from kest_devtools.verify import (
    _check_issuer_kid_partition,
    build_readonly_sqlite_uri,
    check_row_column_consistency,
    decode_jws_claims_unverified,
    load_jsonl_session_for_explain,
    load_postgres_session_for_explain,
    read_ledger_rows_readonly,
    resolve_and_validate_primary_ledger,
    validate_trust_bundle_file,
)


def _read_session_state_readonly(
    db_path: Path, session_id: str
) -> tuple[dict[str, dict[str, int]], dict[str, str], int | None, int | None]:
    uri = build_readonly_sqlite_uri(db_path)
    try:
        with contextlib.closing(sqlite3.connect(uri, uri=True)) as conn:
            table_exists = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'session_state'"
            ).fetchone()
            if table_exists is None:
                return {}, {}, None, None
            row = conn.execute(
                "SELECT scope_taints_json, coi_locks_json, next_seq, state_version "
                "FROM session_state WHERE session_id = ?",
                (session_id,),
            ).fetchone()
    except sqlite3.Error as exc:
        raise DevtoolsUsageError(f"Failed reading session_state from {db_path}: {exc}") from exc

    if row is None:
        return {}, {}, None, None

    raw_next_seq = row[2]
    raw_sv = row[3]
    if (
        not isinstance(raw_next_seq, int)
        or isinstance(raw_next_seq, bool)
        or not isinstance(raw_sv, int)
        or isinstance(raw_sv, bool)
    ):
        return {}, {}, None, None
    next_seq = int(raw_next_seq)
    state_version = int(raw_sv)

    try:
        raw_taints = json.loads(str(row[0]))
        raw_coi = json.loads(str(row[1]))
    except (ValueError, TypeError):
        return {}, {}, None, None

    if not isinstance(raw_taints, dict) or not isinstance(raw_coi, dict):
        return {}, {}, None, None

    scope_taints: dict[str, dict[str, int]] = {}
    for scope_k, tmap in raw_taints.items():
        if isinstance(scope_k, str) and isinstance(tmap, dict):
            scope_taints[scope_k] = {
                str(tk): int(tv)
                for tk, tv in tmap.items()
                if isinstance(tk, str) and isinstance(tv, int) and not isinstance(tv, bool)
            }

    coi_locks: dict[str, str] = {}
    for grp, zone in raw_coi.items():
        if isinstance(grp, str) and isinstance(zone, str):
            coi_locks[grp] = zone

    return scope_taints, coi_locks, next_seq, state_version


def _replay_state_version_step(
    ev: dict[str, Any],
    scope_id: str,
    open_intents: dict[tuple[str, str], int],
) -> bool:
    """Return True if this ledger entry incremented `session_state.state_version`."""
    kind = str(ev.get("event_kind", ""))
    action = str(ev.get("action_kind", ""))
    tool_key = (scope_id, str(ev.get("tool_id") or ""))
    denial = ev.get("denial_code")

    if kind == "INTENT" or (kind == "SHADOW_WOULD_DENY" and action == "ToolCall"):
        open_intents[tool_key] = open_intents.get(tool_key, 0) + 1
        return True

    if kind == "SHADOW_WOULD_DENY" and action == "McpCall":
        if open_intents.get(tool_key, 0) > 0:
            open_intents[tool_key] -= 1
        else:
            open_intents[tool_key] = open_intents.get(tool_key, 0) + 1
        return True

    if kind in ("OUTCOME", "INDETERMINATE") or (
        kind == "SHADOW_WOULD_DENY" and action == "ToolResponseInspect"
    ):
        if (
            action in ("ToolCall", "ToolResponseInspect", "McpCall")
            and open_intents.get(tool_key, 0) > 0
        ):
            open_intents[tool_key] -= 1
        return True

    if kind == "DENY" and denial != "SESSION_LOCKED":
        is_open = open_intents.get(tool_key, 0) > 0
        if (
            action == "ToolResponseInspect"
            or (action == "McpCall" and is_open)
            or denial == "RESPONSE_SIZE_EXCEEDED"
            or (denial == "SHADOW_WINDOW_EXPIRED" and is_open)
        ):
            if is_open:
                open_intents[tool_key] -= 1
            return True

    return False


def _find_first_untrusted_entry_id(
    events: list[dict[str, Any]],
    scope_ids: list[str],
    scope_taints: dict[str, dict[str, int]],
    *,
    state_version: int | None = None,
    next_seq: int | None = None,
) -> str | None:
    untrusted_versions: list[int] = []
    for tmap in scope_taints.values():
        ver = tmap.get("untrusted_input")
        if isinstance(ver, int) and not isinstance(ver, bool):
            untrusted_versions.append(ver)

    if not untrusted_versions or not events:
        return None

    target_sv = min(untrusted_versions)
    base_sv = 0
    if int(events[0]["seq"]) > 0:
        if state_version is None or next_seq is None:
            return None
        steps_before_snapshot = 0
        snap_open_intents: dict[tuple[str, str], int] = {}
        for ev, sc_id in zip(events, scope_ids, strict=True):
            if int(ev["seq"]) < next_seq and _replay_state_version_step(
                ev, sc_id, snap_open_intents
            ):
                steps_before_snapshot += 1
        base_sv = state_version - steps_before_snapshot
        if base_sv < 0 or target_sv <= base_sv:
            return None

    sv = base_sv
    open_intents: dict[tuple[str, str], int] = {}
    for ev, sc_id in zip(events, scope_ids, strict=True):
        if _replay_state_version_step(ev, sc_id, open_intents):
            sv += 1
            if sv == target_sv:
                return str(ev["entry_id"])

    # Inherited taint from an earlier parent state_version before this service's HandoffIn/McpCall
    if base_sv == 0:
        for ev in events:
            if (
                ev.get("action_kind") in ("HandoffIn", "McpCall")
                and ev.get("event_kind") == "OUTCOME"
            ):
                return str(ev["entry_id"])
    return None


def explain_session(
    *,
    ledger_path: Path | Sequence[Path],
    session_id: str,
    trust_bundle_path: Path,
    limit: int | None = None,
    allow_archived_prefix: bool = False,
) -> tuple[dict[str, Any], int]:
    if not session_id.strip():
        raise DevtoolsUsageError("--session-id must be non-empty")
    if limit is not None and limit < 1:
        raise DevtoolsUsageError("--limit must be >= 1")

    trust_bundle_json = validate_trust_bundle_file(trust_bundle_path)
    primary_seg = resolve_and_validate_primary_ledger(
        ledger_path,
        trust_bundle_json=trust_bundle_json,
        allow_archived_prefix=allow_archived_prefix,
    )

    empty_payload: dict[str, Any] = {
        "session_id": session_id,
        "events": [],
        "causal_summary": {
            "first_untrusted_entry_id": None,
            "locked_coi_groups": {},
            "denied_entry_id": None,
            "denial_code": None,
            "bundle_epoch_changes": [],
            "session_state_complete": False,
        },
    }
    if primary_seg.failures:
        return empty_payload, 1

    rows: list[dict[str, Any]] = []
    for seg_file in primary_seg.ordered_files:
        rows.extend(read_ledger_rows_readonly(seg_file, session_id=session_id))
    rows.sort(key=lambda r: (int(r["seq"]), str(r["entry_id"])))
    if not rows:
        return empty_payload, 1

    stream_allow_archived = allow_archived_prefix and (
        primary_seg.first_generation is not None and primary_seg.first_generation > 1
    )

    jws_list = [str(r["jws_compact"]) for r in rows]
    verify_raw = kest_kernel.verify_ledger_chain(
        trust_bundle_json,
        jws_list,
        [],
        allow_archived_prefix=stream_allow_archived,
    )
    verify_report = json.loads(verify_raw)
    col_failures, _ = check_row_column_consistency(rows)
    if (
        verify_report.get("failures")
        or col_failures
        or int(verify_report.get("verified_entries", 0)) != len(jws_list)
    ):
        return empty_payload, 1

    events: list[dict[str, Any]] = []
    scope_ids: list[str] = []
    for row in rows:
        claims = decode_jws_claims_unverified(str(row["jws_compact"]))
        if claims is None:
            return empty_payload, 1
        matched = claims.get("matched_cedar_rule_ids")
        rule_ids = [str(r) for r in matched] if isinstance(matched, list) else []
        scope_ids.append(str(claims.get("scope_id", "root")))
        # Closed metadata projection only — never emit raw payloads or user arguments
        events.append(
            {
                "entry_id": str(claims["entry_id"]),
                "seq": int(claims["seq"]),
                "event_kind": str(claims["event_kind"]),
                "action_kind": str(claims["action_kind"]),
                "tool_id": str(claims["tool_id"]) if claims.get("tool_id") is not None else None,
                "zone_id": str(claims["zone_id"]) if claims.get("zone_id") is not None else None,
                "denial_code": (
                    str(claims["denial_code"]) if claims.get("denial_code") is not None else None
                ),
                "matched_cedar_rule_ids": rule_ids,
                "bundle_epoch": int(claims["bundle_epoch"]),
                "approval_jti": (
                    str(claims["approval_jti"]) if claims.get("approval_jti") is not None else None
                ),
            }
        )

    scope_taints: dict[str, dict[str, int]] = {}
    coi_locks: dict[str, str] = {}
    next_seq: int | None = None
    state_version: int | None = None
    for seg_file in reversed(primary_seg.ordered_files):
        st, coi, ns, sv = _read_session_state_readonly(seg_file, session_id)
        if ns is not None:
            scope_taints = st
            coi_locks = coi
            next_seq = ns
            state_version = sv
            break

    max_seq = max(int(ev["seq"]) for ev in events)
    session_state_complete = next_seq is not None and next_seq >= max_seq + 1

    epoch_changes: list[dict[str, int]] = []
    prev_epoch: int | None = None
    for ev in events:
        cur_epoch = int(ev["bundle_epoch"])
        if prev_epoch is not None and cur_epoch != prev_epoch:
            epoch_changes.append(
                {
                    "seq": int(ev["seq"]),
                    "from_epoch": prev_epoch,
                    "to_epoch": cur_epoch,
                }
            )
        prev_epoch = cur_epoch

    denied_entry_id: str | None = None
    denial_code: str | None = None
    for ev in events:
        if ev["event_kind"] == "DENY":
            denied_entry_id = str(ev["entry_id"])
            denial_code = str(ev["denial_code"]) if ev["denial_code"] is not None else None
            break
    if denied_entry_id is None:
        for ev in events:
            if ev["event_kind"] == "SHADOW_WOULD_DENY":
                denied_entry_id = str(ev["entry_id"])
                denial_code = str(ev["denial_code"]) if ev["denial_code"] is not None else None
                break

    first_untrusted_entry_id = _find_first_untrusted_entry_id(
        events,
        scope_ids,
        scope_taints,
        state_version=state_version,
        next_seq=next_seq,
    )
    bounded_events = events[:limit] if limit is not None else events

    payload = {
        "session_id": session_id,
        "events": bounded_events,
        "causal_summary": {
            "first_untrusted_entry_id": first_untrusted_entry_id,
            "locked_coi_groups": coi_locks,
            "denied_entry_id": denied_entry_id,
            "denial_code": denial_code,
            "bundle_epoch_changes": epoch_changes,
            "session_state_complete": session_state_complete,
        },
    }
    return payload, 0


def _parse_state_row_dict(
    state_row: dict[str, Any] | None,
) -> tuple[dict[str, dict[str, int]], dict[str, str], int | None, int | None]:
    if state_row is None:
        return {}, {}, None, None
    raw_next_seq = state_row.get("next_seq")
    raw_sv = state_row.get("state_version")
    if (
        not isinstance(raw_next_seq, int)
        or isinstance(raw_next_seq, bool)
        or not isinstance(raw_sv, int)
        or isinstance(raw_sv, bool)
    ):
        return {}, {}, None, None
    raw_taints_val = state_row.get("scope_taints_json")
    raw_coi_val = state_row.get("coi_locks_json")
    if not isinstance(raw_taints_val, str) or not isinstance(raw_coi_val, str):
        return {}, {}, None, None
    try:
        raw_taints = json.loads(raw_taints_val)
        raw_coi = json.loads(raw_coi_val)
    except (ValueError, TypeError):
        return {}, {}, None, None
    if not isinstance(raw_taints, dict) or not isinstance(raw_coi, dict):
        return {}, {}, None, None
    scope_taints: dict[str, dict[str, int]] = {}
    for scope_k, tmap in raw_taints.items():
        if isinstance(scope_k, str) and isinstance(tmap, dict):
            scope_taints[scope_k] = {
                str(tk): int(tv)
                for tk, tv in tmap.items()
                if isinstance(tk, str) and isinstance(tv, int) and not isinstance(tv, bool)
            }
    coi_locks: dict[str, str] = {
        str(grp): str(zone)
        for grp, zone in raw_coi.items()
        if isinstance(grp, str) and isinstance(zone, str)
    }
    return scope_taints, coi_locks, int(raw_next_seq), int(raw_sv)


def _build_explain_payload(
    *,
    session_id: str,
    rows: list[dict[str, Any]],
    trust_bundle_json: str,
    state_row: dict[str, Any] | None,
    limit: int | None,
    allow_archived_prefix: bool,
) -> tuple[dict[str, Any], int]:
    empty_payload: dict[str, Any] = {
        "session_id": session_id,
        "events": [],
        "causal_summary": {
            "first_untrusted_entry_id": None,
            "locked_coi_groups": {},
            "denied_entry_id": None,
            "denial_code": None,
            "bundle_epoch_changes": [],
            "session_state_complete": False,
        },
    }
    if not rows:
        return empty_payload, 1

    jws_list = [str(r["jws_compact"]) for r in rows]
    verify_raw = kest_kernel.verify_ledger_chain(
        trust_bundle_json,
        jws_list,
        [],
        allow_archived_prefix=allow_archived_prefix,
    )
    verify_report = json.loads(verify_raw)
    col_failures, row_info = check_row_column_consistency(rows, require_agent_id=True)
    if (
        verify_report.get("failures")
        or col_failures
        or int(verify_report.get("verified_entries", 0)) != len(jws_list)
    ):
        return empty_payload, 1

    explain_signers: dict[str, tuple[str | None, str | None]] = {}
    for r_idx, info in enumerate(row_info):
        if info is None:
            return empty_payload, 1
        sid_i, eid_i, _sha_i, claims_i = info
        sig_fail = _check_issuer_kid_partition(
            str(rows[r_idx]["agent_id"]),
            str(rows[r_idx]["jws_compact"]),
            claims_i,
            explain_signers,
            session_id=sid_i,
            entry_id=eid_i,
            seq=int(rows[r_idx]["seq"]),
        )
        if sig_fail is not None:
            return empty_payload, 1

    events: list[dict[str, Any]] = []
    scope_ids: list[str] = []
    for row in rows:
        claims = decode_jws_claims_unverified(str(row["jws_compact"]))
        if claims is None:
            return empty_payload, 1
        matched = claims.get("matched_cedar_rule_ids")
        rule_ids = [str(r) for r in matched] if isinstance(matched, list) else []
        scope_ids.append(str(claims.get("scope_id", "root")))
        events.append(
            {
                "entry_id": str(claims["entry_id"]),
                "seq": int(claims["seq"]),
                "event_kind": str(claims["event_kind"]),
                "action_kind": str(claims["action_kind"]),
                "tool_id": str(claims["tool_id"]) if claims.get("tool_id") is not None else None,
                "zone_id": str(claims["zone_id"]) if claims.get("zone_id") is not None else None,
                "denial_code": (
                    str(claims["denial_code"]) if claims.get("denial_code") is not None else None
                ),
                "matched_cedar_rule_ids": rule_ids,
                "bundle_epoch": int(claims["bundle_epoch"]),
                "approval_jti": (
                    str(claims["approval_jti"]) if claims.get("approval_jti") is not None else None
                ),
            }
        )

    scope_taints, coi_locks, next_seq, state_version = _parse_state_row_dict(state_row)
    max_seq = max(int(ev["seq"]) for ev in events)
    session_state_complete = next_seq is not None and next_seq >= max_seq + 1

    epoch_changes: list[dict[str, int]] = []
    prev_epoch: int | None = None
    for ev in events:
        cur_epoch = int(ev["bundle_epoch"])
        if prev_epoch is not None and cur_epoch != prev_epoch:
            epoch_changes.append(
                {
                    "seq": int(ev["seq"]),
                    "from_epoch": prev_epoch,
                    "to_epoch": cur_epoch,
                }
            )
        prev_epoch = cur_epoch

    denied_entry_id: str | None = None
    denial_code: str | None = None
    for ev in events:
        if ev["event_kind"] == "DENY":
            denied_entry_id = str(ev["entry_id"])
            denial_code = str(ev["denial_code"]) if ev["denial_code"] is not None else None
            break
    if denied_entry_id is None:
        for ev in events:
            if ev["event_kind"] == "SHADOW_WOULD_DENY":
                denied_entry_id = str(ev["entry_id"])
                denial_code = str(ev["denial_code"]) if ev["denial_code"] is not None else None
                break

    first_untrusted_entry_id = _find_first_untrusted_entry_id(
        events,
        scope_ids,
        scope_taints,
        state_version=state_version,
        next_seq=next_seq,
    )
    bounded_events = events[:limit] if limit is not None else events
    return (
        {
            "session_id": session_id,
            "events": bounded_events,
            "causal_summary": {
                "first_untrusted_entry_id": first_untrusted_entry_id,
                "locked_coi_groups": coi_locks,
                "denied_entry_id": denied_entry_id,
                "denial_code": denial_code,
                "bundle_epoch_changes": epoch_changes,
                "session_state_complete": session_state_complete,
            },
        },
        0,
    )


def explain_postgres_session(
    *,
    pg_dsn_env: str,
    schema: str = "kest",
    session_id: str,
    trust_bundle_path: Path,
    agent_id: str | None = None,
    limit: int | None = None,
    allow_archived_prefix: bool = False,
) -> tuple[dict[str, Any], int]:
    if not session_id.strip():
        raise DevtoolsUsageError("--session-id must be non-empty")
    if limit is not None and limit < 1:
        raise DevtoolsUsageError("--limit must be >= 1")
    trust_bundle_json = validate_trust_bundle_file(trust_bundle_path)
    rows, state_row = load_postgres_session_for_explain(
        pg_dsn_env=pg_dsn_env,
        schema=schema,
        session_id=session_id,
        agent_id=agent_id,
    )
    return _build_explain_payload(
        session_id=session_id,
        rows=rows,
        trust_bundle_json=trust_bundle_json,
        state_row=state_row,
        limit=limit,
        allow_archived_prefix=allow_archived_prefix,
    )


def explain_jsonl_session(
    *,
    jsonl_path: Path,
    session_id: str,
    trust_bundle_path: Path,
    agent_id: str | None = None,
    session_state_jsonl_path: Path | None = None,
    limit: int | None = None,
    allow_archived_prefix: bool = False,
) -> tuple[dict[str, Any], int]:
    if not session_id.strip():
        raise DevtoolsUsageError("--session-id must be non-empty")
    if limit is not None and limit < 1:
        raise DevtoolsUsageError("--limit must be >= 1")
    trust_bundle_json = validate_trust_bundle_file(trust_bundle_path)
    rows, state_row = load_jsonl_session_for_explain(
        jsonl_path=jsonl_path,
        session_id=session_id,
        agent_id=agent_id,
        session_state_jsonl_path=session_state_jsonl_path,
    )
    return _build_explain_payload(
        session_id=session_id,
        rows=rows,
        trust_bundle_json=trust_bundle_json,
        state_row=state_row,
        limit=limit,
        allow_archived_prefix=allow_archived_prefix,
    )
