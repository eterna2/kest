from __future__ import annotations

import contextlib
import json
import sqlite3
from pathlib import Path
from typing import Any

import kest_kernel

from kest_devtools.keygen import DevtoolsUsageError
from kest_devtools.verify import (
    check_row_column_consistency,
    decode_jws_claims_unverified,
    read_ledger_rows_readonly,
    validate_trust_bundle_file,
)


def _read_session_state_readonly(
    db_path: Path, session_id: str
) -> tuple[dict[str, dict[str, int]], dict[str, str]]:
    uri = f"{db_path.resolve().as_uri()}?mode=ro"
    try:
        with contextlib.closing(sqlite3.connect(uri, uri=True)) as conn:
            table_exists = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'session_state'"
            ).fetchone()
            if table_exists is None:
                return {}, {}
            row = conn.execute(
                "SELECT scope_taints_json, coi_locks_json FROM session_state WHERE session_id = ?",
                (session_id,),
            ).fetchone()
    except sqlite3.Error as exc:
        raise DevtoolsUsageError(f"Failed reading session_state from {db_path}: {exc}") from exc

    if row is None:
        return {}, {}

    try:
        raw_taints = json.loads(str(row[0]))
        raw_coi = json.loads(str(row[1]))
    except (ValueError, TypeError):
        return {}, {}

    scope_taints: dict[str, dict[str, int]] = {}
    if isinstance(raw_taints, dict):
        for scope_k, tmap in raw_taints.items():
            if isinstance(scope_k, str) and isinstance(tmap, dict):
                scope_taints[scope_k] = {
                    str(tk): int(tv)
                    for tk, tv in tmap.items()
                    if isinstance(tk, str) and isinstance(tv, int)
                }

    coi_locks: dict[str, str] = {}
    if isinstance(raw_coi, dict):
        for grp, zone in raw_coi.items():
            if isinstance(grp, str) and isinstance(zone, str):
                coi_locks[grp] = zone

    return scope_taints, coi_locks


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

    if kind in ("OUTCOME", "INDETERMINATE") or (
        kind == "SHADOW_WOULD_DENY" and action == "ToolResponseInspect"
    ):
        if action in ("ToolCall", "ToolResponseInspect") and open_intents.get(tool_key, 0) > 0:
            open_intents[tool_key] -= 1
        return True

    if kind == "DENY" and denial != "SESSION_LOCKED":
        is_open = open_intents.get(tool_key, 0) > 0
        if (
            action == "ToolResponseInspect"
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
) -> str | None:
    untrusted_versions: list[int] = []
    for tmap in scope_taints.values():
        ver = tmap.get("untrusted_input")
        if isinstance(ver, int):
            untrusted_versions.append(ver)

    if untrusted_versions:
        target_sv = min(untrusted_versions)
        sv = 0
        open_intents: dict[tuple[str, str], int] = {}
        for ev, sc_id in zip(events, scope_ids, strict=True):
            if _replay_state_version_step(ev, sc_id, open_intents):
                sv += 1
                if sv == target_sv:
                    return str(ev["entry_id"])
        # Inherited taint from an earlier parent state_version before this service's HandoffIn
        for ev in events:
            if ev.get("action_kind") == "HandoffIn" and ev.get("event_kind") == "OUTCOME":
                return str(ev["entry_id"])
    return None


def explain_session(
    *,
    ledger_path: Path,
    session_id: str,
    trust_bundle_path: Path,
    limit: int | None = None,
) -> tuple[dict[str, Any], int]:
    if not session_id.strip():
        raise DevtoolsUsageError("--session-id must be non-empty")
    if limit is not None and limit < 1:
        raise DevtoolsUsageError("--limit must be >= 1")

    trust_bundle_json = validate_trust_bundle_file(trust_bundle_path)
    rows = read_ledger_rows_readonly(ledger_path, session_id=session_id)

    empty_payload: dict[str, Any] = {
        "session_id": session_id,
        "events": [],
        "causal_summary": {
            "first_untrusted_entry_id": None,
            "locked_coi_groups": {},
            "denied_entry_id": None,
            "denial_code": None,
            "bundle_epoch_changes": [],
        },
    }
    if not rows:
        return empty_payload, 1

    jws_list = [str(r["jws_compact"]) for r in rows]
    verify_raw = kest_kernel.verify_ledger_chain(trust_bundle_json, jws_list, [])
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

    scope_taints, coi_locks = _read_session_state_readonly(ledger_path, session_id)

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

    first_untrusted_entry_id = _find_first_untrusted_entry_id(events, scope_ids, scope_taints)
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
        },
    }
    return payload, 0
