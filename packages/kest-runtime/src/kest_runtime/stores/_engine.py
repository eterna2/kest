from __future__ import annotations

import base64
import hashlib
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

from kest_kernel import DenialCode, KernelEffect

from kest_runtime.errors import KestDeniedError
from kest_runtime.stores.base import (
    CommitResult,
    EntrySigner,
    InflightIntentRecord,
    LedgerRecord,
    LedgerSignInput,
    SessionSnapshotData,
)

MAX_FUTURE_CLOCK_SKEW_SECONDS = 300
_GENERATED_SESSION_ID_RE = re.compile(r"\Asess-([0-9]{10})-[0-9a-f]{32}\Z")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def genesis_tip_hash(session_id: str) -> str:
    return sha256_hex(f"kest:genesis:{session_id}".encode())


def parse_generated_session_created_utc(session_id: str) -> int | None:
    if not isinstance(session_id, str):
        return None
    target = session_id
    if target.startswith("mcp:"):
        parts = target.split(":", 2)
        if len(parts) != 3 or not parts[1].isdigit():
            return None
        agent_len = int(parts[1])
        if agent_len <= 0 or (len(parts[1]) > 1 and parts[1].startswith("0")):
            return None
        rest_bytes = parts[2].encode("utf-8")
        if len(rest_bytes) <= agent_len or rest_bytes[agent_len : agent_len + 1] != b":":
            return None
        try:
            target = rest_bytes[agent_len + 1 :].decode("utf-8")
        except UnicodeDecodeError:
            return None
    match = _GENERATED_SESSION_ID_RE.fullmatch(target)
    if match is None:
        return None
    return int(match.group(1))


def validate_positive_int(name: str, value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{name} must be a positive integer, got {value!r}")
    return value


def validate_nonneg_int(name: str, value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a non-negative integer, got {value!r}")
    return value


def validate_no_nul(name: str, value: str) -> str:
    if not isinstance(value, str) or "\x00" in value:
        raise ValueError(f"{name} must be a string without NUL bytes")
    return value


def validate_identity_str(name: str, value: str) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or "\x00" in value
        or len(value.encode("utf-8")) > 256
    ):
        raise ValueError(
            f"{name} must be a non-empty string without NUL bytes and <= 256 UTF-8 bytes"
        )
    return value


def compute_tombstone_expiry_pure(
    session_id: str,
    now_utc: int,
    *,
    session_ttl_seconds: int,
    custom_tombstone_ttl_seconds: int,
) -> tuple[int, int | None]:
    """Return ``(tombstone_expires_at_utc, watermark_created_utc_or_none)``.

    Generated session IDs use ``2 * session_ttl_seconds`` and only advance the
    monotonic pruned watermark when ``parsed_created_utc <= now_utc`` so a
    future-skewed ID cannot poison admission for healthy sessions.
    """
    created_utc = parse_generated_session_created_utc(session_id)
    if created_utc is not None:
        # Caller-supplied mcp: timestamps must never advance server global pruned_watermarks.
        if session_id.startswith("mcp:"):
            return (now_utc + 2 * session_ttl_seconds, None)
        watermark_candidate = created_utc if created_utc <= now_utc else None
        return (now_utc + 2 * session_ttl_seconds, watermark_candidate)
    return (now_utc + custom_tombstone_ttl_seconds, None)


def _extract_unverified_jws_payload(jws: str) -> dict[str, Any] | None:
    parts = jws.split(".")
    if len(parts) != 3:
        return None
    pad = "=" * ((4 - len(parts[1]) % 4) % 4)
    try:
        raw = base64.urlsafe_b64decode((parts[1] + pad).encode("ascii"))
        obj = json.loads(raw.decode("utf-8"))
        return obj if isinstance(obj, dict) else None
    except (ValueError, UnicodeDecodeError):
        return None


def _normalize_trace_id(trace_id: str | None) -> str | None:
    if not trace_id or trace_id == "0" * 32:
        return None
    return trace_id


@dataclass
class StoredSessionState:
    session_id: str
    schema_version: str
    state_version: int
    next_seq: int
    tip_hash: str
    pinned_manifest_digest: str
    pinned_policy_digest: str
    pinned_bundle_epoch: int
    scope_taints: dict[str, dict[str, int]] = field(default_factory=dict)
    scope_parents: dict[str, str | None] = field(default_factory=dict)
    scope_limits: dict[str, dict[str, Any]] = field(default_factory=dict)
    coi_locks: dict[str, str] = field(default_factory=dict)
    observed_zones: list[str] = field(default_factory=list)
    is_locked: bool = False
    quarantined_returns: int = 0
    quarantined_return_bytes: int = 0
    expires_at_utc: int = 0
    root_hash: str = ""


class TxBackend(Protocol):
    """Low-level synchronous transaction primitives for SQLite WAL and in-memory stores."""

    @property
    def session_ttl_seconds(self) -> int: ...

    @property
    def custom_tombstone_ttl_seconds(self) -> int: ...

    def get_epoch_watermarks(self) -> tuple[int, int]: ...
    def set_epoch_watermarks(
        self, max_bundle_epoch: int, max_revocation_epoch: int, now_utc: int
    ) -> None: ...
    def get_session(self, session_id: str) -> StoredSessionState | None: ...
    def upsert_session(self, state: StoredSessionState) -> None: ...
    def get_inflight(self, session_id: str) -> list[InflightIntentRecord]: ...
    def insert_inflight(self, rec: InflightIntentRecord) -> None: ...
    def delete_inflight(self, entry_id: str) -> int: ...
    def is_jti_consumed(self, kind: str, jti: str, now_utc: int) -> bool: ...
    def get_active_jtis(self, session_id: str, now_utc: int) -> tuple[set[str], set[str]]: ...
    def insert_consumed_jti(
        self, kind: str, jti: str, session_id: str, expires_at_utc: int
    ) -> None: ...
    def claim_jti(
        self, kind: str, jti: str, session_id: str, expires_at_utc: int, now_utc: int
    ) -> bool: ...
    def delete_jti(self, kind: str, jti: str) -> None: ...
    def lazy_prune(self, now_utc: int) -> None: ...
    def get_root_hash(self, session_id: str) -> str | None: ...
    def get_ledger_head(self, session_id: str) -> tuple[int, str | None]: ...
    def append_ledger(self, record: LedgerRecord) -> None: ...
    def is_session_tombstoned(self, session_id: str, now_utc: int) -> bool: ...
    def count_session_tombstones(self) -> int: ...
    def insert_session_tombstone(
        self, session_id: str, sealed_at_utc: int, expires_at_utc: int
    ) -> None: ...
    def get_unpersisted_handoff_head(self, session_id: str) -> tuple[str, int, str] | None: ...
    def count_unpersisted_handoff_heads(self) -> int: ...
    def upsert_unpersisted_handoff_head(
        self,
        session_id: str,
        root_hash: str,
        next_seq: int,
        tip_hash: str,
        expires_at_utc: int,
    ) -> None: ...
    def delete_unpersisted_handoff_head(self, session_id: str) -> None: ...
    def get_max_pruned_created_utc(self) -> int: ...
    def update_max_pruned_created_utc(self, created_utc: int) -> None: ...
    def has_only_unpersisted_handoff_denies(self, session_id: str) -> bool: ...


def _backend_max_unpersisted_handoff_heads(backend: TxBackend) -> int:
    for attr in ("max_unpersisted_handoff_heads", "_max_unpersisted_handoff_heads"):
        val = getattr(backend, attr, None)
        if isinstance(val, int) and not isinstance(val, bool):
            return val
    for owner_attr in ("_s", "_store", "store"):
        owner = getattr(backend, owner_attr, None)
        if owner is not None:
            val = getattr(owner, "max_unpersisted_handoff_heads", None)
            if isinstance(val, int) and not isinstance(val, bool):
                return val
    return 10_000


def _backend_max_tombstone_rows(backend: TxBackend) -> int:
    for attr in ("max_tombstone_rows", "_max_tombstone_rows"):
        val = getattr(backend, attr, None)
        if isinstance(val, int) and not isinstance(val, bool):
            return val
    for owner_attr in ("_s", "_store", "store"):
        owner = getattr(backend, owner_attr, None)
        if owner is not None:
            val = getattr(owner, "max_tombstone_rows", None)
            if isinstance(val, int) and not isinstance(val, bool):
                return val
    return 100_000


def check_optional_row_cap_pure(
    current_count: int,
    max_rows: int | None,
    *,
    entry_id: str,
    trace_id: str,
    detail: str,
    code: DenialCode = DenialCode.LEDGER_WRITE_FAILED,
) -> None:
    """Enforce a local-store row cap; no-op when ``max_rows is None`` (PostgreSQL)."""
    if max_rows is None:
        return
    if current_count >= max_rows:
        raise KestDeniedError(code, entry_id, trace_id, detail)


def check_unseen_session_admission_pure(
    session_id: str,
    now_utc: int,
    *,
    is_tombstoned: bool,
    max_pruned_created_utc: int,
    session_ttl_seconds: int,
    allow_unseen_handoff: bool,
    entry_id: str,
    trace_id: str,
) -> None:
    """Validate whether an unseen session ID may be admitted without DB I/O."""
    if is_tombstoned:
        raise KestDeniedError(
            DenialCode.SESSION_LOCKED,
            entry_id,
            trace_id,
            "session expired and sealed",
        )
    created_utc = parse_generated_session_created_utc(session_id)
    if created_utc is not None:
        if created_utc > now_utc + MAX_FUTURE_CLOCK_SKEW_SECONDS:
            raise KestDeniedError(
                DenialCode.SESSION_LOCKED,
                entry_id,
                trace_id,
                "session creation timestamp exceeds allowed future skew",
            )
        if not allow_unseen_handoff and (
            created_utc <= max_pruned_created_utc or created_utc < now_utc - session_ttl_seconds
        ):
            raise KestDeniedError(
                DenialCode.SESSION_LOCKED,
                entry_id,
                trace_id,
                "session expired and sealed",
            )
        if allow_unseen_handoff and created_utc < now_utc - 2 * session_ttl_seconds:
            raise KestDeniedError(
                DenialCode.SESSION_LOCKED,
                entry_id,
                trace_id,
                "session expired and sealed",
            )


def _validate_unseen_session_admission(
    backend: TxBackend,
    session_id: str,
    now_utc: int,
    *,
    session_ttl_seconds: int,
    allow_unseen_handoff: bool,
    entry_id: str,
    trace_id: str,
) -> None:
    check_unseen_session_admission_pure(
        session_id,
        now_utc,
        is_tombstoned=backend.is_session_tombstoned(session_id, now_utc),
        max_pruned_created_utc=backend.get_max_pruned_created_utc(),
        session_ttl_seconds=session_ttl_seconds,
        allow_unseen_handoff=allow_unseen_handoff,
        entry_id=entry_id,
        trace_id=trace_id,
    )


def hydrate_new_stored_session_pure(
    snapshot: SessionSnapshotData,
    *,
    session_ttl_seconds: int,
    now_utc: int,
    unpersisted_head: tuple[str, int, str] | None,
    ledger_head: tuple[int, str | None],
    only_handoff_denies: bool,
    root_hash: str | None,
    entry_id: str,
    trace_id: str,
) -> tuple[StoredSessionState, tuple[str, int, str] | None, tuple[int, str | None]]:
    """Build a ``StoredSessionState`` for an unseen session from pre-fetched rows."""
    state = _snapshot_to_stored(snapshot, session_ttl_seconds, now_utc)
    if unpersisted_head is not None:
        uh_root_hash, uh_next_seq, uh_tip_hash = unpersisted_head
        state.root_hash = uh_root_hash
        state.next_seq = uh_next_seq
        state.tip_hash = uh_tip_hash
    else:
        next_seq, ledger_tip = ledger_head
        if next_seq > 0 and ledger_tip is not None:
            if only_handoff_denies:
                state.next_seq = next_seq
                state.tip_hash = ledger_tip
                state.root_hash = root_hash or ""
            else:
                raise KestDeniedError(
                    DenialCode.SESSION_LOCKED,
                    entry_id,
                    trace_id,
                    "prior session state missing or pruned",
                )
    return state, unpersisted_head, ledger_head


def _hydrate_new_stored_session(
    backend: TxBackend,
    snapshot: SessionSnapshotData,
    *,
    session_ttl_seconds: int,
    now_utc: int,
    entry_id: str,
    trace_id: str,
) -> tuple[StoredSessionState, tuple[str, int, str] | None, tuple[int, str | None]]:
    unpersisted_head = backend.get_unpersisted_handoff_head(snapshot.session_id)
    ledger_head: tuple[int, str | None] = (0, None)
    only_handoff_denies = False
    root_hash: str | None = None
    if unpersisted_head is None:
        ledger_head = backend.get_ledger_head(snapshot.session_id)
        next_seq, ledger_tip = ledger_head
        if next_seq > 0 and ledger_tip is not None:
            only_handoff_denies = backend.has_only_unpersisted_handoff_denies(snapshot.session_id)
            if only_handoff_denies:
                root_hash = backend.get_root_hash(snapshot.session_id)
    return hydrate_new_stored_session_pure(
        snapshot,
        session_ttl_seconds=session_ttl_seconds,
        now_utc=now_utc,
        unpersisted_head=unpersisted_head,
        ledger_head=ledger_head,
        only_handoff_denies=only_handoff_denies,
        root_hash=root_hash,
        entry_id=entry_id,
        trace_id=trace_id,
    )


def _snapshot_to_stored(
    snap: SessionSnapshotData, ttl_seconds: int, now_utc: int
) -> StoredSessionState:
    return StoredSessionState(
        session_id=snap.session_id,
        schema_version="2.0",
        state_version=snap.state_version,
        next_seq=0,
        tip_hash=snap.tip_hash,
        pinned_manifest_digest=snap.pinned_manifest_digest,
        pinned_policy_digest=snap.pinned_policy_digest,
        pinned_bundle_epoch=snap.pinned_bundle_epoch,
        scope_taints={k: dict(v) for k, v in snap.scope_taints.items()},
        scope_parents=dict(snap.scope_parents),
        scope_limits={k: dict(v) for k, v in snap.scope_limits.items()},
        coi_locks=dict(snap.coi_locks),
        observed_zones=list(snap.observed_zones),
        is_locked=snap.is_locked,
        quarantined_returns=snap.quarantined_returns,
        quarantined_return_bytes=snap.quarantined_return_bytes,
        expires_at_utc=now_utc + ttl_seconds,
    )


def _merge_taints(
    scope_taints: dict[str, dict[str, int]],
    added: dict[str, list[str]],
    state_version: int,
) -> None:
    for scope_id, names in added.items():
        bucket = scope_taints.setdefault(scope_id, {})
        for name in names:
            bucket.setdefault(name, state_version)


def _merge_observed_zones(existing: list[str], added: list[str]) -> list[str]:
    seen = set(existing)
    out = list(existing)
    for zone in added:
        if zone not in seen:
            seen.add(zone)
            out.append(zone)
    return out


def _sign_entry_jws(
    state: StoredSessionState,
    entry_signer: EntrySigner,
    *,
    entry_id: str,
    scope_id: str,
    event_kind: str,
    action_kind: str,
    denial_code: str | None,
    tool_id: str | None,
    zone_id: str | None,
    bundle_epoch: int,
    manifest_digest: str,
    enforcement_mode: str,
    matched_cedar_rule_ids: list[str],
    payload_sha256: str,
    approval_jti: str | None,
    approver_kid: str | None,
    witnessed_peer: dict[str, str] | None,
    now_utc: int,
    extra_parent_hashes: list[str] | None = None,
) -> tuple[str, str, int, list[str]]:
    seq = state.next_seq
    parent_hashes: list[str] = [] if seq == 0 else [state.tip_hash]
    if extra_parent_hashes:
        parent_hashes.extend(extra_parent_hashes)

    jws = entry_signer(
        LedgerSignInput(
            entry_id=entry_id,
            session_id=state.session_id,
            scope_id=scope_id,
            seq=seq,
            parent_hashes=parent_hashes,
            event_kind=event_kind,
            action_kind=action_kind,
            denial_code=denial_code,
            tool_id=tool_id,
            zone_id=zone_id,
            bundle_epoch=bundle_epoch,
            manifest_digest=manifest_digest,
            enforcement_mode=enforcement_mode,
            matched_cedar_rule_ids=matched_cedar_rule_ids,
            payload_sha256=payload_sha256,
            approval_jti=approval_jti,
            approver_kid=approver_kid,
            witnessed_peer=witnessed_peer,
            created_at_utc=now_utc,
        )
    )
    entry_sha256 = sha256_hex(jws.encode("utf-8"))
    return jws, entry_sha256, seq, parent_hashes


def _commit_signed_entry_record(
    backend: TxBackend,
    state: StoredSessionState,
    *,
    entry_id: str,
    event_kind: str,
    denial_code: str | None,
    now_utc: int,
    jws: str,
    entry_sha256: str,
    seq: int,
    parent_hashes: list[str],
    trace_id: str | None = "",
) -> tuple[str, str]:
    if seq == 0:
        root_hash = entry_sha256
    else:
        root_hash = state.root_hash or (backend.get_root_hash(state.session_id) or "")
        if not root_hash:
            raise KestDeniedError(
                DenialCode.LEDGER_WRITE_FAILED,
                entry_id,
                trace_id or "",
                "missing root_hash for existing session chain",
            )
    backend.append_ledger(
        LedgerRecord(
            entry_id=entry_id,
            session_id=state.session_id,
            seq=seq,
            parent_hashes=parent_hashes,
            event_kind=event_kind,
            denial_code=denial_code,
            entry_sha256=entry_sha256,
            jws_compact=jws,
            created_at_utc=now_utc,
            trace_id=_normalize_trace_id(trace_id),
        )
    )
    state.root_hash = root_hash
    state.next_seq = seq + 1
    state.tip_hash = entry_sha256
    return entry_sha256, root_hash


def _append_signed_entry(
    backend: TxBackend,
    state: StoredSessionState,
    entry_signer: EntrySigner,
    *,
    entry_id: str,
    scope_id: str,
    event_kind: str,
    action_kind: str,
    denial_code: str | None,
    tool_id: str | None,
    zone_id: str | None,
    bundle_epoch: int,
    manifest_digest: str,
    enforcement_mode: str,
    matched_cedar_rule_ids: list[str],
    payload_sha256: str,
    approval_jti: str | None,
    approver_kid: str | None,
    witnessed_peer: dict[str, str] | None,
    now_utc: int,
    extra_parent_hashes: list[str] | None = None,
    trace_id: str | None = "",
) -> tuple[str, str]:
    jws, entry_sha256, seq, parent_hashes = _sign_entry_jws(
        state,
        entry_signer,
        entry_id=entry_id,
        scope_id=scope_id,
        event_kind=event_kind,
        action_kind=action_kind,
        denial_code=denial_code,
        tool_id=tool_id,
        zone_id=zone_id,
        bundle_epoch=bundle_epoch,
        manifest_digest=manifest_digest,
        enforcement_mode=enforcement_mode,
        matched_cedar_rule_ids=matched_cedar_rule_ids,
        payload_sha256=payload_sha256,
        approval_jti=approval_jti,
        approver_kid=approver_kid,
        witnessed_peer=witnessed_peer,
        now_utc=now_utc,
        extra_parent_hashes=extra_parent_hashes,
    )
    return _commit_signed_entry_record(
        backend,
        state,
        entry_id=entry_id,
        event_kind=event_kind,
        denial_code=denial_code,
        now_utc=now_utc,
        jws=jws,
        entry_sha256=entry_sha256,
        seq=seq,
        parent_hashes=parent_hashes,
        trace_id=trace_id,
    )


def plan_expired_lease_recovery_pure(
    state: StoredSessionState,
    inflight_all: list[InflightIntentRecord],
    entry_signer: EntrySigner,
    *,
    now_utc: int,
    zone_to_coi: dict[str, str],
) -> tuple[list[InflightIntentRecord], list[str], list[LedgerRecord]]:
    """Recover expired in-flight leases without DB I/O.

    Mutates ``state`` in place (advancing ``state_version``, ``scope_taints``,
    ``observed_zones``, ``coi_locks``, ``is_locked``, ``root_hash``,
    ``next_seq``, and ``tip_hash``) and returns
    ``(active_inflight, expired_entry_ids_to_delete, indeterminate_records)``.
    """
    active: list[InflightIntentRecord] = []
    expired: list[InflightIntentRecord] = []
    for rec in inflight_all:
        if now_utc > rec.lease_expires_at_utc:
            expired.append(rec)
        else:
            active.append(rec)

    expired_entry_ids: list[str] = []
    indeterminate_records: list[LedgerRecord] = []
    for rec in expired:
        state.state_version += 1
        _merge_taints(state.scope_taints, {rec.scope_id: rec.worst_taints}, state.state_version)
        state.observed_zones = _merge_observed_zones(state.observed_zones, rec.worst_zones)

        by_group: dict[str, set[str]] = {}
        for z in rec.worst_zones:
            grp = zone_to_coi.get(z)
            if grp is not None:
                by_group.setdefault(grp, set()).add(z)
        for grp, zones in by_group.items():
            existing = state.coi_locks.get(grp)
            if len(zones) >= 2:
                state.is_locked = True
            elif len(zones) == 1:
                only = next(iter(zones))
                if existing is not None and existing != only:
                    state.is_locked = True
                elif existing is None:
                    state.coi_locks[grp] = only

        zone_id = rec.worst_zones[0] if len(rec.worst_zones) == 1 else None
        scope_lim = state.scope_limits.get(rec.scope_id, {})
        enf_mode = str(scope_lim.get("effective_limits", {}).get("enforcement_mode", "enforce"))
        indet_entry_id = f"{rec.entry_id}-indeterminate"
        jws, entry_sha256, seq, parent_hashes = _sign_entry_jws(
            state,
            entry_signer,
            entry_id=indet_entry_id,
            scope_id=rec.scope_id,
            event_kind="INDETERMINATE",
            action_kind="ToolCall",
            denial_code=None,
            tool_id=rec.tool_id,
            zone_id=zone_id,
            bundle_epoch=state.pinned_bundle_epoch,
            manifest_digest=state.pinned_manifest_digest,
            enforcement_mode=enf_mode,
            matched_cedar_rule_ids=[],
            payload_sha256=rec.payload_sha256,
            approval_jti=None,
            approver_kid=None,
            witnessed_peer=None,
            now_utc=now_utc,
        )
        if seq == 0:
            root_hash = entry_sha256
        else:
            root_hash = state.root_hash
            if not root_hash:
                raise KestDeniedError(
                    DenialCode.LEDGER_WRITE_FAILED,
                    indet_entry_id,
                    "",
                    "missing root_hash for existing session chain",
                )
        indeterminate_records.append(
            LedgerRecord(
                entry_id=indet_entry_id,
                session_id=state.session_id,
                seq=seq,
                parent_hashes=parent_hashes,
                event_kind="INDETERMINATE",
                denial_code=None,
                entry_sha256=entry_sha256,
                jws_compact=jws,
                created_at_utc=now_utc,
                trace_id=None,
            )
        )
        state.root_hash = root_hash
        state.next_seq = seq + 1
        state.tip_hash = entry_sha256
        expired_entry_ids.append(rec.entry_id)

    return active, expired_entry_ids, indeterminate_records


def _apply_expired_lease_recovery(
    backend: TxBackend,
    state: StoredSessionState,
    entry_signer: EntrySigner,
    *,
    now_utc: int,
    zone_to_coi: dict[str, str],
) -> list[InflightIntentRecord]:
    inflight_all = backend.get_inflight(state.session_id)
    if any(now_utc > rec.lease_expires_at_utc for rec in inflight_all) and not state.root_hash:
        fetched_root = backend.get_root_hash(state.session_id)
        if fetched_root:
            state.root_hash = fetched_root
    active, expired_ids, indet_records = plan_expired_lease_recovery_pure(
        state,
        inflight_all,
        entry_signer,
        now_utc=now_utc,
        zone_to_coi=zone_to_coi,
    )
    for rec in indet_records:
        backend.append_ledger(rec)
    for expired_id in expired_ids:
        backend.delete_inflight(expired_id)
    return active


def tx_recover_expired_leases_only(
    backend: TxBackend,
    session_id: str,
    entry_signer: EntrySigner,
    now_utc: int,
    *,
    zone_to_coi: dict[str, str],
) -> bool:
    state = backend.get_session(session_id)
    if state is None:
        return False
    inflight_all = backend.get_inflight(session_id)
    if not any(now_utc > rec.lease_expires_at_utc for rec in inflight_all):
        return False
    _apply_expired_lease_recovery(
        backend,
        state,
        entry_signer,
        now_utc=now_utc,
        zone_to_coi=zone_to_coi,
    )
    backend.upsert_session(state)
    backend.delete_unpersisted_handoff_head(state.session_id)
    return True


def tx_read_snapshot(
    backend: TxBackend,
    session_id: str,
    scope_id: str,
    now_utc: int,
    session_ttl_seconds: int | None = None,
    allow_unseen_handoff: bool = False,
) -> SessionSnapshotData | None:
    ttl_seconds = (
        backend.session_ttl_seconds if session_ttl_seconds is None else session_ttl_seconds
    )
    max_be, max_re = backend.get_epoch_watermarks()
    state = backend.get_session(session_id)
    if state is None:
        _validate_unseen_session_admission(
            backend,
            session_id,
            now_utc,
            session_ttl_seconds=ttl_seconds,
            allow_unseen_handoff=allow_unseen_handoff,
            entry_id="",
            trace_id="",
        )
        return None
    inflight_all = backend.get_inflight(session_id)
    if now_utc > state.expires_at_utc and not inflight_all:
        raise KestDeniedError(
            DenialCode.SESSION_LOCKED,
            "",
            "",
            "session expired and sealed",
        )
    active = [r for r in inflight_all if now_utc <= r.lease_expires_at_utc]
    expired = [r for r in inflight_all if now_utc > r.lease_expires_at_utc]
    pop_jtis, app_jtis = backend.get_active_jtis(session_id, now_utc)
    return SessionSnapshotData(
        local_agent_id="",
        session_id=state.session_id,
        scope_id=scope_id,
        tip_hash=state.tip_hash,
        state_version=state.state_version,
        pinned_manifest_digest=state.pinned_manifest_digest,
        pinned_policy_digest=state.pinned_policy_digest,
        pinned_bundle_epoch=state.pinned_bundle_epoch,
        is_locked=state.is_locked,
        scope_taints={k: dict(v) for k, v in state.scope_taints.items()},
        scope_parents=dict(state.scope_parents),
        scope_limits={k: dict(v) for k, v in state.scope_limits.items()},
        coi_locks=dict(state.coi_locks),
        observed_zones=list(state.observed_zones),
        quarantined_returns=state.quarantined_returns,
        quarantined_return_bytes=state.quarantined_return_bytes,
        active_inflight=active,
        expired_inflight=expired,
        consumed_pop_jtis=pop_jtis,
        consumed_approval_jtis=app_jtis,
        max_bundle_epoch=max_be,
        max_revocation_epoch=max_re,
    )


def _apply_state_mutations(
    state: StoredSessionState,
    mutations: dict[str, Any],
) -> None:
    _merge_taints(state.scope_taints, mutations.get("added_scope_taints", {}), state.state_version)
    for sc_id, parent_id in mutations.get("new_scope_parents", {}).items():
        state.scope_parents[sc_id] = parent_id
    for sc_id, lim in mutations.get("new_scope_limits", {}).items():
        if sc_id == "root" and sc_id in state.scope_limits:
            existing_rec = state.scope_limits[sc_id]
            existing_eff = existing_rec.get("effective_limits", {})
            incoming_eff = lim.get("effective_limits", {}) if isinstance(lim, dict) else {}
            existing_mode = str(existing_eff.get("enforcement_mode", "shadow"))
            incoming_mode = str(incoming_eff.get("enforcement_mode", "shadow"))
            merged_lim = dict(lim) if isinstance(lim, dict) else lim
            if isinstance(merged_lim, dict) and isinstance(incoming_eff, dict):
                merged_eff = dict(incoming_eff)
                merged_eff["enforcement_mode"] = (
                    "enforce"
                    if existing_mode == "enforce" or incoming_mode == "enforce"
                    else "shadow"
                )
                merged_lim["effective_limits"] = merged_eff
            state.scope_limits[sc_id] = merged_lim
        else:
            state.scope_limits[sc_id] = lim
    for grp, zone in mutations.get("added_coi_locks", {}).items():
        state.coi_locks.setdefault(grp, zone)
    obs = mutations.get("added_observed_zones", [])
    if obs:
        state.observed_zones = _merge_observed_zones(state.observed_zones, obs)
    if mutations.get("lock_session"):
        state.is_locked = True
    state.quarantined_returns += int(mutations.get("increment_quarantined_returns", 0))
    state.quarantined_return_bytes += int(mutations.get("increment_quarantined_bytes", 0))


def _collect_lineage_taints(
    scope_taints: dict[str, dict[str, int]],
    scope_parents: dict[str, str | None],
    active_inflight: list[InflightIntentRecord],
    scope_id: str,
) -> set[str]:
    chain: set[str] = set()
    cur: str | None = scope_id
    while cur is not None and cur not in chain:
        chain.add(cur)
        cur = scope_parents.get(cur)
    taints: set[str] = set()
    for sc in chain:
        taints.update(scope_taints.get(sc, {}).keys())
    for rec in active_inflight:
        if rec.scope_id in chain:
            taints.update(rec.worst_taints)
    return taints


def _inflight_conflict_zone(
    active_inflight: list[InflightIntentRecord],
    added_coi_locks: dict[str, str],
    existing_coi_locks: dict[str, str],
    zone_to_coi: dict[str, str],
) -> bool:
    # Build effective zone per group from committed coi_locks + per-group active inflight reservations
    active_group_zones: dict[str, str] = dict(existing_coi_locks)
    ambiguous_groups: set[str] = set()
    for rec in active_inflight:
        by_group: dict[str, set[str]] = {}
        for z in rec.worst_zones:
            grp = zone_to_coi.get(z)
            if grp is not None:
                by_group.setdefault(grp, set()).add(z)
        for grp, zones in by_group.items():
            if len(zones) >= 2:
                ambiguous_groups.add(grp)
            elif len(zones) == 1:
                only = next(iter(zones))
                existing = active_group_zones.get(grp)
                if existing is not None and existing != only:
                    ambiguous_groups.add(grp)
                elif existing is None:
                    active_group_zones[grp] = only
    for grp, target_zone in added_coi_locks.items():
        if grp in ambiguous_groups:
            return True
        existing = active_group_zones.get(grp)
        if existing is not None and existing != target_zone:
            return True
    return False


def is_bundle_rollback_pure(
    bundle_epoch: int,
    revocation_epoch: int,
    max_bundle_epoch: int,
    max_revocation_epoch: int,
) -> bool:
    return revocation_epoch < max_revocation_epoch or bundle_epoch + 1 < max_bundle_epoch


def apply_deny_state_mutations_pure(
    state: StoredSessionState,
    mutations: dict[str, Any],
) -> None:
    if mutations.get("lock_session"):
        state.is_locked = True
    obs = mutations.get("added_observed_zones", [])
    if obs:
        state.observed_zones = _merge_observed_zones(state.observed_zones, obs)


def has_coi_conflict_pure(
    state: StoredSessionState,
    active_inflight: list[InflightIntentRecord],
    added_coi_locks: dict[str, str],
    zone_to_coi: dict[str, str],
    *,
    added_observed_zones: list[str] | None = None,
) -> bool:
    coi_check = dict(added_coi_locks)
    for z in added_observed_zones or ():
        grp = zone_to_coi.get(z)
        if grp is not None:
            if grp in coi_check and coi_check[grp] != z:
                return True
            coi_check.setdefault(grp, z)
    obs_conflict = any(
        (grp := zone_to_coi.get(oz)) is not None and grp in coi_check and coi_check[grp] != oz
        for oz in state.observed_zones
    )
    return obs_conflict or _inflight_conflict_zone(
        active_inflight, coi_check, state.coi_locks, zone_to_coi
    )


def should_retry_taint_growth_pure(
    snapshot: SessionSnapshotData,
    state: StoredSessionState,
    active_inflight: list[InflightIntentRecord],
    scope_id: str,
) -> bool:
    step1_taints = _collect_lineage_taints(
        snapshot.scope_taints,
        snapshot.scope_parents,
        snapshot.active_inflight,
        scope_id,
    )
    cur_taints = _collect_lineage_taints(
        state.scope_taints,
        state.scope_parents,
        active_inflight,
        scope_id,
    )
    return not cur_taints.issubset(step1_taints)


def exceeds_result_return_quota_pure(
    state: StoredSessionState,
    mutations: dict[str, Any],
    max_quarantined_returns: int | None,
    max_quarantined_return_bytes: int | None,
) -> bool:
    inc_ret = int(mutations.get("increment_quarantined_returns", 0))
    inc_bytes = int(mutations.get("increment_quarantined_bytes", 0))
    return (
        max_quarantined_returns is not None
        and state.quarantined_returns + inc_ret > max_quarantined_returns
    ) or (
        max_quarantined_return_bytes is not None
        and state.quarantined_return_bytes + inc_bytes > max_quarantined_return_bytes
    )


class NeedRetryEvalError(Exception):
    """Signals Step 3 detected relevant scope taint growth requiring kernel re-eval."""


def tx_commit_precall_reservation(
    backend: TxBackend,
    *,
    snapshot: SessionSnapshotData,
    effect: KernelEffect,
    entry_signer: EntrySigner,
    now_utc: int,
    entry_id: str,
    scope_id: str,
    tool_id: str,
    payload_sha256: str,
    bundle_epoch: int,
    revocation_epoch: int,
    manifest_digest: str,
    enforcement_mode: str,
    egress_or_mutation: bool,
    zone_to_coi: dict[str, str],
    worker_instance_id: str,
    session_ttl_seconds: int,
    lease_ttl_seconds: int,
    approval_jti: str | None = None,
    approver_kid: str | None = None,
    trace_id: str = "",
    action_kind: str = "ToolCall",
    pop_jti: str | None = None,
    pop_exp: int | None = None,
    allow_unseen_handoff: bool = False,
    state_scope_id: str | None = None,
    lineage_finalizer: Callable[[str, int, set[str], dict[str, str]], str] | None = None,
    receipt_finalizer: Callable[[str, str, str, str, str | None, bool], str | None] | None = None,
) -> CommitResult:
    eff_state_scope_id = state_scope_id if state_scope_id is not None else scope_id
    backend.lazy_prune(now_utc)
    state = backend.get_session(snapshot.session_id)
    is_new_session = False
    unpersisted_head: tuple[str, int, str] | None = None
    ledger_head: tuple[int, str | None] = (0, None)
    if state is None:
        is_new_session = True
        _validate_unseen_session_admission(
            backend,
            snapshot.session_id,
            now_utc,
            session_ttl_seconds=session_ttl_seconds,
            allow_unseen_handoff=allow_unseen_handoff,
            entry_id=entry_id,
            trace_id=trace_id,
        )
        state, unpersisted_head, ledger_head = _hydrate_new_stored_session(
            backend,
            snapshot,
            session_ttl_seconds=session_ttl_seconds,
            now_utc=now_utc,
            entry_id=entry_id,
            trace_id=trace_id,
        )
        if (
            not snapshot.session_id.startswith("mcp:")
            and parse_generated_session_created_utc(snapshot.session_id) is None
        ):
            check_optional_row_cap_pure(
                backend.count_session_tombstones(),
                _backend_max_tombstone_rows(backend),
                entry_id=entry_id,
                trace_id=trace_id,
                detail="session tombstones table saturated",
            )
    else:
        inflight_all = backend.get_inflight(snapshot.session_id)
        if now_utc > state.expires_at_utc and not inflight_all:
            raise KestDeniedError(
                DenialCode.SESSION_LOCKED,
                entry_id,
                trace_id,
                "session expired and sealed",
            )
        state.expires_at_utc = now_utc + session_ttl_seconds

    persist_deny = not (is_new_session and action_kind in ("HandoffIn", "McpCall"))
    is_new_unseen_chain = is_new_session and unpersisted_head is None and ledger_head == (0, None)
    active_inflight = _apply_expired_lease_recovery(
        backend, state, entry_signer, now_utc=now_utc, zone_to_coi=zone_to_coi
    )
    mutations = json.loads(effect.state_mutations_json)
    matched_rules = list(effect.matched_cedar_rule_ids)

    def _deny(code: DenialCode, rule_ids: list[str]) -> CommitResult:
        return _append_deny_and_upsert(
            backend,
            state,
            entry_signer,
            entry_id=entry_id,
            scope_id=scope_id,
            action_kind=action_kind,
            code=code,
            tool_id=tool_id,
            zone_id=None,
            bundle_epoch=bundle_epoch,
            manifest_digest=manifest_digest,
            enforcement_mode=enforcement_mode,
            rule_ids=rule_ids,
            payload_sha256=payload_sha256,
            now_utc=now_utc,
            persist_session=persist_deny,
            is_new_unseen_chain=is_new_unseen_chain,
            session_ttl_seconds=session_ttl_seconds,
            receipt_finalizer=receipt_finalizer,
            trace_id=trace_id,
        )

    # 2. Epoch watermark rollback check
    max_be, max_re = backend.get_epoch_watermarks()
    if is_bundle_rollback_pure(bundle_epoch, revocation_epoch, max_be, max_re):
        return _deny(
            DenialCode.BUNDLE_ROLLBACK_DETECTED,
            [f"kest:invariant:{DenialCode.BUNDLE_ROLLBACK_DETECTED.value}"],
        )

    # 3. Pre-existing session lock check (for Allow / ShadowAllow before claiming JTIs)
    if effect.decision != "Deny" and state.is_locked:
        return _deny(
            DenialCode.SESSION_LOCKED,
            [f"kest:invariant:{DenialCode.SESSION_LOCKED.value}"],
        )

    # 4. Claim pop_jti atomically for durable McpCall (stays burned on post-auth Deny; rolled back on retry)
    claimed_pop_jti: str | None = None
    eff_pop_jti = pop_jti
    eff_pop_exp = pop_exp
    if eff_pop_jti is None and effect.consumed_pop_jti is not None:
        eff_pop_jti, eff_pop_exp = effect.consumed_pop_jti
    if eff_pop_jti is not None and not (
        effect.decision == "Deny" and effect.denial_code == DenialCode.TOKEN_ROLLBACK_DETECTED
    ):
        pop_expiry = max((eff_pop_exp if eff_pop_exp is not None else now_utc), now_utc + 60)
        if not backend.claim_jti("pop", eff_pop_jti, state.session_id, pop_expiry, now_utc):
            return _deny(
                DenialCode.TOKEN_ROLLBACK_DETECTED,
                [f"kest:invariant:{DenialCode.TOKEN_ROLLBACK_DETECTED.value}"],
            )
        claimed_pop_jti = eff_pop_jti

    # 5. Kernel Deny (pop_jti remains burned on post-auth Deny)
    if effect.decision == "Deny":
        code = effect.denial_code or DenialCode.CEDAR_DEFAULT_DENY
        apply_deny_state_mutations_pure(state, mutations)
        return _deny(code, matched_rules)

    # 6. Atomically claim single-use approval_jti (never unburn on APPROVAL_REPLAYED)
    claimed_approval_jti: str | None = None
    if effect.consumed_approval_jti is not None:
        jti_str, jti_exp = effect.consumed_approval_jti
        appr_expiry = max(jti_exp + 60, now_utc + 60)
        if not backend.claim_jti("approval", jti_str, state.session_id, appr_expiry, now_utc):
            return _deny(
                DenialCode.APPROVAL_REPLAYED,
                [f"kest:invariant:{DenialCode.APPROVAL_REPLAYED.value}"],
            )
        claimed_approval_jti = jti_str

    # 7. COI conflict check (unburn newly claimed approval_jti; keep pop_jti burned)
    added_coi = dict(mutations.get("added_coi_locks", {}))
    if effect.decision == "Allow" and has_coi_conflict_pure(
        state,
        active_inflight,
        added_coi,
        zone_to_coi,
        added_observed_zones=list(mutations.get("added_observed_zones", [])),
    ):
        if claimed_approval_jti is not None:
            backend.delete_jti("approval", claimed_approval_jti)
        return _deny(
            DenialCode.CHINESE_WALL_CONFLICT,
            [f"kest:invariant:{DenialCode.CHINESE_WALL_CONFLICT.value}"],
        )

    # 8. Retry kernel eval ONLY if ancestor/scope taints grew since Step 1 read (unburn both JTIs)
    if egress_or_mutation and should_retry_taint_growth_pure(
        snapshot, state, active_inflight, eff_state_scope_id
    ):
        if claimed_approval_jti is not None:
            backend.delete_jti("approval", claimed_approval_jti)
        if claimed_pop_jti is not None:
            backend.delete_jti("pop", claimed_pop_jti)
        raise NeedRetryEvalError

    intent_obj = json.loads(effect.intent_draft_json) if effect.intent_draft_json else {}
    zone_id = intent_obj.get("zone_id")
    worst_taints = list(intent_obj.get("worst_taints", []))
    worst_zones = list(intent_obj.get("worst_zones", []))

    event_kind = "SHADOW_WOULD_DENY" if effect.decision == "ShadowAllow" else "INTENT"
    denial_str = effect.denial_code.value if effect.denial_code is not None else None
    jws, entry_sha256, seq, parent_hashes = _sign_entry_jws(
        state,
        entry_signer,
        entry_id=entry_id,
        scope_id=scope_id,
        event_kind=event_kind,
        action_kind=action_kind,
        denial_code=denial_str,
        tool_id=tool_id,
        zone_id=zone_id,
        bundle_epoch=bundle_epoch,
        manifest_digest=manifest_digest,
        enforcement_mode=enforcement_mode,
        matched_cedar_rule_ids=matched_rules,
        payload_sha256=payload_sha256,
        approval_jti=approval_jti,
        approver_kid=approver_kid,
        witnessed_peer=None,
        now_utc=now_utc,
    )

    signed_lineage: str | None = None
    if lineage_finalizer is not None:
        live_taints = _collect_lineage_taints(
            state.scope_taints, state.scope_parents, active_inflight, eff_state_scope_id
        )
        for added_t in mutations.get("added_scope_taints", {}).get(eff_state_scope_id, []):
            live_taints.add(added_t)
        live_coi_locks = dict(state.coi_locks)
        for grp, zone in mutations.get("added_coi_locks", {}).items():
            live_coi_locks.setdefault(str(grp), str(zone))
        for rec in active_inflight:
            by_grp: dict[str, set[str]] = {}
            for z in rec.worst_zones:
                grp = zone_to_coi.get(z)
                if grp is not None:
                    by_grp.setdefault(grp, set()).add(z)
            for grp, zones in by_grp.items():
                if len(zones) == 1 and grp not in live_coi_locks:
                    live_coi_locks[grp] = next(iter(zones))
        signed_lineage = lineage_finalizer(
            entry_sha256, state.state_version + 1, live_taints, live_coi_locks
        )
        if len(signed_lineage.encode("utf-8")) > 2048:
            if claimed_approval_jti is not None:
                backend.delete_jti("approval", claimed_approval_jti)
            return _deny(
                DenialCode.MANIFEST_CEILING_EXCEEDED,
                [f"kest:invariant:{DenialCode.MANIFEST_CEILING_EXCEEDED.value}"],
            )

    # Commit ALLOW / ShadowAllow state reservation + write-ahead INTENT (or SHADOW_WOULD_DENY)
    state.state_version += 1
    _apply_state_mutations(state, mutations)
    backend.set_epoch_watermarks(
        max(max_be, bundle_epoch),
        max(max_re, revocation_epoch),
        now_utc,
    )
    _, root_hash = _commit_signed_entry_record(
        backend,
        state,
        entry_id=entry_id,
        event_kind=event_kind,
        denial_code=denial_str,
        now_utc=now_utc,
        jws=jws,
        entry_sha256=entry_sha256,
        seq=seq,
        parent_hashes=parent_hashes,
        trace_id=trace_id,
    )

    signed_receipt: str | None = None
    if receipt_finalizer is not None:
        signed_receipt = receipt_finalizer(
            state.session_id,
            entry_id,
            entry_sha256,
            effect.decision,
            denial_str,
            state.is_locked,
        )

    backend.insert_inflight(
        InflightIntentRecord(
            entry_id=entry_id,
            session_id=state.session_id,
            scope_id=eff_state_scope_id,
            worker_instance_id=worker_instance_id,
            lease_expires_at_utc=now_utc + lease_ttl_seconds,
            tool_id=tool_id,
            payload_sha256=payload_sha256,
            worst_taints=worst_taints,
            worst_zones=worst_zones,
            created_at_utc=now_utc,
        )
    )
    backend.upsert_session(state)
    backend.delete_unpersisted_handoff_head(state.session_id)
    return CommitResult(
        entry_id=entry_id,
        seq=state.next_seq - 1,
        root_hash=root_hash,
        tip_hash=state.tip_hash,
        state_version=state.state_version,
        bundle_epoch=bundle_epoch,
        decision=effect.decision,
        denial_code=denial_str,
        signed_lineage=signed_lineage,
        signed_receipt=signed_receipt,
    )


def _guard_unpersisted_handoff_deny(
    backend: TxBackend,
    state: StoredSessionState,
    *,
    is_new_unseen_chain: bool,
    session_ttl_seconds: int,
    now_utc: int,
    entry_id: str,
    trace_id: str,
) -> None:
    if is_new_unseen_chain:
        if backend.is_session_tombstoned(state.session_id, now_utc):
            raise KestDeniedError(
                DenialCode.SESSION_LOCKED,
                entry_id,
                trace_id,
                "session expired and sealed",
            )
        created_utc = parse_generated_session_created_utc(state.session_id)
        if created_utc is not None:
            if created_utc > now_utc + MAX_FUTURE_CLOCK_SKEW_SECONDS:
                raise KestDeniedError(
                    DenialCode.SESSION_LOCKED,
                    entry_id,
                    trace_id,
                    "session creation timestamp exceeds allowed future skew",
                )
            if created_utc < now_utc - 2 * session_ttl_seconds:
                raise KestDeniedError(
                    DenialCode.SESSION_LOCKED,
                    entry_id,
                    trace_id,
                    "session expired and sealed",
                )
    if backend.get_unpersisted_handoff_head(state.session_id) is None:
        check_optional_row_cap_pure(
            backend.count_unpersisted_handoff_heads(),
            _backend_max_unpersisted_handoff_heads(backend),
            entry_id=entry_id,
            trace_id=trace_id,
            detail="unpersisted handoff heads table saturated",
            code=DenialCode.SESSION_LOCKED,
        )


def _append_deny_and_upsert(
    backend: TxBackend,
    state: StoredSessionState,
    entry_signer: EntrySigner,
    *,
    entry_id: str,
    scope_id: str,
    action_kind: str,
    code: DenialCode,
    tool_id: str | None,
    zone_id: str | None,
    bundle_epoch: int,
    manifest_digest: str,
    enforcement_mode: str,
    rule_ids: list[str],
    payload_sha256: str,
    now_utc: int,
    persist_session: bool = True,
    is_new_unseen_chain: bool = False,
    session_ttl_seconds: int | None = None,
    extra_parent_hashes: list[str] | None = None,
    witnessed_peer: dict[str, str] | None = None,
    receipt_finalizer: Callable[[str, str, str, str, str | None, bool], str | None] | None = None,
    trace_id: str | None = "",
) -> CommitResult:
    if not persist_session:
        ttl_seconds = (
            backend.session_ttl_seconds if session_ttl_seconds is None else session_ttl_seconds
        )
        _guard_unpersisted_handoff_deny(
            backend,
            state,
            is_new_unseen_chain=is_new_unseen_chain,
            session_ttl_seconds=ttl_seconds,
            now_utc=now_utc,
            entry_id=entry_id,
            trace_id=trace_id or "",
        )
    entry_sha256, root_hash = _append_signed_entry(
        backend,
        state,
        entry_signer,
        entry_id=entry_id,
        scope_id=scope_id,
        event_kind="DENY",
        action_kind=action_kind,
        denial_code=code.value,
        tool_id=tool_id,
        zone_id=zone_id,
        bundle_epoch=bundle_epoch,
        manifest_digest=manifest_digest,
        enforcement_mode=enforcement_mode,
        matched_cedar_rule_ids=rule_ids,
        payload_sha256=payload_sha256,
        approval_jti=None,
        approver_kid=None,
        witnessed_peer=witnessed_peer,
        now_utc=now_utc,
        extra_parent_hashes=extra_parent_hashes,
        trace_id=trace_id,
    )
    signed_receipt: str | None = None
    if receipt_finalizer is not None:
        signed_receipt = receipt_finalizer(
            state.session_id, entry_id, entry_sha256, "Deny", code.value, state.is_locked
        )
    if persist_session:
        backend.upsert_session(state)
        backend.delete_unpersisted_handoff_head(state.session_id)
    else:
        backend.upsert_unpersisted_handoff_head(
            state.session_id,
            root_hash,
            state.next_seq,
            state.tip_hash,
            state.expires_at_utc,
        )
    return CommitResult(
        entry_id=entry_id,
        seq=state.next_seq - 1,
        root_hash=root_hash,
        tip_hash=state.tip_hash,
        state_version=state.state_version,
        bundle_epoch=bundle_epoch,
        decision="Deny",
        denial_code=code.value,
        signed_receipt=signed_receipt,
    )


def tx_commit_post_response(
    backend: TxBackend,
    *,
    session_id: str,
    scope_id: str,
    intent_entry_id: str,
    outcome_entry_id: str,
    tool_id: str,
    action_kind: str,
    effect: KernelEffect,
    entry_signer: EntrySigner,
    now_utc: int,
    payload_sha256: str,
    bundle_epoch: int,
    manifest_digest: str,
    enforcement_mode: str,
    zone_to_coi: dict[str, str],
    session_ttl_seconds: int,
    extra_parent_hashes: list[str] | None = None,
    witnessed_peer: dict[str, str] | None = None,
    receipt_finalizer: Callable[[str, str, str, str, str | None, bool], str | None] | None = None,
    trace_id: str = "",
) -> CommitResult:
    state = backend.get_session(session_id)
    if state is None:
        raise KestDeniedError(
            DenialCode.EXECUTION_PERMIT_MISSING,
            outcome_entry_id,
            trace_id,
            "inflight intent lease expired and reclaimed as INDETERMINATE",
        )
    deleted_rows = backend.delete_inflight(intent_entry_id)
    if deleted_rows == 0:
        raise KestDeniedError(
            DenialCode.EXECUTION_PERMIT_MISSING,
            outcome_entry_id,
            trace_id,
            "inflight intent lease expired and reclaimed as INDETERMINATE",
        )
    state.expires_at_utc = now_utc + session_ttl_seconds
    # Every remaining row in inflight_intents (other than intent_entry_id just deleted) is an
    # unresolved reservation whose worst_zones must participate in the Chinese Wall check even if
    # its lease expired before INDETERMINATE recovery ran.
    remaining_active_inflight = [
        r for r in backend.get_inflight(session_id) if r.entry_id != intent_entry_id
    ]

    mutations = json.loads(effect.state_mutations_json)
    matched_rules = list(effect.matched_cedar_rule_ids)

    if effect.decision == "Deny":
        code = effect.denial_code or DenialCode.POST_RESPONSE_ZONE_VIOLATION
        state.state_version += 1
        _apply_state_mutations(state, mutations)
        return _append_deny_and_upsert(
            backend,
            state,
            entry_signer,
            entry_id=outcome_entry_id,
            scope_id=scope_id,
            action_kind=action_kind,
            code=code,
            tool_id=tool_id,
            zone_id=None,
            bundle_epoch=bundle_epoch,
            manifest_digest=manifest_digest,
            enforcement_mode=enforcement_mode,
            rule_ids=matched_rules,
            payload_sha256=payload_sha256,
            now_utc=now_utc,
            extra_parent_hashes=extra_parent_hashes,
            witnessed_peer=witnessed_peer,
            receipt_finalizer=receipt_finalizer,
            trace_id=trace_id,
        )

    if state.is_locked:
        return _append_deny_and_upsert(
            backend,
            state,
            entry_signer,
            entry_id=outcome_entry_id,
            scope_id=scope_id,
            action_kind=action_kind,
            code=DenialCode.SESSION_LOCKED,
            tool_id=tool_id,
            zone_id=None,
            bundle_epoch=bundle_epoch,
            manifest_digest=manifest_digest,
            enforcement_mode=enforcement_mode,
            rule_ids=[f"kest:invariant:{DenialCode.SESSION_LOCKED.value}"],
            payload_sha256=payload_sha256,
            now_utc=now_utc,
            extra_parent_hashes=extra_parent_hashes,
            witnessed_peer=witnessed_peer,
            receipt_finalizer=receipt_finalizer,
            trace_id=trace_id,
        )

    # Enforce conflict-only lock check before committing discovered Phase-2 COI lock
    added_coi = dict(mutations.get("added_coi_locks", {}))
    if effect.decision == "Allow" and has_coi_conflict_pure(
        state,
        remaining_active_inflight,
        added_coi,
        zone_to_coi,
        added_observed_zones=list(mutations.get("added_observed_zones", [])),
    ):
        state.state_version += 1
        state.is_locked = True
        return _append_deny_and_upsert(
            backend,
            state,
            entry_signer,
            entry_id=outcome_entry_id,
            scope_id=scope_id,
            action_kind=action_kind,
            code=DenialCode.POST_RESPONSE_ZONE_VIOLATION,
            tool_id=tool_id,
            zone_id=None,
            bundle_epoch=bundle_epoch,
            manifest_digest=manifest_digest,
            enforcement_mode=enforcement_mode,
            rule_ids=[f"kest:invariant:{DenialCode.POST_RESPONSE_ZONE_VIOLATION.value}"],
            payload_sha256=payload_sha256,
            now_utc=now_utc,
            extra_parent_hashes=extra_parent_hashes,
            witnessed_peer=witnessed_peer,
            receipt_finalizer=receipt_finalizer,
            trace_id=trace_id,
        )

    state.state_version += 1
    _apply_state_mutations(state, mutations)
    event_kind = "SHADOW_WOULD_DENY" if effect.decision == "ShadowAllow" else "OUTCOME"
    denial_str = effect.denial_code.value if effect.denial_code is not None else None
    entry_sha256, root_hash = _append_signed_entry(
        backend,
        state,
        entry_signer,
        entry_id=outcome_entry_id,
        scope_id=scope_id,
        event_kind=event_kind,
        action_kind=action_kind,
        denial_code=denial_str,
        tool_id=tool_id,
        zone_id=next(iter(added_coi.values()), None),
        bundle_epoch=bundle_epoch,
        manifest_digest=manifest_digest,
        enforcement_mode=enforcement_mode,
        matched_cedar_rule_ids=matched_rules,
        payload_sha256=payload_sha256,
        approval_jti=None,
        approver_kid=None,
        witnessed_peer=witnessed_peer,
        now_utc=now_utc,
        extra_parent_hashes=extra_parent_hashes,
        trace_id=trace_id,
    )
    signed_receipt: str | None = None
    if receipt_finalizer is not None:
        signed_receipt = receipt_finalizer(
            state.session_id,
            outcome_entry_id,
            entry_sha256,
            effect.decision,
            denial_str,
            state.is_locked,
        )
    backend.upsert_session(state)
    backend.delete_unpersisted_handoff_head(state.session_id)
    return CommitResult(
        entry_id=outcome_entry_id,
        seq=state.next_seq - 1,
        root_hash=root_hash,
        tip_hash=state.tip_hash,
        state_version=state.state_version,
        bundle_epoch=bundle_epoch,
        decision=effect.decision,
        denial_code=denial_str,
        signed_receipt=signed_receipt,
    )


def tx_commit_handoff_or_return(
    backend: TxBackend,
    *,
    snapshot: SessionSnapshotData,
    effect: KernelEffect,
    entry_signer: EntrySigner,
    now_utc: int,
    entry_id: str,
    scope_id: str,
    action_kind: str,
    payload_sha256: str,
    bundle_epoch: int,
    revocation_epoch: int,
    manifest_digest: str,
    enforcement_mode: str,
    zone_to_coi: dict[str, str],
    session_ttl_seconds: int,
    extra_parent_hashes: list[str] | None = None,
    witnessed_peer: dict[str, str] | None = None,
    trace_id: str = "",
    max_quarantined_returns: int | None = None,
    max_quarantined_return_bytes: int | None = None,
    lineage_finalizer: Callable[[str, int, set[str], dict[str, str]], str] | None = None,
) -> tuple[CommitResult, StoredSessionState, str | None]:
    allow_unseen_handoff = action_kind in ("HandoffIn", "McpCall")
    backend.lazy_prune(now_utc)
    state = backend.get_session(snapshot.session_id)
    is_new_session = state is None
    unpersisted_head: tuple[str, int, str] | None = None
    ledger_head: tuple[int, str | None] = (0, None)
    if state is None:
        _validate_unseen_session_admission(
            backend,
            snapshot.session_id,
            now_utc,
            session_ttl_seconds=session_ttl_seconds,
            allow_unseen_handoff=allow_unseen_handoff,
            entry_id=entry_id,
            trace_id=trace_id,
        )
        state, unpersisted_head, ledger_head = _hydrate_new_stored_session(
            backend,
            snapshot,
            session_ttl_seconds=session_ttl_seconds,
            now_utc=now_utc,
            entry_id=entry_id,
            trace_id=trace_id,
        )
        if (
            action_kind not in ("HandoffIn", "McpCall")
            and not snapshot.session_id.startswith("mcp:")
            and parse_generated_session_created_utc(snapshot.session_id) is None
        ):
            check_optional_row_cap_pure(
                backend.count_session_tombstones(),
                _backend_max_tombstone_rows(backend),
                entry_id=entry_id,
                trace_id=trace_id,
                detail="session tombstones table saturated",
            )
    else:
        inflight_all = backend.get_inflight(snapshot.session_id)
        if now_utc > state.expires_at_utc and not inflight_all:
            raise KestDeniedError(
                DenialCode.SESSION_LOCKED,
                entry_id,
                trace_id,
                "session expired and sealed",
            )
        state.expires_at_utc = now_utc + session_ttl_seconds

    persist_deny = not (is_new_session and action_kind in ("HandoffIn", "McpCall"))
    is_new_unseen_chain = is_new_session and unpersisted_head is None and ledger_head == (0, None)
    active_inflight = _apply_expired_lease_recovery(
        backend, state, entry_signer, now_utc=now_utc, zone_to_coi=zone_to_coi
    )
    mutations = json.loads(effect.state_mutations_json)
    matched_rules = list(effect.matched_cedar_rule_ids)

    max_be, max_re = backend.get_epoch_watermarks()
    if is_bundle_rollback_pure(bundle_epoch, revocation_epoch, max_be, max_re):
        return (
            _append_deny_and_upsert(
                backend,
                state,
                entry_signer,
                entry_id=entry_id,
                scope_id=scope_id,
                action_kind=action_kind,
                code=DenialCode.BUNDLE_ROLLBACK_DETECTED,
                tool_id=None,
                zone_id=None,
                bundle_epoch=bundle_epoch,
                manifest_digest=manifest_digest,
                enforcement_mode=enforcement_mode,
                rule_ids=[f"kest:invariant:{DenialCode.BUNDLE_ROLLBACK_DETECTED.value}"],
                payload_sha256=payload_sha256,
                now_utc=now_utc,
                persist_session=persist_deny,
                is_new_unseen_chain=is_new_unseen_chain,
                session_ttl_seconds=session_ttl_seconds,
                trace_id=trace_id,
            ),
            state,
            None,
        )

    if effect.decision == "Deny":
        code = effect.denial_code or DenialCode.CEDAR_DEFAULT_DENY
        apply_deny_state_mutations_pure(state, mutations)
        return (
            _append_deny_and_upsert(
                backend,
                state,
                entry_signer,
                entry_id=entry_id,
                scope_id=scope_id,
                action_kind=action_kind,
                code=code,
                tool_id=None,
                zone_id=None,
                bundle_epoch=bundle_epoch,
                manifest_digest=manifest_digest,
                enforcement_mode=enforcement_mode,
                rule_ids=matched_rules,
                payload_sha256=payload_sha256,
                now_utc=now_utc,
                persist_session=persist_deny,
                is_new_unseen_chain=is_new_unseen_chain,
                session_ttl_seconds=session_ttl_seconds,
                trace_id=trace_id,
            ),
            state,
            None,
        )

    if state.is_locked:
        return (
            _append_deny_and_upsert(
                backend,
                state,
                entry_signer,
                entry_id=entry_id,
                scope_id=scope_id,
                action_kind=action_kind,
                code=DenialCode.SESSION_LOCKED,
                tool_id=None,
                zone_id=None,
                bundle_epoch=bundle_epoch,
                manifest_digest=manifest_digest,
                enforcement_mode=enforcement_mode,
                rule_ids=[f"kest:invariant:{DenialCode.SESSION_LOCKED.value}"],
                payload_sha256=payload_sha256,
                now_utc=now_utc,
                persist_session=persist_deny,
                is_new_unseen_chain=is_new_unseen_chain,
                session_ttl_seconds=session_ttl_seconds,
                trace_id=trace_id,
            ),
            state,
            None,
        )

    if action_kind in ("HandoffIn", "McpCall") and has_coi_conflict_pure(
        state,
        active_inflight,
        dict(mutations.get("added_coi_locks", {})),
        zone_to_coi,
        added_observed_zones=list(mutations.get("added_observed_zones", [])),
    ):
        return (
            _append_deny_and_upsert(
                backend,
                state,
                entry_signer,
                entry_id=entry_id,
                scope_id=scope_id,
                action_kind=action_kind,
                code=DenialCode.CHINESE_WALL_CONFLICT,
                tool_id=None,
                zone_id=None,
                bundle_epoch=bundle_epoch,
                manifest_digest=manifest_digest,
                enforcement_mode=enforcement_mode,
                rule_ids=[f"kest:invariant:{DenialCode.CHINESE_WALL_CONFLICT.value}"],
                payload_sha256=payload_sha256,
                now_utc=now_utc,
                persist_session=persist_deny,
                is_new_unseen_chain=is_new_unseen_chain,
                session_ttl_seconds=session_ttl_seconds,
                trace_id=trace_id,
            ),
            state,
            None,
        )

    if action_kind == "ResultReturn" and exceeds_result_return_quota_pure(
        state, mutations, max_quarantined_returns, max_quarantined_return_bytes
    ):
        return (
            _append_deny_and_upsert(
                backend,
                state,
                entry_signer,
                entry_id=entry_id,
                scope_id=scope_id,
                action_kind=action_kind,
                code=DenialCode.UPWARD_TAINT_REJECTED,
                tool_id=None,
                zone_id=None,
                bundle_epoch=bundle_epoch,
                manifest_digest=manifest_digest,
                enforcement_mode=enforcement_mode,
                rule_ids=[f"kest:invariant:{DenialCode.UPWARD_TAINT_REJECTED.value}"],
                payload_sha256=payload_sha256,
                now_utc=now_utc,
                trace_id=trace_id,
            ),
            state,
            None,
        )

    pending_pop_jti: tuple[str, int] | None = None
    if effect.consumed_pop_jti is not None:
        jti_str, jti_exp = effect.consumed_pop_jti
        if backend.is_jti_consumed("pop", jti_str, now_utc):
            return (
                _append_deny_and_upsert(
                    backend,
                    state,
                    entry_signer,
                    entry_id=entry_id,
                    scope_id=scope_id,
                    action_kind=action_kind,
                    code=DenialCode.TOKEN_ROLLBACK_DETECTED,
                    tool_id=None,
                    zone_id=None,
                    bundle_epoch=bundle_epoch,
                    manifest_digest=manifest_digest,
                    enforcement_mode=enforcement_mode,
                    rule_ids=[f"kest:invariant:{DenialCode.TOKEN_ROLLBACK_DETECTED.value}"],
                    payload_sha256=payload_sha256,
                    now_utc=now_utc,
                    persist_session=persist_deny,
                    is_new_unseen_chain=is_new_unseen_chain,
                    session_ttl_seconds=session_ttl_seconds,
                    trace_id=trace_id,
                ),
                state,
                None,
            )
        pending_pop_jti = (jti_str, jti_exp)

    if is_new_session and parse_generated_session_created_utc(snapshot.session_id) is None:
        check_optional_row_cap_pure(
            backend.count_session_tombstones(),
            _backend_max_tombstone_rows(backend),
            entry_id=entry_id,
            trace_id=trace_id,
            detail="session tombstones table saturated",
        )

    jws, outcome_sha256, seq, parent_hashes = _sign_entry_jws(
        state,
        entry_signer,
        entry_id=entry_id,
        scope_id=scope_id,
        event_kind="OUTCOME",
        action_kind=action_kind,
        denial_code=None,
        tool_id=None,
        zone_id=None,
        bundle_epoch=bundle_epoch,
        manifest_digest=manifest_digest,
        enforcement_mode=enforcement_mode,
        matched_cedar_rule_ids=matched_rules,
        payload_sha256=payload_sha256,
        approval_jti=None,
        approver_kid=None,
        witnessed_peer=witnessed_peer,
        now_utc=now_utc,
        extra_parent_hashes=extra_parent_hashes,
    )

    signed_lineage: str | None = None
    if lineage_finalizer is not None:
        live_taints = _collect_lineage_taints(
            state.scope_taints, state.scope_parents, active_inflight, scope_id
        )
        for added_t in mutations.get("added_scope_taints", {}).get(scope_id, []):
            live_taints.add(added_t)
        live_coi_locks = dict(state.coi_locks)
        for grp, zone in mutations.get("added_coi_locks", {}).items():
            live_coi_locks.setdefault(str(grp), str(zone))
        for rec in active_inflight:
            by_grp: dict[str, set[str]] = {}
            for z in rec.worst_zones:
                grp = zone_to_coi.get(z)
                if grp is not None:
                    by_grp.setdefault(grp, set()).add(z)
            for grp, zones in by_grp.items():
                if len(zones) == 1 and grp not in live_coi_locks:
                    live_coi_locks[grp] = next(iter(zones))
        signed_lineage = lineage_finalizer(
            outcome_sha256, state.state_version + 1, live_taints, live_coi_locks
        )
        if len(signed_lineage.encode("utf-8")) > 2048:
            return (
                _append_deny_and_upsert(
                    backend,
                    state,
                    entry_signer,
                    entry_id=entry_id,
                    scope_id=scope_id,
                    action_kind=action_kind,
                    code=DenialCode.MANIFEST_CEILING_EXCEEDED,
                    tool_id=None,
                    zone_id=None,
                    bundle_epoch=bundle_epoch,
                    manifest_digest=manifest_digest,
                    enforcement_mode=enforcement_mode,
                    rule_ids=[f"kest:invariant:{DenialCode.MANIFEST_CEILING_EXCEEDED.value}"],
                    payload_sha256=payload_sha256,
                    now_utc=now_utc,
                    trace_id=trace_id,
                ),
                state,
                None,
            )

    if pending_pop_jti is not None:
        jti_str, jti_exp = pending_pop_jti
        backend.insert_consumed_jti(
            "pop", jti_str, state.session_id, max(jti_exp + 60, now_utc + 60)
        )

    state.state_version += 1
    _apply_state_mutations(state, mutations)
    backend.set_epoch_watermarks(
        max(max_be, bundle_epoch),
        max(max_re, revocation_epoch),
        now_utc,
    )
    _, root_hash = _commit_signed_entry_record(
        backend,
        state,
        entry_id=entry_id,
        event_kind="OUTCOME",
        denial_code=None,
        now_utc=now_utc,
        jws=jws,
        entry_sha256=outcome_sha256,
        seq=seq,
        parent_hashes=parent_hashes,
        trace_id=trace_id,
    )
    backend.upsert_session(state)
    backend.delete_unpersisted_handoff_head(state.session_id)
    res = CommitResult(
        entry_id=entry_id,
        seq=state.next_seq - 1,
        root_hash=root_hash,
        tip_hash=state.tip_hash,
        state_version=state.state_version,
        bundle_epoch=bundle_epoch,
        decision=effect.decision,
        denial_code=None,
    )
    return res, state, signed_lineage
