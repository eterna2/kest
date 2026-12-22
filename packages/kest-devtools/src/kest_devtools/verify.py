from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import re
import sqlite3
import stat
import time
import uuid
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypeGuard

import kest_kernel
from kest_runtime.errors import parse_kernel_value_error
from kest_runtime.stores._postgres_schema import validate_pg_schema_name
from kest_runtime.stores._scrub import scrub_store_error

from kest_devtools.keygen import DevtoolsUsageError

_TEMP_DB_RE = re.compile(r"\.db\.tmp(?:\.|$)")
_SEGMENT_GEN_RE = re.compile(r"(?:^|-)gen-(\d{6})(?:-|\.db$)")
_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_ENV_VAR_NAME_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]*\Z")
_JSONL_LEDGER_REQUIRED_KEYS: tuple[str, ...] = (
    "entry_id",
    "agent_id",
    "session_id",
    "seq",
    "parent_hashes_json",
    "event_kind",
    "denial_code",
    "entry_sha256",
    "jws_compact",
    "created_at_utc",
)
_JSONL_STATE_REQUIRED_KEYS: tuple[str, ...] = (
    "agent_id",
    "session_id",
    "next_seq",
    "tip_hash",
    "expires_at_utc",
    "root_hash",
)
_JSONL_HANDOFF_REQUIRED_KEYS: tuple[str, ...] = (
    "agent_id",
    "session_id",
    "root_hash",
    "next_seq",
    "tip_hash",
    "expires_at_utc",
)
_JSONL_EXPLAIN_STATE_REQUIRED_KEYS: tuple[str, ...] = (
    *_JSONL_STATE_REQUIRED_KEYS,
    "scope_taints_json",
    "coi_locks_json",
    "state_version",
)
_SIGNED_SEGMENT_META_FIELDS: tuple[str, ...] = (
    "generation",
    "segment_id",
    "store_id",
    "agent_id",
    "worker_instance_id",
    "prev_generation",
    "prev_segment_id",
    "prev_segment_sha256",
    "entry_count",
    "min_created_at_utc",
    "max_created_at_utc",
    "merkle_entries_digest",
    "sealed_at_utc",
)


@dataclass(frozen=True)
class _SegmentInspection:
    path: Path
    has_table: bool
    meta_rows: list[dict[str, Any]]
    actual_entry_count: int
    actual_min_created_at_utc: int | None
    actual_max_created_at_utc: int | None
    raw_entry_sha256s: list[Any]


@dataclass(frozen=True)
class StreamSegmentValidation:
    ordered_files: list[Path]
    has_segment_meta: bool
    first_generation: int | None
    failures: list[dict[str, Any]]


@dataclass
class _WitnessGroup:
    label: str
    inspections: list[_SegmentInspection]


def _is_temp_db_filename(name: str) -> bool:
    return name.endswith(".tmp") or _TEMP_DB_RE.search(name) is not None


def _is_strict_int(value: Any) -> TypeGuard[int]:
    return isinstance(value, int) and not isinstance(value, bool)


def _values_equal_strict(left: Any, right: Any) -> bool:
    if isinstance(left, bool) != isinstance(right, bool):
        return False
    return bool(left == right)


def discover_segment_files(path: Path) -> list[Path]:
    """Resolve a ledger file or directory into sorted segment SQLite `.db` files."""
    if path.is_file():
        if _is_temp_db_filename(path.name):
            raise DevtoolsUsageError(f"Refusing temporary SQLite ledger file: {path}")
        return [path]
    if path.is_dir():
        files = sorted(
            (p for p in path.rglob("*.db") if p.is_file() and not _is_temp_db_filename(p.name)),
            key=lambda p: p.as_posix(),
        )
        if not files:
            raise DevtoolsUsageError(f"No SQLite ledger (.db) files found in directory: {path}")
        return files
    raise DevtoolsUsageError(f"Ledger SQLite path not found: {path}")


def build_readonly_sqlite_uri(db_path: Path) -> str:
    """Build a read-only SQLite URI, enabling immutable=1 only for proven sealed segments."""
    resolved = db_path.resolve()
    base_uri = resolved.as_uri()
    ro_uri = f"{base_uri}?mode=ro"

    try:
        with resolved.open("rb") as fh:
            header = fh.read(20)
    except OSError:
        return ro_uri

    if len(header) < 20 or header[18:20] != b"\x01\x01":
        return ro_uri

    if Path(f"{resolved}-wal").exists() or Path(f"{resolved}-journal").exists():
        return ro_uri

    if (resolved.parent / ".kest.lock").exists():
        return ro_uri

    current_path = resolved.parent / "CURRENT"
    if not current_path.is_file():
        return ro_uri

    try:
        current_raw = current_path.read_text(encoding="utf-8")
        current_data = json.loads(current_raw)
        if not isinstance(current_data, dict):
            return ro_uri
        active_gen = current_data["active_generation"]
        active_file = current_data["active_file"]
    except (OSError, ValueError, KeyError, TypeError):
        return ro_uri

    if (
        not _is_strict_int(active_gen)
        or not isinstance(active_file, str)
        or active_file == resolved.name
    ):
        return ro_uri

    match = _SEGMENT_GEN_RE.search(resolved.name)
    if match is None or int(match.group(1)) >= active_gen:
        return ro_uri

    return f"{base_uri}?mode=ro&immutable=1"


def _sha256_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65_536)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def _compute_merkle_entries_digest(raw_shas: Sequence[Any]) -> tuple[str | None, str | None]:
    if not raw_shas:
        return hashlib.sha256(b"").hexdigest(), None
    validated: list[str] = []
    for idx, raw in enumerate(raw_shas):
        if not isinstance(raw, str):
            return None, f"ledger_entries row #{idx} has non-string entry_sha256"
        try:
            raw.encode("ascii")
        except UnicodeEncodeError:
            return None, f"ledger_entries row #{idx} has non-ASCII entry_sha256"
        if _HEX64_RE.fullmatch(raw) is None:
            return (
                None,
                (
                    f"ledger_entries row #{idx} has invalid entry_sha256 "
                    "(must be 64 lowercase ASCII hex chars)"
                ),
            )
        validated.append(raw)
    try:
        payload = "\n".join(validated).encode("ascii")
    except UnicodeEncodeError:
        return None, "ledger_entries contains non-ASCII entry_sha256"
    return hashlib.sha256(payload).hexdigest(), None


def _inspect_segment_file(db_path: Path) -> _SegmentInspection:
    if not db_path.is_file():
        raise DevtoolsUsageError(f"Ledger SQLite file not found: {db_path}")
    uri = build_readonly_sqlite_uri(db_path)
    try:
        with contextlib.closing(sqlite3.connect(uri, uri=True)) as conn:
            table_exists = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'segment_meta'"
            ).fetchone()
            if table_exists is None:
                return _SegmentInspection(
                    path=db_path,
                    has_table=False,
                    meta_rows=[],
                    actual_entry_count=0,
                    actual_min_created_at_utc=None,
                    actual_max_created_at_utc=None,
                    raw_entry_sha256s=[],
                )
            raw_meta = conn.execute(
                "SELECT generation, segment_id, store_id, agent_id, worker_instance_id, "
                "prev_generation, prev_segment_id, prev_segment_sha256, entry_count, "
                "min_created_at_utc, max_created_at_utc, merkle_entries_digest, "
                "sealed_at_utc, seal_jws "
                "FROM segment_meta"
            ).fetchall()
            meta_rows: list[dict[str, Any]] = [
                {
                    "generation": row[0],
                    "segment_id": row[1],
                    "store_id": row[2],
                    "agent_id": row[3],
                    "worker_instance_id": row[4],
                    "prev_generation": row[5],
                    "prev_segment_id": row[6],
                    "prev_segment_sha256": row[7],
                    "entry_count": row[8],
                    "min_created_at_utc": row[9],
                    "max_created_at_utc": row[10],
                    "merkle_entries_digest": row[11],
                    "sealed_at_utc": row[12],
                    "seal_jws": row[13],
                }
                for row in raw_meta
            ]
            if not meta_rows:
                return _SegmentInspection(
                    path=db_path,
                    has_table=True,
                    meta_rows=[],
                    actual_entry_count=0,
                    actual_min_created_at_utc=None,
                    actual_max_created_at_utc=None,
                    raw_entry_sha256s=[],
                )
            entry_rows = conn.execute(
                "SELECT entry_sha256, created_at_utc FROM ledger_entries "
                "ORDER BY session_id ASC, seq ASC"
            ).fetchall()
    except sqlite3.Error as exc:
        raise DevtoolsUsageError(f"Failed reading SQLite ledger {db_path}: {exc}") from exc

    raw_shas: list[Any] = []
    min_ts: int | None = None
    max_ts: int | None = None
    for er in entry_rows:
        raw_shas.append(er[0])
        ts = er[1]
        if not _is_strict_int(ts):
            raise DevtoolsUsageError(
                f"Corrupt non-integer 'created_at_utc' in SQLite ledger {db_path}: {ts!r}"
            )
        ts_int = int(ts)
        if min_ts is None or ts_int < min_ts:
            min_ts = ts_int
        if max_ts is None or ts_int > max_ts:
            max_ts = ts_int

    return _SegmentInspection(
        path=db_path,
        has_table=True,
        meta_rows=meta_rows,
        actual_entry_count=len(entry_rows),
        actual_min_created_at_utc=min_ts,
        actual_max_created_at_utc=max_ts,
        raw_entry_sha256s=raw_shas,
    )


def _segment_failure(
    *,
    entry_id: str,
    seq: int,
    reason: str,
    prefix: str,
) -> dict[str, Any]:
    return {
        "session_id": "",
        "entry_id": entry_id,
        "seq": seq,
        "reason": f"{prefix}{reason}",
    }


def _validate_stream_segments(
    inspections: Sequence[_SegmentInspection],
    *,
    trust_bundle_json: str,
    allow_archived_prefix: bool,
    ledger_label: str | None = None,
) -> StreamSegmentValidation:
    prefix = f"{ledger_label}: " if ledger_label else ""
    with_meta = [insp for insp in inspections if insp.meta_rows]
    without_meta = [insp for insp in inspections if not insp.meta_rows]

    if not with_meta:
        return StreamSegmentValidation(
            ordered_files=[insp.path for insp in inspections],
            has_segment_meta=False,
            first_generation=None,
            failures=[],
        )

    failures: list[dict[str, Any]] = []
    for insp in without_meta:
        failures.append(
            _segment_failure(
                entry_id=f"segment:{insp.path.name}",
                seq=0,
                reason=f"segment file '{insp.path.name}' is missing segment_meta row in a rotated stream",
                prefix=prefix,
            )
        )

    valid_gen_segments: list[tuple[int, _SegmentInspection, dict[str, Any]]] = []
    invalid_gen_files: list[Path] = []
    for insp in with_meta:
        if len(insp.meta_rows) != 1:
            failures.append(
                _segment_failure(
                    entry_id=f"segment:{insp.path.name}",
                    seq=0,
                    reason=(
                        f"segment file '{insp.path.name}' has {len(insp.meta_rows)} "
                        "segment_meta rows (expected 1)"
                    ),
                    prefix=prefix,
                )
            )
        meta = insp.meta_rows[0]
        raw_gen = meta.get("generation")
        if not _is_strict_int(raw_gen) or int(raw_gen) < 1:
            failures.append(
                _segment_failure(
                    entry_id=f"segment:{insp.path.name}",
                    seq=0,
                    reason=f"segment file '{insp.path.name}' has invalid generation {raw_gen!r}",
                    prefix=prefix,
                )
            )
            invalid_gen_files.append(insp.path)
            continue
        valid_gen_segments.append((int(raw_gen), insp, meta))

    valid_gen_segments.sort(key=lambda item: (item[0], item[1].path.as_posix()))

    if not valid_gen_segments:
        return StreamSegmentValidation(
            ordered_files=[insp.path for insp in inspections],
            has_segment_meta=True,
            first_generation=None,
            failures=failures,
        )

    first_generation = valid_gen_segments[0][0]

    # Rule 2: require generation 1 prefix unless allow_archived_prefix=True
    if first_generation != 1 and not allow_archived_prefix:
        first_insp = valid_gen_segments[0][1]
        failures.append(
            _segment_failure(
                entry_id=f"segment:{first_insp.path.name}",
                seq=first_generation,
                reason=(
                    f"missing generation 1 prefix (first segment is generation {first_generation}); "
                    "pass --allow-archived-prefix if earlier generations were archived"
                ),
                prefix=prefix,
            )
        )

    # Rule 1: contiguous generation numbers without duplicates or gaps
    for idx in range(1, len(valid_gen_segments)):
        prev_gen, prev_insp, _ = valid_gen_segments[idx - 1]
        cur_gen, cur_insp, _ = valid_gen_segments[idx]
        if cur_gen == prev_gen:
            failures.append(
                _segment_failure(
                    entry_id=f"segment:{cur_insp.path.name}",
                    seq=cur_gen,
                    reason=(
                        f"duplicate segment generation {cur_gen} "
                        f"({prev_insp.path.name} and {cur_insp.path.name})"
                    ),
                    prefix=prefix,
                )
            )
        elif cur_gen != prev_gen + 1:
            failures.append(
                _segment_failure(
                    entry_id=f"segment:{cur_insp.path.name}",
                    seq=cur_gen,
                    reason=f"missing segment generation(s) between {prev_gen} and {cur_gen}",
                    prefix=prefix,
                )
            )

    expected_store_id: str | None = None
    expected_agent_id: str | None = None
    total_segments = len(valid_gen_segments)

    for idx, (gen, insp, meta) in enumerate(valid_gen_segments):
        seg_label = str(meta.get("segment_id") or insp.path.name)
        is_final = idx == total_segments - 1
        seal_jws = meta.get("seal_jws")
        has_seal = isinstance(seal_jws, str) and bool(seal_jws.strip())

        if seal_jws is not None and not has_seal:
            failures.append(
                _segment_failure(
                    entry_id=f"segment:{seg_label}",
                    seq=gen,
                    reason=f"segment generation {gen} ({insp.path.name}) has invalid empty/non-string seal_jws",
                    prefix=prefix,
                )
            )

        # Rule 3: all non-final segments must be sealed
        if not is_final and not has_seal:
            failures.append(
                _segment_failure(
                    entry_id=f"segment:{seg_label}",
                    seq=gen,
                    reason=f"non-final segment generation {gen} ({insp.path.name}) is unsealed (seal_jws is NULL)",
                    prefix=prefix,
                )
            )

        # Constant store_id and non-empty agent_id across the entire chain
        seg_store_id = meta.get("store_id")
        if not isinstance(seg_store_id, str) or not seg_store_id.strip():
            failures.append(
                _segment_failure(
                    entry_id=f"segment:{seg_label}",
                    seq=gen,
                    reason=f"segment generation {gen} ({insp.path.name}) has empty or non-string store_id",
                    prefix=prefix,
                )
            )
        elif expected_store_id is None:
            expected_store_id = seg_store_id
        elif seg_store_id != expected_store_id:
            failures.append(
                _segment_failure(
                    entry_id=f"segment:{seg_label}",
                    seq=gen,
                    reason=(
                        f"segment generation {gen} ({insp.path.name}) store_id '{seg_store_id}' "
                        f"does not match stream store_id '{expected_store_id}'"
                    ),
                    prefix=prefix,
                )
            )

        seg_agent_id = meta.get("agent_id")
        if not isinstance(seg_agent_id, str) or not seg_agent_id.strip():
            failures.append(
                _segment_failure(
                    entry_id=f"segment:{seg_label}",
                    seq=gen,
                    reason=f"segment generation {gen} ({insp.path.name}) has empty or non-string agent_id",
                    prefix=prefix,
                )
            )
        elif expected_agent_id is None:
            expected_agent_id = seg_agent_id
        elif seg_agent_id != expected_agent_id:
            failures.append(
                _segment_failure(
                    entry_id=f"segment:{seg_label}",
                    seq=gen,
                    reason=(
                        f"segment generation {gen} ({insp.path.name}) agent_id '{seg_agent_id}' "
                        f"does not match stream agent_id '{expected_agent_id}'"
                    ),
                    prefix=prefix,
                )
            )

        # Canonical segment_id check (covers unsealed tail as well)
        if isinstance(seg_store_id, str) and seg_store_id.strip():
            expected_seg_id = f"{seg_store_id}-gen-{gen:06d}"
            if meta.get("segment_id") != expected_seg_id:
                failures.append(
                    _segment_failure(
                        entry_id=f"segment:{seg_label}",
                        seq=gen,
                        reason=(
                            f"segment_id {meta.get('segment_id')!r} does not match "
                            f"expected '{expected_seg_id}'"
                        ),
                        prefix=prefix,
                    )
                )

        # Rule 4: cryptographic verification and aggregate cross-checks for every sealed segment
        if isinstance(seal_jws, str) and bool(seal_jws.strip()):
            try:
                claims_raw = kest_kernel.verify_segment_meta(trust_bundle_json, seal_jws)
                claims = dict(json.loads(claims_raw))
            except (ValueError, json.JSONDecodeError) as exc:
                failures.append(
                    _segment_failure(
                        entry_id=f"segment:{seg_label}",
                        seq=gen,
                        reason=f"segment_meta seal_jws verification failed: {exc}",
                        prefix=prefix,
                    )
                )
            else:
                mismatched_cols = [
                    field
                    for field in _SIGNED_SEGMENT_META_FIELDS
                    if not _values_equal_strict(meta.get(field), claims.get(field))
                ]
                if mismatched_cols:
                    failures.append(
                        _segment_failure(
                            entry_id=f"segment:{seg_label}",
                            seq=gen,
                            reason=(
                                "SQLite segment_meta column mismatch "
                                f"({', '.join(mismatched_cols)}) vs signed seal_jws"
                            ),
                            prefix=prefix,
                        )
                    )

                if not _values_equal_strict(insp.actual_entry_count, claims.get("entry_count")):
                    failures.append(
                        _segment_failure(
                            entry_id=f"segment:{seg_label}",
                            seq=gen,
                            reason=(
                                f"ledger_entries count {insp.actual_entry_count} does not match "
                                f"signed segment_meta entry_count {claims.get('entry_count')!r}"
                            ),
                            prefix=prefix,
                        )
                    )
                if not _values_equal_strict(
                    insp.actual_min_created_at_utc, claims.get("min_created_at_utc")
                ):
                    failures.append(
                        _segment_failure(
                            entry_id=f"segment:{seg_label}",
                            seq=gen,
                            reason=(
                                f"ledger_entries min_created_at_utc {insp.actual_min_created_at_utc!r} "
                                f"does not match signed segment_meta {claims.get('min_created_at_utc')!r}"
                            ),
                            prefix=prefix,
                        )
                    )
                if not _values_equal_strict(
                    insp.actual_max_created_at_utc, claims.get("max_created_at_utc")
                ):
                    failures.append(
                        _segment_failure(
                            entry_id=f"segment:{seg_label}",
                            seq=gen,
                            reason=(
                                f"ledger_entries max_created_at_utc {insp.actual_max_created_at_utc!r} "
                                f"does not match signed segment_meta {claims.get('max_created_at_utc')!r}"
                            ),
                            prefix=prefix,
                        )
                    )

                computed_digest, digest_err = _compute_merkle_entries_digest(insp.raw_entry_sha256s)
                if digest_err is not None:
                    failures.append(
                        _segment_failure(
                            entry_id=f"segment:{seg_label}",
                            seq=gen,
                            reason=f"failed computing merkle_entries_digest: {digest_err}",
                            prefix=prefix,
                        )
                    )
                elif computed_digest != claims.get("merkle_entries_digest"):
                    failures.append(
                        _segment_failure(
                            entry_id=f"segment:{seg_label}",
                            seq=gen,
                            reason=(
                                "computed merkle_entries_digest does not match "
                                "signed segment_meta merkle_entries_digest"
                            ),
                            prefix=prefix,
                        )
                    )
        elif is_final and total_segments == 1:
            # Rule 5: single unsealed tail segment (never index segments[-2])
            prev_gen_col = meta.get("prev_generation")
            prev_id_col = meta.get("prev_segment_id")
            prev_sha_col = meta.get("prev_segment_sha256")
            if gen == 1:
                if prev_gen_col is not None or prev_id_col is not None or prev_sha_col is not None:
                    failures.append(
                        _segment_failure(
                            entry_id=f"segment:{seg_label}",
                            seq=gen,
                            reason=(
                                "unsealed generation 1 segment must have NULL "
                                "prev_generation, prev_segment_id, and prev_segment_sha256"
                            ),
                            prefix=prefix,
                        )
                    )
            else:
                expected_prev_id = (
                    f"{seg_store_id}-gen-{gen - 1:06d}"
                    if isinstance(seg_store_id, str) and seg_store_id.strip()
                    else None
                )
                if not _values_equal_strict(prev_gen_col, gen - 1):
                    failures.append(
                        _segment_failure(
                            entry_id=f"segment:{seg_label}",
                            seq=gen,
                            reason=(
                                f"unsealed segment generation {gen} prev_generation {prev_gen_col!r} "
                                f"does not match expected {gen - 1}"
                            ),
                            prefix=prefix,
                        )
                    )
                if expected_prev_id is not None and prev_id_col != expected_prev_id:
                    failures.append(
                        _segment_failure(
                            entry_id=f"segment:{seg_label}",
                            seq=gen,
                            reason=(
                                f"unsealed segment generation {gen} prev_segment_id {prev_id_col!r} "
                                f"does not match expected '{expected_prev_id}'"
                            ),
                            prefix=prefix,
                        )
                    )
                if not isinstance(prev_sha_col, str) or _HEX64_RE.fullmatch(prev_sha_col) is None:
                    failures.append(
                        _segment_failure(
                            entry_id=f"segment:{seg_label}",
                            seq=gen,
                            reason=(
                                f"unsealed segment generation {gen} prev_segment_sha256 must be "
                                "64 lowercase ASCII hex characters"
                            ),
                            prefix=prefix,
                        )
                    )

        # Rule 6: prev_* chain link & sealed file SHA-256 verification for every i > 0
        if idx > 0:
            prev_gen, prev_insp, prev_meta = valid_gen_segments[idx - 1]
            prev_seg_id = prev_meta.get("segment_id")
            if not _values_equal_strict(meta.get("prev_generation"), prev_gen):
                failures.append(
                    _segment_failure(
                        entry_id=f"segment:{seg_label}",
                        seq=gen,
                        reason=(
                            f"prev_generation {meta.get('prev_generation')!r} does not match "
                            f"previous segment generation {prev_gen}"
                        ),
                        prefix=prefix,
                    )
                )
            if meta.get("prev_segment_id") != prev_seg_id:
                failures.append(
                    _segment_failure(
                        entry_id=f"segment:{seg_label}",
                        seq=gen,
                        reason=(
                            f"prev_segment_id {meta.get('prev_segment_id')!r} does not match "
                            f"previous segment_id {prev_seg_id!r}"
                        ),
                        prefix=prefix,
                    )
                )
            try:
                prev_file_sha = _sha256_file(prev_insp.path)
            except OSError as exc:
                failures.append(
                    _segment_failure(
                        entry_id=f"segment:{seg_label}",
                        seq=gen,
                        reason=f"failed hashing previous segment '{prev_insp.path.name}': {exc}",
                        prefix=prefix,
                    )
                )
            else:
                if meta.get("prev_segment_sha256") != prev_file_sha:
                    failures.append(
                        _segment_failure(
                            entry_id=f"segment:{seg_label}",
                            seq=gen,
                            reason=(
                                f"prev_segment_sha256 does not match SHA-256 of "
                                f"previous segment '{prev_insp.path.name}'"
                            ),
                            prefix=prefix,
                        )
                    )

    ordered_files = (
        [insp.path for _, insp, _ in valid_gen_segments]
        + invalid_gen_files
        + [insp.path for insp in without_meta]
    )
    return StreamSegmentValidation(
        ordered_files=ordered_files,
        has_segment_meta=True,
        first_generation=first_generation,
        failures=failures,
    )


def resolve_and_validate_primary_ledger(
    ledger_path: Path | Sequence[Path],
    *,
    trust_bundle_json: str,
    allow_archived_prefix: bool = False,
) -> StreamSegmentValidation:
    """Discover, check multi-subdir store boundaries, and validate a primary ledger stream."""
    input_paths = [ledger_path] if isinstance(ledger_path, Path) else list(ledger_path)
    if not input_paths:
        raise DevtoolsUsageError("At least one --ledger path is required")

    discovered_files: list[Path] = []
    for raw_path in input_paths:
        discovered_files.extend(discover_segment_files(raw_path))

    inspections = [_inspect_segment_file(f) for f in discovered_files]

    if len(input_paths) == 1 and input_paths[0].is_dir():
        distinct_parents = {f.parent.resolve() for f in discovered_files}
        if len(distinct_parents) > 1:
            distinct_store_ids = {
                str(insp.meta_rows[0]["store_id"])
                for insp in inspections
                if insp.meta_rows
                and isinstance(insp.meta_rows[0].get("store_id"), str)
                and insp.meta_rows[0]["store_id"].strip()
            }
            if len(distinct_store_ids) > 1:
                stores_csv = ", ".join(sorted(distinct_store_ids))
                raise DevtoolsUsageError(
                    f"Directory {input_paths[0]} spans multiple subdirectories containing "
                    f"distinct store_ids ({stores_csv}); target a single stream directory "
                    "such as <archive_root>/<agent>/<store>/"
                )

    return _validate_stream_segments(
        inspections,
        trust_bundle_json=trust_bundle_json,
        allow_archived_prefix=allow_archived_prefix,
        ledger_label=None,
    )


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
    uri = build_readonly_sqlite_uri(db_path)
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
    require_agent_id: bool = False,
) -> tuple[list[dict[str, Any]], list[tuple[str, str, str, dict[str, Any]] | None]]:
    """Verify ledger_entries metadata columns match each row's JWS payload."""
    failures: list[dict[str, Any]] = []
    # Parallel per-row metadata: None means column check failed / unusable row
    verified_rows: list[tuple[str, str, str, dict[str, Any]] | None] = [None] * len(rows)
    seen_keys: set[tuple[str, str]] = set()
    prefix = f"{ledger_label}: " if ledger_label else ""

    for idx, row in enumerate(rows):
        raw_jws = row.get("jws_compact")
        if not isinstance(raw_jws, str) or not raw_jws:
            failures.append(
                {
                    "session_id": str(row.get("session_id", "")),
                    "entry_id": str(row.get("entry_id", f"index:{idx}")),
                    "seq": int(row["seq"]) if _is_strict_int(row.get("seq")) else 0,
                    "reason": f"{prefix}jws_compact column must be a non-empty string",
                }
            )
            continue
        jws = raw_jws
        computed_sha = hashlib.sha256(jws.encode("utf-8")).hexdigest()
        raw_sid = row.get("session_id")
        raw_eid = row.get("entry_id")
        raw_seq = row.get("seq")
        raw_created = row.get("created_at_utc")
        row_sid = str(raw_sid) if raw_sid is not None else ""
        row_eid = str(raw_eid) if raw_eid is not None else ""
        row_seq = raw_seq if _is_strict_int(raw_seq) else 0

        if require_agent_id:
            raw_aid = row.get("agent_id")
            if not isinstance(raw_aid, str) or not raw_aid.strip():
                failures.append(
                    {
                        "session_id": row_sid,
                        "entry_id": row_eid,
                        "seq": row_seq,
                        "reason": f"{prefix}agent_id column must be a non-empty string",
                    }
                )
                continue

        if not _is_strict_int(raw_seq) or raw_seq < 0 or not _is_strict_int(raw_created):
            failures.append(
                {
                    "session_id": row_sid,
                    "entry_id": row_eid,
                    "seq": row_seq,
                    "reason": f"{prefix}seq and created_at_utc columns must be strict integers (not bool)",
                }
            )
            continue

        if str(row["entry_sha256"]) != computed_sha:
            failures.append(
                {
                    "session_id": row_sid,
                    "entry_id": row_eid,
                    "seq": row_seq,
                    "reason": f"{prefix}entry_sha256 column does not match SHA-256(jws_compact)",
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
        if not _values_equal_strict(claims.get("entry_id"), raw_eid):
            mismatches.append("entry_id")
        if not _values_equal_strict(claims.get("session_id"), raw_sid):
            mismatches.append("session_id")
        if not _values_equal_strict(claims.get("seq"), raw_seq):
            mismatches.append("seq")
        if not _values_equal_strict(claims.get("event_kind"), row.get("event_kind")):
            mismatches.append("event_kind")
        if not _values_equal_strict(claims.get("denial_code"), row.get("denial_code")):
            mismatches.append("denial_code")
        if not _values_equal_strict(claims.get("created_at_utc"), raw_created):
            mismatches.append("created_at_utc")
        if not _values_equal_strict(claims.get("parent_hashes"), col_parents):
            mismatches.append("parent_hashes_json")

        if mismatches:
            failures.append(
                {
                    "session_id": row_sid,
                    "entry_id": row_eid,
                    "seq": row_seq,
                    "reason": (
                        f"{prefix}metadata column mismatch ({', '.join(mismatches)}) vs signed JWS"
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


def _group_witness_ledgers(witness_paths: Sequence[Path]) -> list[_WitnessGroup]:
    groups: list[_WitnessGroup] = []
    by_store_id: dict[str, int] = {}

    for w_arg in witness_paths:
        w_files = discover_segment_files(w_arg)
        for wf in w_files:
            insp = _inspect_segment_file(wf)
            if insp.meta_rows:
                raw_store_id = insp.meta_rows[0].get("store_id")
                if isinstance(raw_store_id, str) and raw_store_id.strip():
                    existing_idx = by_store_id.get(raw_store_id)
                    if existing_idx is not None:
                        groups[existing_idx].inspections.append(insp)
                    else:
                        by_store_id[raw_store_id] = len(groups)
                        groups.append(
                            _WitnessGroup(
                                label=f"{w_arg} (store_id={raw_store_id})",
                                inspections=[insp],
                            )
                        )
                    continue
            groups.append(_WitnessGroup(label=str(wf), inspections=[insp]))

    return groups


def verify_ledger_files(
    *,
    ledger_path: Path | Sequence[Path],
    trust_bundle_path: Path,
    witness_paths: Sequence[Path] = (),
    witness_pg_dsn_envs: Sequence[str] = (),
    witness_schema: str | None = None,
    witness_jsonl_paths: Sequence[Path] = (),
    witness_agent_ids: Sequence[str] = (),
    allow_archived_prefix: bool = False,
) -> tuple[dict[str, Any], int]:
    trust_bundle_json = validate_trust_bundle_file(trust_bundle_path)

    primary_seg = resolve_and_validate_primary_ledger(
        ledger_path,
        trust_bundle_json=trust_bundle_json,
        allow_archived_prefix=allow_archived_prefix,
    )
    primary_stream_allow_archived = allow_archived_prefix and (
        primary_seg.first_generation is not None and primary_seg.first_generation > 1
    )

    primary_rows: list[dict[str, Any]] = []
    for seg_file in primary_seg.ordered_files:
        primary_rows.extend(read_ledger_rows_readonly(seg_file))

    witness_groups = _group_witness_ledgers(witness_paths)
    witness_validations: list[StreamSegmentValidation] = []
    witness_rows_list: list[list[dict[str, Any]]] = []
    witness_allow_archived_flags: list[bool] = []
    witness_segment_failures: list[dict[str, Any]] = []
    extra_witness_labels: list[str] = []
    extra_witness_has_agent_id: list[bool] = []

    for w_group in witness_groups:
        w_seg = _validate_stream_segments(
            w_group.inspections,
            trust_bundle_json=trust_bundle_json,
            allow_archived_prefix=allow_archived_prefix,
            ledger_label=w_group.label,
        )
        witness_validations.append(w_seg)
        witness_segment_failures.extend(w_seg.failures)
        w_stream_allow_archived = allow_archived_prefix and (
            w_seg.first_generation is not None and w_seg.first_generation > 1
        )
        witness_allow_archived_flags.append(w_stream_allow_archived)
        w_rows: list[dict[str, Any]] = []
        for wf in w_seg.ordered_files:
            w_rows.extend(read_ledger_rows_readonly(wf))
        witness_rows_list.append(w_rows)
        extra_witness_labels.append(w_group.label)
        extra_witness_has_agent_id.append(False)

    # Cross-mode --witness-pg-dsn-env / --witness-jsonl support for SQLite primary ledgers
    if witness_pg_dsn_envs:
        try:
            eff_w_schema = validate_pg_schema_name(witness_schema or "kest")
        except ValueError as exc:
            raise DevtoolsUsageError(str(exc)) from exc
        validated_w_dsns = [
            (env_name, validate_env_var_name(env_name, "--witness-pg-dsn-env"))
            for env_name in witness_pg_dsn_envs
        ]
        psycopg_mod = _require_psycopg()
        for _env_name, w_dsn in validated_w_dsns:
            with _open_pg_readonly_conn(psycopg_mod, w_dsn) as w_conn:
                try:
                    wq, wparams = _pg_ledger_query_parts(
                        psycopg_mod, eff_w_schema, agent_ids=witness_agent_ids or None
                    )
                    by_agent: dict[str, list[dict[str, Any]]] = {}
                    for rd in _iter_pg_rows_server_cursor(w_conn, wq, wparams):
                        by_agent.setdefault(str(rd["agent_id"]), []).append(rd)
                    for w_aid, rows_for_aid in sorted(by_agent.items()):
                        witness_rows_list.append(rows_for_aid)
                        witness_allow_archived_flags.append(allow_archived_prefix)
                        extra_witness_labels.append(f"pg:{eff_w_schema}:{w_aid}")
                        extra_witness_has_agent_id.append(True)
                except psycopg_mod.Error as exc:
                    raise DevtoolsUsageError(
                        f"PostgreSQL witness query failed: {scrub_store_error(str(exc))}"
                    ) from exc

    for w_jpath in witness_jsonl_paths:
        by_agent_j: dict[str, list[dict[str, Any]]] = {}
        for j_aid, _j_sid, j_rows in _iter_session_slices(
            _iter_jsonl_dicts(
                w_jpath, label=str(w_jpath), required_keys=_JSONL_LEDGER_REQUIRED_KEYS
            ),
            enforce_sorted=True,
            source_label=str(w_jpath),
        ):
            if witness_agent_ids and j_aid not in witness_agent_ids:
                continue
            by_agent_j.setdefault(j_aid, []).extend(j_rows)
        for w_aid, rows_for_aid in sorted(by_agent_j.items()):
            witness_rows_list.append(rows_for_aid)
            witness_allow_archived_flags.append(allow_archived_prefix)
            extra_witness_labels.append(f"{w_jpath}:{w_aid}")
            extra_witness_has_agent_id.append(True)

    primary_jws = [str(r["jws_compact"]) for r in primary_rows]

    # Detect cross-partition (session_id, entry_id) SHA ambiguity before calling Rust
    # (Rust's witness_map.insert would otherwise overwrite earlier partitions with the last).
    ambiguous_cross_mode: set[tuple[str, str]] = set()
    shas_by_key: dict[tuple[str, str], dict[int, str]] = {}
    for w_idx, w_rows in enumerate(witness_rows_list):
        for wr in w_rows:
            k_pair = (str(wr.get("session_id", "")), str(wr.get("entry_id", "")))
            shas_by_key.setdefault(k_pair, {})[w_idx] = str(wr.get("entry_sha256", ""))
    for k_pair, part_shas in shas_by_key.items():
        if len(set(part_shas.values())) > 1:
            ambiguous_cross_mode.add(k_pair)

    witness_jws = [
        [
            str(r["jws_compact"])
            for r in wr
            if (str(r.get("session_id", "")), str(r.get("entry_id", "")))
            not in ambiguous_cross_mode
        ]
        for wr in witness_rows_list
    ]

    raw_report = kest_kernel.verify_ledger_chain(
        trust_bundle_json,
        primary_jws,
        witness_jws,
        allow_archived_prefix=primary_stream_allow_archived,
    )
    report: dict[str, Any] = dict(json.loads(raw_report))

    failures: list[dict[str, Any]] = list(primary_seg.failures)
    failures.extend(witness_segment_failures)
    failures.extend(list(report.get("failures", [])))
    witness_checks: list[dict[str, Any]] = []

    for check in list(report.get("witness_checks", [])):
        c_sid = str(check.get("session_id", ""))
        c_eid = str(check.get("witnessed_entry_id", ""))
        if (c_sid, c_eid) in ambiguous_cross_mode:
            witness_checks.append(
                {
                    "peer_ledger": None,
                    "session_id": c_sid,
                    "witnessed_entry_id": c_eid,
                    "verified": False,
                    "reason": (
                        "ambiguous peer witness entry across multiple agent_id partitions; "
                        "pass --witness-agent-id"
                    ),
                }
            )
            continue
        label = check.get("peer_ledger")
        if isinstance(label, str) and label.startswith("witness-"):
            try:
                idx = int(label.removeprefix("witness-"))
            except ValueError:
                witness_checks.append(check)
                continue
            if 0 <= idx < len(extra_witness_labels):
                check["peer_ledger"] = extra_witness_labels[idx]
        witness_checks.append(check)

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
        peer_str = extra_witness_labels[w_idx]
        w_jws = [str(r["jws_compact"]) for r in w_rows]
        w_require_aid = extra_witness_has_agent_id[w_idx]
        w_partition_signers: dict[str, tuple[str | None, str | None]] = {}

        # Independently verify each witness ledger's per-session seq continuity and Merkle DAG
        standalone_raw = kest_kernel.verify_ledger_chain(
            trust_bundle_json,
            w_jws,
            [],
            allow_archived_prefix=witness_allow_archived_flags[w_idx],
        )
        standalone_report = json.loads(standalone_raw)
        standalone_failures: list[dict[str, Any]] = list(standalone_report.get("failures", []))

        w_col_failures, w_row_info = check_row_column_consistency(
            w_rows, ledger_label=peer_str, require_agent_id=w_require_aid
        )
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
            if w_require_aid:
                w_aid_val = str(w_rows[row_idx].get("agent_id", ""))
                w_sig_fail = _check_issuer_kid_partition(
                    w_aid_val,
                    str(w_rows[row_idx]["jws_compact"]),
                    w_claims,
                    w_partition_signers,
                    session_id=sid,
                    entry_id=eid,
                    seq=int(w_rows[row_idx]["seq"]),
                    label_prefix=f"{peer_str}: ",
                )
                if w_sig_fail is not None:
                    failures.append(w_sig_fail)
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

    segment_chain_verified: bool | None
    if witness_segment_failures:
        segment_chain_verified = False
    elif primary_seg.has_segment_meta:
        segment_chain_verified = len(primary_seg.failures) == 0
    else:
        segment_chain_verified = None

    archived_prefix_sessions = 0
    if primary_stream_allow_archived:
        bad_primary_sids: set[str] = {
            str(f.get("session_id", "")) for f in failures if f.get("session_id")
        }
        min_seq_by_sid: dict[str, int] = {}
        for idx, info in enumerate(primary_row_info):
            if idx in bad_primary_idx or info is None:
                continue
            sid, _eid, _sha, _claims = info
            if (sid, _eid) in bad_primary_keys or sid in bad_primary_sids:
                continue
            raw_seq = _claims.get("seq")
            if _is_strict_int(raw_seq):
                prev = min_seq_by_sid.get(sid)
                if prev is None or raw_seq < prev:
                    min_seq_by_sid[sid] = raw_seq
        archived_prefix_sessions = sum(1 for ms in min_seq_by_sid.values() if ms > 0)

    merkle_verified = len(failures) == 0 and all(bool(w.get("verified")) for w in witness_checks)
    result = {
        "merkle_verified": merkle_verified,
        "verified_entries": int(report.get("verified_entries", 0)),
        "indeterminate_entries": int(report.get("indeterminate_entries", 0)),
        "sessions_verified": int(report.get("sessions_verified", 0)),
        "segments_verified": len(primary_seg.ordered_files),
        "segment_chain_verified": segment_chain_verified,
        "archived_prefix_sessions": archived_prefix_sessions,
        "completeness_scope": "intra_session_only",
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


# ---------------------------------------------------------------------------
# PostgreSQL & JSONL verification (v2.2 Spec 1)
# ---------------------------------------------------------------------------


def validate_env_var_name(env_name: str, flag: str) -> str:
    """Validate an environment variable name and return its non-empty value."""
    if _ENV_VAR_NAME_RE.fullmatch(env_name) is None:
        raise DevtoolsUsageError(
            f"{flag} must be a valid environment variable name matching ^[A-Za-z_][A-Za-z0-9_]*$, "
            f"got {env_name!r}"
        )
    value = os.environ.get(env_name, "").strip()
    if not value:
        raise DevtoolsUsageError(f"Environment variable {env_name!r} for {flag} is unset or empty")
    return value


def _require_psycopg() -> Any:
    try:
        import psycopg
    except ImportError as exc:
        raise DevtoolsUsageError(
            "Install kest-devtools[postgres] to use --pg-dsn-env or --witness-pg-dsn-env"
        ) from exc
    return psycopg


def _validate_regular_seekable_file(path: Path, label: str) -> None:
    try:
        st = os.stat(path)
    except OSError as exc:
        raise DevtoolsUsageError(f"{label} not found or unreadable: {path}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise DevtoolsUsageError(f"{label} must be a regular seekable file (no stdin/FIFO): {path}")
    try:
        with path.open("rb") as fh:
            if not fh.seekable():
                raise DevtoolsUsageError(f"{label} must be seekable: {path}")
    except OSError as exc:
        raise DevtoolsUsageError(f"{label} could not be opened: {path}") from exc


def _iter_jsonl_dicts(
    path: Path,
    *,
    label: str,
    required_keys: tuple[str, ...],
) -> Iterator[dict[str, Any]]:
    _validate_regular_seekable_file(path, label)
    try:
        with path.open("r", encoding="utf-8") as fh:
            for lineno, raw_line in enumerate(fh, start=1):
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except ValueError as exc:
                    raise DevtoolsUsageError(
                        f"Malformed JSON in {label} {path}:{lineno}: {exc}"
                    ) from exc
                if not isinstance(obj, dict):
                    raise DevtoolsUsageError(
                        f"Expected JSON object in {label} {path}:{lineno}, got {type(obj).__name__}"
                    )
                missing = [k for k in required_keys if k not in obj]
                if missing:
                    raise DevtoolsUsageError(
                        f"Missing required keys {missing} in {label} {path}:{lineno}"
                    )
                yield obj
    except OSError as exc:
        raise DevtoolsUsageError(f"Failed reading {label} {path}: {exc}") from exc


def _pg_ledger_query_parts(
    psycopg_mod: Any,
    schema: str,
    *,
    agent_id: str | None = None,
    session_id: str | None = None,
    since: int | None = None,
    until: int | None = None,
    agent_ids: Sequence[str] | None = None,
) -> tuple[Any, list[Any]]:
    sql = psycopg_mod.sql
    tbl = sql.SQL("{}.{}").format(sql.Identifier(schema), sql.Identifier("ledger_entries"))
    clauses: list[Any] = []
    params: list[Any] = []
    if agent_id is not None:
        clauses.append(sql.SQL("agent_id = %s"))
        params.append(agent_id)
    elif agent_ids:
        clauses.append(sql.SQL("agent_id = ANY(%s)"))
        params.append(list(agent_ids))
    if session_id is not None:
        clauses.append(sql.SQL("session_id = %s"))
        params.append(session_id)
    if since is not None:
        clauses.append(sql.SQL("created_at_utc >= %s"))
        params.append(int(since))
    if until is not None:
        clauses.append(sql.SQL("created_at_utc <= %s"))
        params.append(int(until))
    where_sql = sql.SQL(" WHERE ") + sql.SQL(" AND ").join(clauses) if clauses else sql.SQL("")
    query = (
        sql.SQL(
            "SELECT entry_id, agent_id, session_id, seq, parent_hashes_json, event_kind, "
            "denial_code, entry_sha256, jws_compact, created_at_utc FROM "
        )
        + tbl
        + where_sql
        + sql.SQL(" ORDER BY agent_id ASC, session_id ASC, seq ASC, entry_id ASC")
    )
    return query, params


def _pg_row_to_dict(row: Sequence[Any]) -> dict[str, Any]:
    return {
        "entry_id": row[0],
        "agent_id": row[1],
        "session_id": row[2],
        "seq": row[3],
        "parent_hashes_json": row[4],
        "event_kind": row[5],
        "denial_code": row[6],
        "entry_sha256": row[7],
        "jws_compact": row[8],
        "created_at_utc": row[9],
    }


def _open_pg_readonly_conn(psycopg_mod: Any, dsn: str) -> Any:
    try:
        conn = psycopg_mod.connect(dsn, autocommit=False, prepare_threshold=None)
        conn.execute("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        return conn
    except psycopg_mod.Error as exc:
        raise DevtoolsUsageError(
            f"Failed connecting to PostgreSQL for read-only verification: {scrub_store_error(str(exc))}"
        ) from exc


def _iter_pg_rows_server_cursor(
    conn: Any,
    query: Any,
    params: Sequence[Any],
    *,
    itersize: int = 2000,
) -> Iterator[dict[str, Any]]:
    cursor_name = f"kest_v_{uuid.uuid4().hex[:12]}"
    with conn.cursor(name=cursor_name) as cur:
        cur.itersize = itersize
        cur.execute(query, params)
        for row in cur:
            yield _pg_row_to_dict(row)


def _extract_jws_header_kid(jws_compact: str) -> str | None:
    parts = jws_compact.split(".")
    if len(parts) != 3:
        return None
    pad = "=" * (-len(parts[0]) % 4)
    try:
        hdr = json.loads(base64.urlsafe_b64decode(parts[0] + pad).decode("utf-8"))
    except (ValueError, TypeError):
        return None
    kid = hdr.get("kid") if isinstance(hdr, dict) else None
    return kid if isinstance(kid, str) and kid else None


def _check_issuer_kid_partition(
    agent_id: str,
    jws_compact: str,
    claims: dict[str, Any],
    partition_signers: dict[str, tuple[str | None, str | None]],
    *,
    session_id: str,
    entry_id: str,
    seq: int,
    label_prefix: str = "",
) -> dict[str, Any] | None:
    issuer_id = claims.get("issuer_id")
    kid = _extract_jws_header_kid(jws_compact)
    pair = (issuer_id if isinstance(issuer_id, str) else None, kid)
    existing = partition_signers.get(agent_id)
    if existing is None:
        partition_signers[agent_id] = pair
        return None
    if existing != pair:
        return {
            "session_id": session_id,
            "entry_id": entry_id,
            "seq": seq,
            "reason": (
                f"{label_prefix}inconsistent issuer_id/kid within agent_id={agent_id!r} "
                f"partition: expected {existing!r}, got {pair!r}"
            ),
        }
    return None


@dataclass
class _DeferredSession:
    agent_id: str
    session_id: str
    rows: list[dict[str, Any]]
    row_info: list[tuple[str, str, str, dict[str, Any]] | None]
    targets: list[tuple[str, str, str]]  # (peer_session_id, peer_entry_id, peer_tip_hash)


@dataclass
class _SessionHeadStats:
    min_seq: int
    max_seq: int
    seq0_sha: str | None
    last_sha: str


def _iter_session_slices(
    row_iter: Iterator[dict[str, Any]],
    *,
    enforce_sorted: bool,
    source_label: str,
) -> Iterator[tuple[str, str, list[dict[str, Any]]]]:
    prev_sort_key: tuple[str, str, int] | None = None
    cur_key: tuple[str, str] | None = None
    buf: list[dict[str, Any]] = []
    for row in row_iter:
        raw_aid = row.get("agent_id")
        raw_sid = row.get("session_id")
        raw_seq = row.get("seq")
        if enforce_sorted:
            if not isinstance(raw_aid, str) or not isinstance(raw_sid, str):
                raise DevtoolsUsageError(
                    f"agent_id and session_id must be strings in {source_label}"
                )
            if not _is_strict_int(raw_seq) or raw_seq < 0:
                raise DevtoolsUsageError(
                    f"seq must be a non-negative strict integer (not bool) in {source_label}"
                )
            sort_key = (raw_aid, raw_sid, raw_seq)
            if prev_sort_key is not None and sort_key < prev_sort_key:
                raise DevtoolsUsageError(
                    f"Unsorted JSONL input in {source_label}: {sort_key} precedes {prev_sort_key}; "
                    "sort by (agent_id, session_id, seq)"
                )
            prev_sort_key = sort_key
        aid = str(raw_aid) if raw_aid is not None else ""
        sid = str(raw_sid) if raw_sid is not None else ""
        key = (aid, sid)
        if cur_key is None:
            cur_key = key
        elif key != cur_key:
            yield cur_key[0], cur_key[1], buf
            cur_key = key
            buf = []
        buf.append(row)
    if cur_key is not None and buf:
        yield cur_key[0], cur_key[1], buf


def _fetch_pg_rows_for_targets(
    psycopg_mod: Any,
    conn: Any,
    schema: str,
    targets: set[tuple[str, str]],
    *,
    witness_agent_ids: Sequence[str] = (),
) -> list[dict[str, Any]]:
    if not targets:
        return []
    sids = [t[0] for t in targets]
    eids = [t[1] for t in targets]
    sql = psycopg_mod.sql
    tbl = sql.SQL("{}.{}").format(sql.Identifier(schema), sql.Identifier("ledger_entries"))
    params: list[Any] = [sids, eids]
    extra = sql.SQL("")
    if witness_agent_ids:
        extra = sql.SQL(" AND agent_id = ANY(%s)")
        params.append(list(witness_agent_ids))
    query = (
        sql.SQL(
            "SELECT entry_id, agent_id, session_id, seq, parent_hashes_json, event_kind, "
            "denial_code, entry_sha256, jws_compact, created_at_utc FROM "
        )
        + tbl
        + sql.SQL(
            " JOIN unnest(%s::TEXT[], %s::TEXT[]) AS req(req_sid, req_eid) "
            "ON session_id = req.req_sid AND entry_id = req.req_eid"
        )
        + sql.SQL(" WHERE TRUE")
        + extra
    )
    with conn.cursor() as cur:
        cur.execute(query, params)
        return [_pg_row_to_dict(r) for r in cur.fetchall()]


def _scan_jsonl_rows_for_targets(
    path: Path,
    targets: set[tuple[str, str]],
    *,
    label: str,
    witness_agent_ids: Sequence[str] = (),
) -> list[dict[str, Any]]:
    if not targets:
        return []
    allowed_agents = set(witness_agent_ids) if witness_agent_ids else None
    found: list[dict[str, Any]] = []
    for row in _iter_jsonl_dicts(path, label=label, required_keys=_JSONL_LEDGER_REQUIRED_KEYS):
        sid = row.get("session_id")
        eid = row.get("entry_id")
        aid = row.get("agent_id")
        if (
            isinstance(sid, str)
            and isinstance(eid, str)
            and (sid, eid) in targets
            and (allowed_agents is None or (isinstance(aid, str) and aid in allowed_agents))
        ):
            found.append(row)
    return found


def _verify_active_heads(
    *,
    session_state_rows: list[dict[str, Any]],
    handoff_head_rows: list[dict[str, Any]],
    verified_heads: dict[tuple[str, str], _SessionHeadStats],
    cutoff_now_utc: int,
    agent_id_filter: str | None,
    session_id_filter: str | None,
) -> list[dict[str, Any]]:
    failures: list[dict[str, Any]] = []
    seen_state_keys: set[tuple[str, str]] = set()
    for row in session_state_rows:
        aid = row.get("agent_id")
        sid = row.get("session_id")
        next_seq = row.get("next_seq")
        tip_hash = row.get("tip_hash")
        exp = row.get("expires_at_utc")
        root_hash = row.get("root_hash")
        if not isinstance(aid, str) or not isinstance(sid, str):
            failures.append(
                {
                    "session_id": str(sid or ""),
                    "entry_id": "session_state",
                    "seq": 0,
                    "reason": "session_state row has non-string agent_id/session_id",
                }
            )
            continue
        if (agent_id_filter is not None and aid != agent_id_filter) or (
            session_id_filter is not None and sid != session_id_filter
        ):
            continue
        if not _is_strict_int(next_seq) or not _is_strict_int(exp):
            failures.append(
                {
                    "session_id": sid,
                    "entry_id": "session_state",
                    "seq": 0,
                    "reason": "session_state next_seq and expires_at_utc must be strict integers",
                }
            )
            continue
        seen_state_keys.add((aid, sid))
        if exp < cutoff_now_utc:
            continue
        if next_seq < 0:
            failures.append(
                {
                    "session_id": sid,
                    "entry_id": "session_state",
                    "seq": next_seq,
                    "reason": "session_state next_seq must be >= 0",
                }
            )
            continue
        st_stats = verified_heads.get((aid, sid))
        if next_seq == 0 and st_stats is None:
            continue
        _check_one_active_head(
            failures,
            table_name="session_state",
            aid=aid,
            sid=sid,
            next_seq=next_seq,
            tip_hash=tip_hash,
            root_hash=root_hash,
            stats=st_stats,
        )

    for row in handoff_head_rows:
        aid = row.get("agent_id")
        sid = row.get("session_id")
        next_seq = row.get("next_seq")
        tip_hash = row.get("tip_hash")
        exp = row.get("expires_at_utc")
        root_hash = row.get("root_hash")
        if not isinstance(aid, str) or not isinstance(sid, str):
            failures.append(
                {
                    "session_id": str(sid or ""),
                    "entry_id": "unpersisted_handoff_heads",
                    "seq": 0,
                    "reason": "unpersisted_handoff_heads row has non-string agent_id/session_id",
                }
            )
            continue
        if (agent_id_filter is not None and aid != agent_id_filter) or (
            session_id_filter is not None and sid != session_id_filter
        ):
            continue
        if (aid, sid) in seen_state_keys:
            failures.append(
                {
                    "session_id": sid,
                    "entry_id": "unpersisted_handoff_heads",
                    "seq": int(next_seq) if _is_strict_int(next_seq) else 0,
                    "reason": (
                        f"duplicate active head for (agent_id={aid!r}, session_id={sid!r}) "
                        "in both session_state and unpersisted_handoff_heads"
                    ),
                }
            )
            continue
        if not _is_strict_int(next_seq) or not _is_strict_int(exp):
            failures.append(
                {
                    "session_id": sid,
                    "entry_id": "unpersisted_handoff_heads",
                    "seq": 0,
                    "reason": "unpersisted_handoff_heads next_seq and expires_at_utc must be strict integers",
                }
            )
            continue
        if exp < cutoff_now_utc:
            continue
        if next_seq < 0:
            failures.append(
                {
                    "session_id": sid,
                    "entry_id": "unpersisted_handoff_heads",
                    "seq": next_seq,
                    "reason": "unpersisted_handoff_heads next_seq must be >= 0",
                }
            )
            continue
        hh_stats = verified_heads.get((aid, sid))
        if next_seq == 0 and hh_stats is None:
            continue
        _check_one_active_head(
            failures,
            table_name="unpersisted_handoff_heads",
            aid=aid,
            sid=sid,
            next_seq=next_seq,
            tip_hash=tip_hash,
            root_hash=root_hash,
            stats=hh_stats,
        )
    return failures


def _check_one_active_head(
    failures: list[dict[str, Any]],
    *,
    table_name: str,
    aid: str,
    sid: str,
    next_seq: int,
    tip_hash: Any,
    root_hash: Any,
    stats: _SessionHeadStats | None,
) -> None:
    if stats is None:
        failures.append(
            {
                "session_id": sid,
                "entry_id": table_name,
                "seq": next_seq,
                "reason": (
                    f"orphan {table_name} head for agent_id={aid!r}: no verified ledger entries found"
                ),
            }
        )
        return
    if stats.max_seq + 1 < next_seq:
        failures.append(
            {
                "session_id": sid,
                "entry_id": table_name,
                "seq": next_seq,
                "reason": (
                    f"truncated ledger tail vs {table_name}: max_seq+1={stats.max_seq + 1} "
                    f"< next_seq={next_seq}"
                ),
            }
        )
    elif stats.max_seq + 1 > next_seq:
        failures.append(
            {
                "session_id": sid,
                "entry_id": table_name,
                "seq": next_seq,
                "reason": (
                    f"extra ledger rows beyond {table_name}: max_seq+1={stats.max_seq + 1} "
                    f"> next_seq={next_seq}"
                ),
            }
        )
    if not isinstance(tip_hash, str) or stats.last_sha != tip_hash:
        failures.append(
            {
                "session_id": sid,
                "entry_id": table_name,
                "seq": next_seq,
                "reason": f"{table_name} tip_hash mismatch vs verified last ledger entry",
            }
        )
    if stats.min_seq == 0 and (
        not isinstance(root_hash, str) or not root_hash or stats.seq0_sha != root_hash
    ):
        failures.append(
            {
                "session_id": sid,
                "entry_id": table_name,
                "seq": 0,
                "reason": f"{table_name} root_hash mismatch vs verified seq=0 ledger entry",
            }
        )


def _verify_partitioned_stream(
    *,
    trust_bundle_json: str,
    primary_label: str,
    primary_row_iter: Iterator[dict[str, Any]],
    enforce_primary_sorted: bool,
    primary_witness_source_kind: str,  # "pg" or "jsonl"
    primary_witness_conn: Any | None = None,
    primary_witness_schema: str | None = None,
    primary_witness_jsonl_path: Path | None = None,
    witness_pg_sources: Sequence[tuple[str, str, Any]] = (),  # (dsn_env, schema, conn)
    witness_jsonl_paths: Sequence[Path] = (),
    witness_sqlite_paths: Sequence[Path] = (),
    witness_agent_ids: Sequence[str] = (),
    allow_archived_prefix: bool = False,
    completeness_scope: str = "intra_session_only",
    agent_id_filter: str | None = None,
    session_id_filter: str | None = None,
    has_time_filter: bool = False,
    session_state_rows: list[dict[str, Any]] | None = None,
    handoff_head_rows: list[dict[str, Any]] | None = None,
    server_now_utc: int | None = None,
    psycopg_mod: Any | None = None,
) -> tuple[dict[str, Any], int]:
    failures: list[dict[str, Any]] = []
    witness_checks: list[dict[str, Any]] = []
    verified_entries = 0
    indeterminate_entries = 0
    sessions_verified = 0
    archived_prefix_sessions = 0
    max_seen_created_at_utc = 0
    verified_heads: dict[tuple[str, str], _SessionHeadStats] = {}
    partition_signers: dict[str, tuple[str | None, str | None]] = {}
    reverse_expectations: dict[tuple[str, str], list[tuple[str, str]]] = {}
    failed_witness_keys: set[tuple[int, str, str, str]] = set()
    failed_witness_sessions: set[tuple[int, str, str]] = set()
    sqlite_witness_rows_by_source: dict[tuple[int, str], list[dict[str, Any]]] = {}
    verified_coresident_agents: set[str] = set()
    next_source_id = 1
    pg_witness_source_ids: list[tuple[int, str, str, Any]] = []
    jsonl_witness_source_ids: list[tuple[int, Path]] = []

    # Step 1: Verify explicit witness sources first & collect reverse witness expectations
    def _consume_explicit_witness_stream(
        source_id: int,
        source_prefix: str,
        rows_iter: Iterator[dict[str, Any]],
        *,
        enforce_sorted: bool,
        has_agent_id: bool,
        store_sqlite_rows: bool = False,
    ) -> None:
        w_signers: dict[str, tuple[str | None, str | None]] = {}
        for w_aid, w_sid, w_rows in _iter_session_slices(
            rows_iter, enforce_sorted=enforce_sorted, source_label=source_prefix
        ):
            if has_agent_id and witness_agent_ids and w_aid not in witness_agent_ids:
                continue
            w_label = f"{source_prefix}:{w_aid}" if has_agent_id else source_prefix
            col_fail, w_info = check_row_column_consistency(
                w_rows, ledger_label=w_label, require_agent_id=has_agent_id
            )
            failures.extend(col_fail)
            w_jws = [str(r["jws_compact"]) for r in w_rows]
            w_rep = json.loads(
                kest_kernel.verify_ledger_chain(
                    trust_bundle_json,
                    w_jws,
                    [],
                    allow_archived_prefix=allow_archived_prefix,
                )
            )
            slice_failures: list[dict[str, Any]] = []
            for sf in w_rep.get("failures", []):
                entry_f = {
                    "session_id": str(sf.get("session_id") or w_sid),
                    "entry_id": str(sf.get("entry_id", "")),
                    "seq": int(sf.get("seq", 0)),
                    "reason": f"{w_label}: {sf.get('reason', '')}",
                }
                failures.append(entry_f)
                slice_failures.append(sf)
            # Parse failure indices strictly from the CURRENT slice (prevents cross-session index:0 poisoning)
            bad_w_idx, bad_w_keys = _parse_failed_indices_and_keys(slice_failures, witness_idx=None)
            if col_fail or slice_failures:
                failed_witness_sessions.add((source_id, w_label, w_sid))
            for r_idx, info in enumerate(w_info):
                if info is None or r_idx in bad_w_idx:
                    if info is not None:
                        failed_witness_keys.add((source_id, w_label, info[0], info[1]))
                    continue
                sid, eid, _sha, claims = info
                if (sid, eid) in bad_w_keys:
                    failed_witness_keys.add((source_id, w_label, sid, eid))
                    continue
                if has_agent_id:
                    sig_fail = _check_issuer_kid_partition(
                        w_aid,
                        str(w_rows[r_idx]["jws_compact"]),
                        claims,
                        w_signers,
                        session_id=sid,
                        entry_id=eid,
                        seq=int(w_rows[r_idx]["seq"]),
                        label_prefix=f"{w_label}: ",
                    )
                    if sig_fail is not None:
                        failures.append(sig_fail)
                        failed_witness_keys.add((source_id, w_label, sid, eid))
                        failed_witness_sessions.add((source_id, w_label, w_sid))
                        continue
                if store_sqlite_rows:
                    sqlite_witness_rows_by_source.setdefault((source_id, w_label), []).append(
                        w_rows[r_idx]
                    )
                wp = claims.get("witnessed_peer")
                if isinstance(wp, dict) and not has_time_filter:
                    t_sid = wp.get("session_id")
                    t_eid = wp.get("entry_id")
                    t_tip = wp.get("tip_hash")
                    if (
                        isinstance(t_sid, str)
                        and isinstance(t_eid, str)
                        and isinstance(t_tip, str)
                        and (session_id_filter is None or t_sid == session_id_filter)
                    ):
                        reverse_expectations.setdefault((t_sid, t_eid), []).append((w_label, t_tip))

    for _dsn_env, w_schema, w_conn in witness_pg_sources:
        if psycopg_mod is None:
            raise DevtoolsUsageError("Install kest-devtools[postgres] to use --witness-pg-dsn-env")
        sid_pg = next_source_id
        next_source_id += 1
        pg_witness_source_ids.append((sid_pg, _dsn_env, w_schema, w_conn))
        wq, wparams = _pg_ledger_query_parts(
            psycopg_mod, w_schema, agent_ids=witness_agent_ids or None
        )
        _consume_explicit_witness_stream(
            sid_pg,
            f"pg:{w_schema}",
            _iter_pg_rows_server_cursor(w_conn, wq, wparams),
            enforce_sorted=False,
            has_agent_id=True,
        )

    for w_jpath in witness_jsonl_paths:
        sid_jl = next_source_id
        next_source_id += 1
        jsonl_witness_source_ids.append((sid_jl, w_jpath))
        _consume_explicit_witness_stream(
            sid_jl,
            str(w_jpath),
            _iter_jsonl_dicts(
                w_jpath, label=str(w_jpath), required_keys=_JSONL_LEDGER_REQUIRED_KEYS
            ),
            enforce_sorted=True,
            has_agent_id=True,
        )

    for w_sql_path in witness_sqlite_paths:
        for w_group in _group_witness_ledgers([w_sql_path]):
            sid_sq = next_source_id
            next_source_id += 1
            w_seg = _validate_stream_segments(
                w_group.inspections,
                trust_bundle_json=trust_bundle_json,
                allow_archived_prefix=allow_archived_prefix,
                ledger_label=w_group.label,
            )
            failures.extend(w_seg.failures)
            w_rows_sql: list[dict[str, Any]] = []
            for wf in w_seg.ordered_files:
                w_rows_sql.extend(read_ledger_rows_readonly(wf))
            w_rows_sql.sort(key=lambda r: (str(r["session_id"]), int(r["seq"]), str(r["entry_id"])))
            _consume_explicit_witness_stream(
                sid_sq,
                w_group.label,
                iter(w_rows_sql),
                enforce_sorted=False,
                has_agent_id=False,
                store_sqlite_rows=True,
            )

    # When --agent-id and --witness-agent-id are both supplied on a shared PG/JSONL source,
    # verify co-resident witness agent partitions in Step 1 (source_id=0) so reverse checks run.
    if agent_id_filter is not None and witness_agent_ids:
        coresident_w_agents = [wa for wa in witness_agent_ids if wa != agent_id_filter]
        if coresident_w_agents:
            if (
                primary_witness_source_kind == "pg"
                and primary_witness_conn is not None
                and primary_witness_schema is not None
                and psycopg_mod is not None
            ):
                cq, cparams = _pg_ledger_query_parts(
                    psycopg_mod, primary_witness_schema, agent_ids=coresident_w_agents
                )
                _consume_explicit_witness_stream(
                    0,
                    primary_label,
                    _iter_pg_rows_server_cursor(primary_witness_conn, cq, cparams),
                    enforce_sorted=False,
                    has_agent_id=True,
                )
                verified_coresident_agents.update(coresident_w_agents)
            elif primary_witness_source_kind == "jsonl" and primary_witness_jsonl_path is not None:
                _consume_explicit_witness_stream(
                    0,
                    primary_label,
                    (
                        r
                        for r in _iter_jsonl_dicts(
                            primary_witness_jsonl_path,
                            label=str(primary_witness_jsonl_path),
                            required_keys=_JSONL_LEDGER_REQUIRED_KEYS,
                        )
                        if r.get("agent_id") in coresident_w_agents
                    ),
                    enforce_sorted=True,
                    has_agent_id=True,
                )
                verified_coresident_agents.update(coresident_w_agents)

    # Step 2: Primary streaming pass
    deferred_sessions: list[_DeferredSession] = []
    seen_primary_sessions: set[tuple[str, str]] = set()
    all_targets: set[tuple[str, str]] = set()
    matched_reverse_keys: set[tuple[str, str]] = set()

    def _finalize_primary_slice(
        p_aid: str,
        p_sid: str,
        p_rows: list[dict[str, Any]],
        p_info: list[tuple[str, str, str, dict[str, Any]] | None],
        col_fail: list[dict[str, Any]],
        s_failures: list[dict[str, Any]],
    ) -> None:
        nonlocal archived_prefix_sessions
        bad_idx, bad_keys = _parse_failed_indices_and_keys(s_failures, witness_idx=None)
        slice_sig_failures: list[dict[str, Any]] = []
        clean_infos: list[tuple[int, str, str, str]] = []
        for r_idx, info in enumerate(p_info):
            if info is None or r_idx in bad_idx:
                continue
            sid, eid, sha, claims = info
            if (sid, eid) in bad_keys:
                continue
            # Check issuer_id/kid partition consistency STRICTLY AFTER Rust signature verification
            sig_fail = _check_issuer_kid_partition(
                p_aid,
                str(p_rows[r_idx]["jws_compact"]),
                claims,
                partition_signers,
                session_id=sid,
                entry_id=eid,
                seq=int(p_rows[r_idx]["seq"]),
                label_prefix=f"{primary_label}:{p_aid}: ",
            )
            if sig_fail is not None:
                failures.append(sig_fail)
                slice_sig_failures.append(sig_fail)
                continue
            clean_infos.append((int(p_rows[r_idx]["seq"]), sid, eid, sha))
            revs = reverse_expectations.get((sid, eid))
            if revs:
                matched_reverse_keys.add((sid, eid))
                for peer_lbl, expected_tip in revs:
                    if sha == expected_tip:
                        witness_checks.append(
                            {
                                "peer_ledger": peer_lbl,
                                "session_id": sid,
                                "witnessed_entry_id": eid,
                                "verified": True,
                                "reason": None,
                            }
                        )
                    else:
                        witness_checks.append(
                            {
                                "peer_ledger": peer_lbl,
                                "session_id": sid,
                                "witnessed_entry_id": eid,
                                "verified": False,
                                "reason": "primary entry tip_hash does not match peer witnessed_peer",
                            }
                        )
        # Populate verified_heads ONLY when the entire slice passed column, Rust, & signer checks
        if (
            not col_fail
            and not s_failures
            and not slice_sig_failures
            and len(clean_infos) == len(p_rows)
            and clean_infos
        ):
            min_seq = min(c[0] for c in clean_infos)
            max_item = max(clean_infos, key=lambda c: c[0])
            seq0_item = next((c for c in clean_infos if c[0] == 0), None)
            verified_heads[(p_aid, p_sid)] = _SessionHeadStats(
                min_seq=min_seq,
                max_seq=max_item[0],
                seq0_sha=seq0_item[3] if seq0_item is not None else None,
                last_sha=max_item[3],
            )
            if allow_archived_prefix and min_seq > 0:
                archived_prefix_sessions += 1

    for p_aid, p_sid, p_rows in _iter_session_slices(
        primary_row_iter, enforce_sorted=enforce_primary_sorted, source_label=primary_label
    ):
        seen_primary_sessions.add((p_aid, p_sid))
        for r in p_rows:
            ct = r.get("created_at_utc")
            if _is_strict_int(ct) and ct > max_seen_created_at_utc:
                max_seen_created_at_utc = ct

        col_fail, p_info = check_row_column_consistency(
            p_rows, ledger_label=f"{primary_label}:{p_aid}", require_agent_id=True
        )
        failures.extend(col_fail)

        # Gather outbound targets without mutating partition_signers prior to Rust verification
        outbound_targets: list[tuple[str, str, str]] = []
        for info in p_info:
            if info is None:
                continue
            _sid, _eid, _sha, claims = info
            wp = claims.get("witnessed_peer")
            if isinstance(wp, dict):
                t_sid = wp.get("session_id")
                t_eid = wp.get("entry_id")
                t_tip = wp.get("tip_hash")
                if isinstance(t_sid, str) and isinstance(t_eid, str) and isinstance(t_tip, str):
                    outbound_targets.append((t_sid, t_eid, t_tip))

        if outbound_targets:
            deferred_sessions.append(
                _DeferredSession(
                    agent_id=p_aid,
                    session_id=p_sid,
                    rows=p_rows,
                    row_info=p_info,
                    targets=outbound_targets,
                )
            )
            for t_sid, t_eid, _ in outbound_targets:
                all_targets.add((t_sid, t_eid))
        else:
            p_jws = [str(r["jws_compact"]) for r in p_rows]
            rep = json.loads(
                kest_kernel.verify_ledger_chain(
                    trust_bundle_json,
                    p_jws,
                    [],
                    allow_archived_prefix=allow_archived_prefix,
                )
            )
            s_failures = list(rep.get("failures", []))
            failures.extend(s_failures)
            verified_entries += int(rep.get("verified_entries", 0))
            indeterminate_entries += int(rep.get("indeterminate_entries", 0))
            sessions_verified += int(rep.get("sessions_verified", 0))
            _finalize_primary_slice(p_aid, p_sid, p_rows, p_info, col_fail, s_failures)

    # Step 3: Targeted batched witness resolution for deferred sessions (zero full-stream buffering)
    if deferred_sessions:
        resolved_witness_rows: list[tuple[int, str, str, dict[str, Any]]] = []

        # Re-query only all_targets from explicit PG/JSONL witness sources (keyed by distinct source_id)
        for sid_pg, _dsn_env, w_schema, w_conn in pg_witness_source_ids:
            if psycopg_mod is None:
                raise DevtoolsUsageError(
                    "Install kest-devtools[postgres] to use --witness-pg-dsn-env"
                )
            for wr in _fetch_pg_rows_for_targets(
                psycopg_mod,
                w_conn,
                w_schema,
                all_targets,
                witness_agent_ids=witness_agent_ids,
            ):
                w_aid_r = str(wr.get("agent_id", ""))
                w_lbl_r = f"pg:{w_schema}:{w_aid_r}"
                w_sid_r = str(wr.get("session_id", ""))
                w_eid_r = str(wr.get("entry_id", ""))
                if (sid_pg, w_lbl_r, w_sid_r) in failed_witness_sessions or (
                    sid_pg,
                    w_lbl_r,
                    w_sid_r,
                    w_eid_r,
                ) in failed_witness_keys:
                    continue
                resolved_witness_rows.append((sid_pg, w_lbl_r, w_aid_r, wr))

        for sid_jl, w_jpath in jsonl_witness_source_ids:
            for wr in _scan_jsonl_rows_for_targets(
                w_jpath,
                all_targets,
                label=str(w_jpath),
                witness_agent_ids=witness_agent_ids,
            ):
                w_aid_r = str(wr.get("agent_id", ""))
                w_lbl_r = f"{w_jpath}:{w_aid_r}"
                w_sid_r = str(wr.get("session_id", ""))
                w_eid_r = str(wr.get("entry_id", ""))
                if (sid_jl, w_lbl_r, w_sid_r) in failed_witness_sessions or (
                    sid_jl,
                    w_lbl_r,
                    w_sid_r,
                    w_eid_r,
                ) in failed_witness_keys:
                    continue
                resolved_witness_rows.append((sid_jl, w_lbl_r, w_aid_r, wr))

        for (sid_sq, w_lbl_s), w_rows_s in sqlite_witness_rows_by_source.items():
            for wr in w_rows_s:
                w_sid_r = str(wr.get("session_id", ""))
                w_eid_r = str(wr.get("entry_id", ""))
                if (w_sid_r, w_eid_r) not in all_targets:
                    continue
                if (sid_sq, w_lbl_s, w_sid_r) in failed_witness_sessions or (
                    sid_sq,
                    w_lbl_s,
                    w_sid_r,
                    w_eid_r,
                ) in failed_witness_keys:
                    continue
                resolved_witness_rows.append((sid_sq, w_lbl_s, str(wr.get("agent_id", "")), wr))

        # Co-resident witness rows from the primary PG/JSONL source (source_id=0)
        coresident_rows: list[dict[str, Any]] = []
        if (
            primary_witness_source_kind == "pg"
            and primary_witness_conn is not None
            and primary_witness_schema is not None
        ):
            if psycopg_mod is None:
                raise DevtoolsUsageError("Install kest-devtools[postgres] to use --pg-dsn-env")
            coresident_rows = _fetch_pg_rows_for_targets(
                psycopg_mod,
                primary_witness_conn,
                primary_witness_schema,
                all_targets,
                witness_agent_ids=witness_agent_ids,
            )
        elif primary_witness_source_kind == "jsonl" and primary_witness_jsonl_path is not None:
            coresident_rows = _scan_jsonl_rows_for_targets(
                primary_witness_jsonl_path,
                all_targets,
                label=str(primary_witness_jsonl_path),
                witness_agent_ids=witness_agent_ids,
            )

        # Index co-resident rows by (agent_id, session_id) so multi-hop deferred chains (A -> B -> C)
        # resolve dynamically after each predecessor session passes Rust verification (1 call/session).
        deferred_keys: set[tuple[str, str]] = {
            (d.agent_id, d.session_id) for d in deferred_sessions
        }
        coresident_by_session: dict[tuple[str, str], list[dict[str, Any]]] = {}
        verified_extra_coresident_sessions: set[tuple[str, str]] = set()
        unverified_coresident_sessions: set[tuple[str, str]] = set()
        if coresident_rows:
            for cr in coresident_rows:
                cr_aid = str(cr.get("agent_id", ""))
                cr_sid = str(cr.get("session_id", ""))
                cr_eid = str(cr.get("entry_id", ""))
                cr_lbl = f"{primary_label}:{cr_aid}"
                if agent_id_filter is not None and cr_aid == agent_id_filter:
                    continue
                if cr_aid in verified_coresident_agents:
                    if (0, cr_lbl, cr_sid) in failed_witness_sessions or (
                        0,
                        cr_lbl,
                        cr_sid,
                        cr_eid,
                    ) in failed_witness_keys:
                        continue
                    coresident_by_session.setdefault((cr_aid, cr_sid), []).append(cr)
                elif (cr_aid, cr_sid) in verified_heads or (cr_aid, cr_sid) in deferred_keys:
                    coresident_by_session.setdefault((cr_aid, cr_sid), []).append(cr)
                elif (cr_aid, cr_sid) not in seen_primary_sessions:
                    # Unvisited co-resident session (e.g. under --agent-id or --since/--until window)
                    unverified_coresident_sessions.add((cr_aid, cr_sid))

        if unverified_coresident_sessions:
            cr_signers: dict[str, tuple[str | None, str | None]] = {}
            for cr_aid, cr_sid in sorted(unverified_coresident_sessions):
                cr_lbl = f"{primary_label}:{cr_aid}"
                full_rows: list[dict[str, Any]] = []
                if (
                    primary_witness_source_kind == "pg"
                    and primary_witness_conn is not None
                    and primary_witness_schema is not None
                    and psycopg_mod is not None
                ):
                    fq, fparams = _pg_ledger_query_parts(
                        psycopg_mod,
                        primary_witness_schema,
                        agent_id=cr_aid,
                        session_id=cr_sid,
                    )
                    full_rows = list(_iter_pg_rows_server_cursor(primary_witness_conn, fq, fparams))
                elif (
                    primary_witness_source_kind == "jsonl"
                    and primary_witness_jsonl_path is not None
                ):
                    full_rows = [
                        r
                        for r in _iter_jsonl_dicts(
                            primary_witness_jsonl_path,
                            label=str(primary_witness_jsonl_path),
                            required_keys=_JSONL_LEDGER_REQUIRED_KEYS,
                        )
                        if r.get("agent_id") == cr_aid and r.get("session_id") == cr_sid
                    ]
                if not full_rows:
                    continue
                cr_col_fail, cr_info = check_row_column_consistency(
                    full_rows, ledger_label=cr_lbl, require_agent_id=True
                )
                failures.extend(cr_col_fail)
                cr_rep = json.loads(
                    kest_kernel.verify_ledger_chain(
                        trust_bundle_json,
                        [str(r["jws_compact"]) for r in full_rows],
                        [],
                        allow_archived_prefix=allow_archived_prefix,
                    )
                )
                cr_s_failures = list(cr_rep.get("failures", []))
                for sf in cr_s_failures:
                    failures.append(
                        {
                            "session_id": str(sf.get("session_id") or cr_sid),
                            "entry_id": str(sf.get("entry_id", "")),
                            "seq": int(sf.get("seq", 0)),
                            "reason": f"{cr_lbl}: {sf.get('reason', '')}",
                        }
                    )
                if cr_col_fail or cr_s_failures:
                    continue
                cr_sig_failed = False
                for r_idx, info in enumerate(cr_info):
                    if info is None:
                        cr_sig_failed = True
                        break
                    s_i, e_i, _sha_i, claims_i = info
                    sf_p = _check_issuer_kid_partition(
                        cr_aid,
                        str(full_rows[r_idx]["jws_compact"]),
                        claims_i,
                        cr_signers,
                        session_id=s_i,
                        entry_id=e_i,
                        seq=int(full_rows[r_idx]["seq"]),
                        label_prefix=f"{cr_lbl}: ",
                    )
                    if sf_p is not None:
                        failures.append(sf_p)
                        cr_sig_failed = True
                if not cr_sig_failed:
                    verified_extra_coresident_sessions.add((cr_aid, cr_sid))
                    for fr in full_rows:
                        if (str(fr.get("session_id")), str(fr.get("entry_id"))) in all_targets:
                            coresident_by_session.setdefault((cr_aid, cr_sid), []).append(fr)

        # Topologically order deferred sessions over co-resident (session_id, entry_id) dependencies
        # so multi-hop chains like agent-1 -> agent-3 -> agent-2 verify parent before child.
        entry_owners: dict[tuple[str, str], set[tuple[str, str]]] = {}
        for (c_aid, c_sid), c_rows in coresident_by_session.items():
            for cr in c_rows:
                entry_owners.setdefault(
                    (str(cr.get("session_id")), str(cr.get("entry_id"))), set()
                ).add((c_aid, c_sid))
        deferred_by_key: dict[tuple[str, str], _DeferredSession] = {
            (d.agent_id, d.session_id): d for d in deferred_sessions
        }
        indeg: dict[tuple[str, str], int] = {k: 0 for k in deferred_by_key}
        dependents: dict[tuple[str, str], set[tuple[str, str]]] = {
            k: set() for k in deferred_by_key
        }
        for dk, ds_item in deferred_by_key.items():
            deps: set[tuple[str, str]] = set()
            for t_sid, t_eid, _ in ds_item.targets:
                for owner in entry_owners.get((t_sid, t_eid), ()):
                    if owner != dk and owner in deferred_by_key and owner[0] != dk[0]:
                        deps.add(owner)
            for dep in deps:
                indeg[dk] += 1
                dependents[dep].add(dk)
        ready_queue = [k for k in deferred_by_key if indeg[k] == 0]
        ordered_deferred: list[_DeferredSession] = []
        visited_deferred: set[tuple[str, str]] = set()
        while ready_queue:
            cur_k = ready_queue.pop(0)
            visited_deferred.add(cur_k)
            ordered_deferred.append(deferred_by_key[cur_k])
            for nxt in sorted(dependents[cur_k]):
                indeg[nxt] -= 1
                if indeg[nxt] == 0:
                    ready_queue.append(nxt)
        # Track cyclic co-resident sessions so mutual A <-> B handoffs verify in one Rust pass each
        # and still fail closed if any cyclic peer fails signature, column, or chain verification.
        cyclic_keys: set[tuple[str, str]] = {
            k for k in deferred_by_key if k not in visited_deferred
        }
        cyclic_session_ok: dict[tuple[str, str], bool] = {}
        cyclic_witness_refs: list[tuple[dict[str, Any], set[tuple[str, str]]]] = []
        # Fall back to original order on any cyclic dependency so tampered cycles fail closed
        for ds_item in deferred_sessions:
            if (ds_item.agent_id, ds_item.session_id) not in visited_deferred:
                ordered_deferred.append(ds_item)

        for ds in ordered_deferred:
            ds_key = (ds.agent_id, ds.session_id)
            ds_in_cycle = ds_key in cyclic_keys
            ds_target_keys = {(t_sid, t_eid) for t_sid, t_eid, _ in ds.targets}
            # Key partitions by (source_id, display_label, agent_id) to prevent cross-DB collisions
            partitions: dict[tuple[int, str, str], list[dict[str, Any]]] = {}
            target_cyclic_peers: dict[tuple[str, str], set[tuple[str, str]]] = {}
            for src_id, w_label, w_aid, w_row in resolved_witness_rows:
                if (str(w_row.get("session_id")), str(w_row.get("entry_id"))) in ds_target_keys:
                    partitions.setdefault((src_id, w_label, w_aid), []).append(w_row)
            for (c_aid, c_sid), c_rows in coresident_by_session.items():
                if c_aid == ds.agent_id:
                    continue
                if witness_agent_ids and c_aid not in witness_agent_ids:
                    continue
                c_key = (c_aid, c_sid)
                allow_cyclic_peer = (
                    ds_in_cycle
                    and c_key in cyclic_keys
                    and not any(x is None for x in deferred_by_key[c_key].row_info)
                )
                if not (
                    c_aid in verified_coresident_agents
                    or c_key in verified_heads
                    or c_key in verified_extra_coresident_sessions
                    or allow_cyclic_peer
                ):
                    continue
                c_label = f"{primary_label}:{c_aid}"
                for cr in c_rows:
                    t_key = (str(cr.get("session_id")), str(cr.get("entry_id")))
                    if t_key in ds_target_keys:
                        partitions.setdefault((0, c_label, c_aid), []).append(cr)
                        if allow_cyclic_peer:
                            target_cyclic_peers.setdefault(t_key, set()).add(c_key)

            # Check ambiguity across ALL candidate witness rows matching (session_id, entry_id)
            ambiguous_targets: set[tuple[str, str]] = set()
            for t_sid, t_eid, _t_tip in ds.targets:
                matching_shas: set[str] = set()
                for prows in partitions.values():
                    for prow in prows:
                        if (
                            str(prow.get("session_id")) == t_sid
                            and str(prow.get("entry_id")) == t_eid
                        ):
                            matching_shas.add(str(prow.get("entry_sha256", "")))
                if len(matching_shas) > 1:
                    ambiguous_targets.add((t_sid, t_eid))
                    witness_checks.append(
                        {
                            "peer_ledger": None,
                            "session_id": t_sid,
                            "witnessed_entry_id": t_eid,
                            "verified": False,
                            "reason": (
                                "ambiguous peer witness entry across multiple agent_id partitions; "
                                "pass --witness-agent-id"
                            ),
                        }
                    )

            ordered_parts: list[tuple[str, list[str]]] = []
            for (_src_id, p_lbl, _p_aid), prows in sorted(partitions.items()):
                filtered_jws = [
                    str(pr["jws_compact"])
                    for pr in prows
                    if (str(pr.get("session_id")), str(pr.get("entry_id"))) not in ambiguous_targets
                ]
                if filtered_jws:
                    ordered_parts.append((p_lbl, filtered_jws))

            p_jws = [str(r["jws_compact"]) for r in ds.rows]
            rep = json.loads(
                kest_kernel.verify_ledger_chain(
                    trust_bundle_json,
                    p_jws,
                    [jws_list for _, jws_list in ordered_parts],
                    allow_archived_prefix=allow_archived_prefix,
                )
            )
            s_failures = list(rep.get("failures", []))
            failures.extend(s_failures)
            verified_entries += int(rep.get("verified_entries", 0))
            indeterminate_entries += int(rep.get("indeterminate_entries", 0))
            sessions_verified += int(rep.get("sessions_verified", 0))
            ds_checks_ok = not ambiguous_targets
            for chk in rep.get("witness_checks", []):
                t_sid_c = str(chk.get("session_id", ""))
                t_eid_c = str(chk.get("witnessed_entry_id", ""))
                if (t_sid_c, t_eid_c) in ambiguous_targets:
                    continue
                lbl = chk.get("peer_ledger")
                if isinstance(lbl, str) and lbl.startswith("witness-"):
                    try:
                        w_i = int(lbl.removeprefix("witness-"))
                    except ValueError:
                        w_i = -1
                    if 0 <= w_i < len(ordered_parts):
                        chk["peer_ledger"] = ordered_parts[w_i][0]
                if not chk.get("verified"):
                    ds_checks_ok = False
                witness_checks.append(chk)
                cyc_peers = target_cyclic_peers.get((t_sid_c, t_eid_c))
                if ds_in_cycle and cyc_peers:
                    cyclic_witness_refs.append((chk, cyc_peers))
            ds_col_fail = [x for x in ds.row_info if x is None]
            if ds_in_cycle:
                cyclic_session_ok[ds_key] = not s_failures and not ds_col_fail and ds_checks_ok
            _finalize_primary_slice(
                ds.agent_id,
                ds.session_id,
                ds.rows,
                ds.row_info,
                [{"reason": "col_fail"}] if ds_col_fail else [],
                s_failures,
            )

        if cyclic_witness_refs:
            changed = True
            while changed:
                changed = False
                for chk, peer_keys in cyclic_witness_refs:
                    if not chk.get("verified"):
                        continue
                    if any(not cyclic_session_ok.get(pk, False) for pk in peer_keys):
                        chk["verified"] = False
                        chk["reason"] = "co-resident cyclic witness session failed verification"
                        changed = True
                        for ck_k, ok_flag in list(cyclic_session_ok.items()):
                            if ok_flag and any(
                                ck_k == (d.agent_id, d.session_id)
                                and any(
                                    t_sid == str(chk.get("session_id", ""))
                                    and t_eid == str(chk.get("witnessed_entry_id", ""))
                                    for t_sid, t_eid, _ in d.targets
                                )
                                for d in ordered_deferred
                                if (d.agent_id, d.session_id) in cyclic_keys
                            ):
                                cyclic_session_ok[ck_k] = False

    # Emit unmatched reverse witness expectations (after both immediate & deferred slices finalized)
    for (r_sid, r_eid), revs in reverse_expectations.items():
        if (r_sid, r_eid) in matched_reverse_keys:
            continue
        for peer_lbl, _expected_tip in revs:
            witness_checks.append(
                {
                    "peer_ledger": peer_lbl,
                    "session_id": r_sid,
                    "witnessed_entry_id": r_eid,
                    "verified": False,
                    "reason": "primary ledger missing entry witnessed by peer ledger",
                }
            )

    # Step 4: Active-heads completeness check
    if completeness_scope == "active_heads_checked":
        cutoff = server_now_utc if server_now_utc is not None else max_seen_created_at_utc
        failures.extend(
            _verify_active_heads(
                session_state_rows=session_state_rows or [],
                handoff_head_rows=handoff_head_rows or [],
                verified_heads=verified_heads,
                cutoff_now_utc=cutoff,
                agent_id_filter=agent_id_filter,
                session_id_filter=session_id_filter,
            )
        )

    merkle_verified = len(failures) == 0 and all(bool(w.get("verified")) for w in witness_checks)
    result = {
        "merkle_verified": merkle_verified,
        "verified_entries": verified_entries,
        "indeterminate_entries": indeterminate_entries,
        "sessions_verified": sessions_verified,
        "segments_verified": 0,
        "segment_chain_verified": None,
        "archived_prefix_sessions": archived_prefix_sessions,
        "completeness_scope": completeness_scope,
        "witness_checks": witness_checks,
        "failures": failures,
    }
    return result, (0 if merkle_verified else 1)


def _fetch_pg_active_heads(
    psycopg_mod: Any,
    conn: Any,
    schema: str,
    *,
    agent_id: str | None = None,
    session_id: str | None = None,
) -> tuple[int, list[dict[str, Any]], list[dict[str, Any]]]:
    sql = psycopg_mod.sql
    clauses: list[Any] = []
    params: list[Any] = []
    if agent_id is not None:
        clauses.append(sql.SQL("agent_id = %s"))
        params.append(agent_id)
    if session_id is not None:
        clauses.append(sql.SQL("session_id = %s"))
        params.append(session_id)
    where_sql = sql.SQL(" WHERE ") + sql.SQL(" AND ").join(clauses) if clauses else sql.SQL("")
    t_sess = sql.SQL("{}.{}").format(sql.Identifier(schema), sql.Identifier("session_state"))
    t_hoff = sql.SQL("{}.{}").format(
        sql.Identifier(schema), sql.Identifier("unpersisted_handoff_heads")
    )
    with conn.cursor() as cur:
        cur.execute("SELECT EXTRACT(EPOCH FROM clock_timestamp())::BIGINT")
        clk_row = cur.fetchone()
        server_now = int(clk_row[0]) if clk_row is not None else 0
        cur.execute(
            sql.SQL(
                "SELECT agent_id, session_id, next_seq, tip_hash, expires_at_utc, root_hash FROM "
            )
            + t_sess
            + where_sql,
            params,
        )
        sess_rows = [
            {
                "agent_id": r[0],
                "session_id": r[1],
                "next_seq": r[2],
                "tip_hash": r[3],
                "expires_at_utc": r[4],
                "root_hash": r[5],
            }
            for r in cur.fetchall()
        ]
        cur.execute(
            sql.SQL(
                "SELECT agent_id, session_id, root_hash, next_seq, tip_hash, expires_at_utc FROM "
            )
            + t_hoff
            + where_sql,
            params,
        )
        hoff_rows = [
            {
                "agent_id": r[0],
                "session_id": r[1],
                "root_hash": r[2],
                "next_seq": r[3],
                "tip_hash": r[4],
                "expires_at_utc": r[5],
            }
            for r in cur.fetchall()
        ]
    return server_now, sess_rows, hoff_rows


def verify_postgres_ledger(
    *,
    pg_dsn_env: str,
    schema: str = "kest",
    trust_bundle_path: Path,
    agent_id: str | None = None,
    session_id: str | None = None,
    since: int | None = None,
    until: int | None = None,
    witness_pg_dsn_envs: Sequence[str] = (),
    witness_schema: str | None = None,
    witness_jsonl_paths: Sequence[Path] = (),
    witness_sqlite_paths: Sequence[Path] = (),
    witness_agent_ids: Sequence[str] = (),
    allow_archived_prefix: bool = False,
) -> tuple[dict[str, Any], int]:
    try:
        valid_schema = validate_pg_schema_name(schema)
        eff_w_schema = (
            validate_pg_schema_name(witness_schema) if witness_schema is not None else valid_schema
        )
    except ValueError as exc:
        raise DevtoolsUsageError(str(exc)) from exc

    dsn = validate_env_var_name(pg_dsn_env, "--pg-dsn-env")
    w_dsns = [
        (env_name, validate_env_var_name(env_name, "--witness-pg-dsn-env"))
        for env_name in witness_pg_dsn_envs
    ]
    trust_bundle_json = validate_trust_bundle_file(trust_bundle_path)
    psycopg_mod = _require_psycopg()

    scope = (
        "intra_session_only" if (since is not None or until is not None) else "active_heads_checked"
    )
    with contextlib.ExitStack() as stack:
        conn = stack.enter_context(_open_pg_readonly_conn(psycopg_mod, dsn))
        w_conns = [
            (
                env_name,
                eff_w_schema,
                stack.enter_context(_open_pg_readonly_conn(psycopg_mod, w_dsn)),
            )
            for env_name, w_dsn in w_dsns
        ]
        try:
            q, params = _pg_ledger_query_parts(
                psycopg_mod,
                valid_schema,
                agent_id=agent_id,
                session_id=session_id,
                since=since,
                until=until,
            )
            server_now: int | None = None
            sess_rows: list[dict[str, Any]] = []
            hoff_rows: list[dict[str, Any]] = []
            if scope == "active_heads_checked":
                server_now, sess_rows, hoff_rows = _fetch_pg_active_heads(
                    psycopg_mod, conn, valid_schema, agent_id=agent_id, session_id=session_id
                )
            return _verify_partitioned_stream(
                trust_bundle_json=trust_bundle_json,
                primary_label=f"pg:{valid_schema}",
                primary_row_iter=_iter_pg_rows_server_cursor(conn, q, params),
                enforce_primary_sorted=False,
                primary_witness_source_kind="pg",
                primary_witness_conn=conn,
                primary_witness_schema=valid_schema,
                witness_pg_sources=w_conns,
                witness_jsonl_paths=witness_jsonl_paths,
                witness_sqlite_paths=witness_sqlite_paths,
                witness_agent_ids=witness_agent_ids,
                allow_archived_prefix=allow_archived_prefix,
                completeness_scope=scope,
                agent_id_filter=agent_id,
                session_id_filter=session_id,
                has_time_filter=(since is not None or until is not None),
                session_state_rows=sess_rows,
                handoff_head_rows=hoff_rows,
                server_now_utc=server_now,
                psycopg_mod=psycopg_mod,
            )
        except psycopg_mod.Error as exc:
            raise DevtoolsUsageError(
                f"PostgreSQL verification query failed: {scrub_store_error(str(exc))}"
            ) from exc


def verify_jsonl_ledger(
    *,
    jsonl_path: Path,
    trust_bundle_path: Path,
    session_state_jsonl_path: Path | None = None,
    unpersisted_heads_jsonl_path: Path | None = None,
    agent_id: str | None = None,
    session_id: str | None = None,
    since: int | None = None,
    until: int | None = None,
    witness_pg_dsn_envs: Sequence[str] = (),
    witness_schema: str | None = None,
    witness_jsonl_paths: Sequence[Path] = (),
    witness_sqlite_paths: Sequence[Path] = (),
    witness_agent_ids: Sequence[str] = (),
    allow_archived_prefix: bool = False,
) -> tuple[dict[str, Any], int]:
    if unpersisted_heads_jsonl_path is not None and session_state_jsonl_path is None:
        raise DevtoolsUsageError("--unpersisted-heads-jsonl requires --session-state-jsonl")
    _validate_regular_seekable_file(jsonl_path, "--jsonl")
    if session_state_jsonl_path is not None:
        _validate_regular_seekable_file(session_state_jsonl_path, "--session-state-jsonl")
    if unpersisted_heads_jsonl_path is not None:
        _validate_regular_seekable_file(unpersisted_heads_jsonl_path, "--unpersisted-heads-jsonl")
    for wjp in witness_jsonl_paths:
        _validate_regular_seekable_file(wjp, "--witness-jsonl")

    trust_bundle_json = validate_trust_bundle_file(trust_bundle_path)
    w_dsns: list[tuple[str, str]] = []
    psycopg_mod: Any | None = None
    eff_w_schema = "kest"
    if witness_pg_dsn_envs:
        try:
            eff_w_schema = validate_pg_schema_name(witness_schema or "kest")
        except ValueError as exc:
            raise DevtoolsUsageError(str(exc)) from exc
        w_dsns = [
            (env_name, validate_env_var_name(env_name, "--witness-pg-dsn-env"))
            for env_name in witness_pg_dsn_envs
        ]
        psycopg_mod = _require_psycopg()

    sess_rows: list[dict[str, Any]] = []
    hoff_rows: list[dict[str, Any]] = []
    if session_state_jsonl_path is not None:
        sess_rows = list(
            _iter_jsonl_dicts(
                session_state_jsonl_path,
                label="--session-state-jsonl",
                required_keys=_JSONL_STATE_REQUIRED_KEYS,
            )
        )
    if unpersisted_heads_jsonl_path is not None:
        hoff_rows = list(
            _iter_jsonl_dicts(
                unpersisted_heads_jsonl_path,
                label="--unpersisted-heads-jsonl",
                required_keys=_JSONL_HANDOFF_REQUIRED_KEYS,
            )
        )

    has_filter = since is not None or until is not None
    scope = (
        "active_heads_checked"
        if (session_state_jsonl_path is not None and not has_filter)
        else "intra_session_only"
    )

    def _filtered_primary() -> Iterator[dict[str, Any]]:
        for p_aid, p_sid, p_rows in _iter_session_slices(
            _iter_jsonl_dicts(
                jsonl_path, label="--jsonl", required_keys=_JSONL_LEDGER_REQUIRED_KEYS
            ),
            enforce_sorted=True,
            source_label=str(jsonl_path),
        ):
            if agent_id is not None and p_aid != agent_id:
                continue
            if session_id is not None and p_sid != session_id:
                continue
            for row in p_rows:
                ct = row.get("created_at_utc")
                if (since is not None or until is not None) and not _is_strict_int(ct):
                    raise DevtoolsUsageError(
                        f"created_at_utc must be a strict integer in {jsonl_path}"
                    )
                if since is not None and _is_strict_int(ct) and ct < since:
                    continue
                if until is not None and _is_strict_int(ct) and ct > until:
                    continue
                yield row

    with contextlib.ExitStack() as stack:
        w_conns = (
            [
                (
                    env_name,
                    eff_w_schema,
                    stack.enter_context(_open_pg_readonly_conn(psycopg_mod, w_dsn)),
                )
                for env_name, w_dsn in w_dsns
            ]
            if psycopg_mod is not None
            else []
        )
        return _verify_partitioned_stream(
            trust_bundle_json=trust_bundle_json,
            primary_label=str(jsonl_path),
            primary_row_iter=_filtered_primary(),
            enforce_primary_sorted=True,
            primary_witness_source_kind="jsonl",
            primary_witness_jsonl_path=jsonl_path,
            witness_pg_sources=w_conns,
            witness_jsonl_paths=witness_jsonl_paths,
            witness_sqlite_paths=witness_sqlite_paths,
            witness_agent_ids=witness_agent_ids,
            allow_archived_prefix=allow_archived_prefix,
            completeness_scope=scope,
            agent_id_filter=agent_id,
            session_id_filter=session_id,
            has_time_filter=has_filter,
            session_state_rows=sess_rows,
            handoff_head_rows=hoff_rows,
            server_now_utc=None,
            psycopg_mod=psycopg_mod,
        )


def load_postgres_session_for_explain(
    *,
    pg_dsn_env: str,
    schema: str,
    session_id: str,
    agent_id: str | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    try:
        valid_schema = validate_pg_schema_name(schema)
    except ValueError as exc:
        raise DevtoolsUsageError(str(exc)) from exc
    dsn = validate_env_var_name(pg_dsn_env, "--pg-dsn-env")
    psycopg_mod = _require_psycopg()
    sql = psycopg_mod.sql
    with _open_pg_readonly_conn(psycopg_mod, dsn) as conn:
        try:
            q, params = _pg_ledger_query_parts(
                psycopg_mod, valid_schema, agent_id=agent_id, session_id=session_id
            )
            with conn.cursor() as cur:
                cur.execute(q, params)
                rows = [_pg_row_to_dict(r) for r in cur.fetchall()]
                if not rows:
                    return [], None
                agents = sorted({str(r["agent_id"]) for r in rows})
                if agent_id is None and len(agents) > 1:
                    raise DevtoolsUsageError(
                        f"session_id={session_id!r} exists under multiple agent_id values "
                        f"{agents}; pass --agent-id"
                    )
                selected_agent = agent_id or agents[0]
                t_sess = sql.SQL("{}.{}").format(
                    sql.Identifier(valid_schema), sql.Identifier("session_state")
                )
                cur.execute(
                    sql.SQL(
                        "SELECT scope_taints_json, coi_locks_json, next_seq, state_version FROM "
                    )
                    + t_sess
                    + sql.SQL(" WHERE agent_id = %s AND session_id = %s"),
                    (selected_agent, session_id),
                )
                srow = cur.fetchone()
                state_dict = (
                    {
                        "scope_taints_json": srow[0],
                        "coi_locks_json": srow[1],
                        "next_seq": srow[2],
                        "state_version": srow[3],
                    }
                    if srow is not None
                    else None
                )
                return rows, state_dict
        except psycopg_mod.Error as exc:
            raise DevtoolsUsageError(
                f"PostgreSQL explain query failed: {scrub_store_error(str(exc))}"
            ) from exc


def load_jsonl_session_for_explain(
    *,
    jsonl_path: Path,
    session_id: str,
    agent_id: str | None = None,
    session_state_jsonl_path: Path | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    _validate_regular_seekable_file(jsonl_path, "--jsonl")
    if session_state_jsonl_path is not None:
        _validate_regular_seekable_file(session_state_jsonl_path, "--session-state-jsonl")
    rows: list[dict[str, Any]] = []
    for p_aid, p_sid, p_rows in _iter_session_slices(
        _iter_jsonl_dicts(jsonl_path, label="--jsonl", required_keys=_JSONL_LEDGER_REQUIRED_KEYS),
        enforce_sorted=True,
        source_label=str(jsonl_path),
    ):
        if p_sid != session_id:
            continue
        if agent_id is not None and p_aid != agent_id:
            continue
        rows.extend(p_rows)
    if not rows:
        return [], None
    agents = sorted({str(r["agent_id"]) for r in rows})
    if agent_id is None and len(agents) > 1:
        raise DevtoolsUsageError(
            f"session_id={session_id!r} exists under multiple agent_id values "
            f"{agents}; pass --agent-id"
        )
    selected_agent = agent_id or agents[0]
    state_dict: dict[str, Any] | None = None
    if session_state_jsonl_path is not None:
        for srow in _iter_jsonl_dicts(
            session_state_jsonl_path,
            label="--session-state-jsonl",
            required_keys=_JSONL_EXPLAIN_STATE_REQUIRED_KEYS,
        ):
            if srow.get("agent_id") == selected_agent and srow.get("session_id") == session_id:
                state_dict = srow
                break
    return rows, state_dict
