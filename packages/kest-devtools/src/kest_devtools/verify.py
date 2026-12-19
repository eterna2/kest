from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import re
import sqlite3
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypeGuard

import kest_kernel
from kest_runtime.errors import parse_kernel_value_error

from kest_devtools.keygen import DevtoolsUsageError

_TEMP_DB_RE = re.compile(r"\.db\.tmp(?:\.|$)")
_SEGMENT_GEN_RE = re.compile(r"(?:^|-)gen-(\d{6})(?:-|\.db$)")
_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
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

    primary_jws = [str(r["jws_compact"]) for r in primary_rows]
    witness_jws = [[str(r["jws_compact"]) for r in wr] for wr in witness_rows_list]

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
    witness_checks: list[dict[str, Any]] = list(report.get("witness_checks", []))

    for check in witness_checks:
        label = check.get("peer_ledger")
        if isinstance(label, str) and label.startswith("witness-"):
            try:
                idx = int(label.removeprefix("witness-"))
            except ValueError:
                continue
            if 0 <= idx < len(witness_groups):
                check["peer_ledger"] = witness_groups[idx].label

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
        peer_str = witness_groups[w_idx].label
        w_jws = witness_jws[w_idx]

        # Independently verify each witness ledger's per-session seq continuity and Merkle DAG
        standalone_raw = kest_kernel.verify_ledger_chain(
            trust_bundle_json,
            w_jws,
            [],
            allow_archived_prefix=witness_allow_archived_flags[w_idx],
        )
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

    segment_chain_verified: bool | None
    if witness_segment_failures:
        segment_chain_verified = False
    elif primary_seg.has_segment_meta:
        segment_chain_verified = len(primary_seg.failures) == 0
    else:
        segment_chain_verified = None

    merkle_verified = len(failures) == 0 and all(bool(w.get("verified")) for w in witness_checks)
    result = {
        "merkle_verified": merkle_verified,
        "verified_entries": int(report.get("verified_entries", 0)),
        "indeterminate_entries": int(report.get("indeterminate_entries", 0)),
        "sessions_verified": int(report.get("sessions_verified", 0)),
        "segments_verified": len(primary_seg.ordered_files),
        "segment_chain_verified": segment_chain_verified,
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
