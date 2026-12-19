from __future__ import annotations

import asyncio
import contextlib
import re
import secrets
import sqlite3
import time
from typing import Protocol

from kest_runtime._internal_io import internal_io_scope
from kest_runtime.stores.base import ArchiveSink, SegmentArtifact

_UNSAFE_CHARS_RE = re.compile(r"[^A-Za-z0-9._-]")
_MULTI_DOT_RE = re.compile(r"\.{2,}")
_SHA_HEX_RE = re.compile(r"\A[0-9a-fA-F]{8,64}\Z")


def sanitize_archive_component(val: str | None) -> str:
    """Sanitize an archive path component, normalizing traversal and unsafe characters."""
    raw = (val or "").strip()
    if not raw or raw in (".", ".."):
        return "unknown"
    cleaned = _UNSAFE_CHARS_RE.sub("_", raw)
    cleaned = _MULTI_DOT_RE.sub("_", cleaned)
    cleaned = cleaned.rstrip(".")
    if not cleaned or cleaned in (".", ".."):
        return "unknown"
    return cleaned


def format_archive_name(
    agent_id: str,
    store_id: str,
    generation: int,
    min_created_at_utc: int | None,
    sealed_at_utc: int,
    sha256: str,
) -> str:
    """Format collision-free archive key for a sealed generation segment."""
    if isinstance(generation, bool) or not isinstance(generation, int) or generation < 1:
        raise ValueError(f"generation must be an integer >= 1, got {generation!r}")
    if not isinstance(sha256, str) or _SHA_HEX_RE.fullmatch(sha256) is None:
        raise ValueError(f"sha256 must be an 8..64 character hex digest, got {sha256!r}")
    if isinstance(sealed_at_utc, bool) or not isinstance(sealed_at_utc, int) or sealed_at_utc < 0:
        raise ValueError(f"sealed_at_utc must be a non-negative integer, got {sealed_at_utc!r}")
    if min_created_at_utc is not None and (
        isinstance(min_created_at_utc, bool)
        or not isinstance(min_created_at_utc, int)
        or min_created_at_utc < 0
    ):
        raise ValueError(
            f"min_created_at_utc must be a non-negative integer or None, got {min_created_at_utc!r}"
        )

    safe_agent = sanitize_archive_component(agent_id)
    safe_store = sanitize_archive_component(store_id)
    first_ts = sealed_at_utc if min_created_at_utc is None else min_created_at_utc
    sha8 = sha256[:8].lower()
    return f"{safe_agent}/{safe_store}/{safe_store}-gen-{generation:06d}-{first_ts}-{sha8}.db"


class ArchiveStoreHooks(Protocol):
    """Internal hooks exposed by SqliteCoalescedStore to ArchiveWorker."""

    def list_sealed_generations_sync(self) -> list[int]: ...

    def prepare_segment_artifact_sync(self, generation: int) -> SegmentArtifact | None: ...

    def unlink_archived_segment_sync(self, generation: int) -> tuple[bool, str | None]: ...

    def record_archive_attempt_sync(
        self,
        *,
        outcome: str,
        duration_ms: float,
        error: str | None,
    ) -> None: ...

    def record_archive_error_sync(self, error: str) -> None: ...


class ArchiveWorker:
    """Managed background asyncio.Task uploading and unlinking sealed SQLite segments."""

    def __init__(
        self,
        *,
        hooks: ArchiveStoreHooks,
        sink: ArchiveSink,
        retry_base_seconds: float = 1.0,
        retry_max_seconds: float = 60.0,
    ) -> None:
        self._hooks = hooks
        self._sink = sink
        self._retry_base_seconds = retry_base_seconds
        self._retry_max_seconds = retry_max_seconds
        self._loop: asyncio.AbstractEventLoop | None = None
        self._wake_event: asyncio.Event | None = None
        self._stop_event: asyncio.Event | None = None
        self._cycle_cond: asyncio.Condition | None = None
        self._started_cycles = 0
        self._completed_cycles = 0
        self._task: asyncio.Task[None] | None = None

    @property
    def is_running(self) -> bool:
        return self._task is not None and not self._task.done()

    def start(self, loop: asyncio.AbstractEventLoop) -> None:
        if self._task is not None and not self._task.done():
            return
        self._loop = loop
        self._wake_event = asyncio.Event()
        self._stop_event = asyncio.Event()
        self._cycle_cond = asyncio.Condition()
        self._task = loop.create_task(self._run(), name="kest-archive-worker")

    def wake(self) -> None:
        loop = self._loop
        ev = self._wake_event
        if loop is not None and ev is not None and not loop.is_closed():
            try:
                loop.call_soon_threadsafe(ev.set)
            except RuntimeError:
                pass

    async def wait_one_cycle(self, timeout_seconds: float = 5.0) -> None:
        cond = self._cycle_cond
        stop_ev = self._stop_event
        if cond is None or stop_ev is None or not self.is_running:
            return
        target = self._started_cycles + 1
        self.wake()
        try:
            async with asyncio.timeout(max(0.01, timeout_seconds)):
                async with cond:
                    await cond.wait_for(
                        lambda: self._completed_cycles >= target or stop_ev.is_set()
                    )
        except TimeoutError:
            pass

    async def stop(self, timeout_seconds: float = 10.0) -> None:
        task = self._task
        if task is None:
            return
        if self._stop_event is not None:
            self._stop_event.set()
        if self._wake_event is not None:
            self._wake_event.set()
        if self._cycle_cond is not None:
            async with self._cycle_cond:
                self._cycle_cond.notify_all()
        if not task.done():
            try:
                await asyncio.wait_for(task, timeout=max(0.0, timeout_seconds))
            except TimeoutError:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task
            except asyncio.CancelledError:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task
                raise
        self._task = None

    def _list_sealed_scoped(self) -> list[int]:
        with internal_io_scope():
            return self._hooks.list_sealed_generations_sync()

    def _prepare_artifact_scoped(self, generation: int) -> SegmentArtifact | None:
        with internal_io_scope():
            return self._hooks.prepare_segment_artifact_sync(generation)

    def _unlink_scoped(self, generation: int) -> tuple[bool, str | None]:
        with internal_io_scope():
            return self._hooks.unlink_archived_segment_sync(generation)

    def _record_attempt_scoped(
        self,
        outcome: str,
        duration_ms: float,
        error: str | None,
    ) -> None:
        with internal_io_scope():
            self._hooks.record_archive_attempt_sync(
                outcome=outcome,
                duration_ms=duration_ms,
                error=error,
            )

    def _record_error_scoped(self, error: str) -> None:
        with internal_io_scope():
            self._hooks.record_archive_error_sync(error)

    async def _notify_cycle_complete(self) -> None:
        self._completed_cycles += 1
        if self._cycle_cond is not None:
            async with self._cycle_cond:
                self._cycle_cond.notify_all()

    async def _run(self) -> None:
        wake_ev = self._wake_event
        stop_ev = self._stop_event
        if wake_ev is None or stop_ev is None:
            return

        attempt = 0
        while not stop_ev.is_set():
            wake_ev.clear()
            self._started_cycles += 1
            gens = await asyncio.to_thread(self._list_sealed_scoped)
            if not gens:
                await self._notify_cycle_complete()
                if stop_ev.is_set():
                    break
                await wake_ev.wait()
                continue

            had_failure = False
            for gen in gens:
                if stop_ev.is_set():
                    break
                try:
                    artifact = await asyncio.to_thread(self._prepare_artifact_scoped, gen)
                except (OSError, sqlite3.Error, ValueError) as exc:
                    await asyncio.to_thread(
                        self._record_attempt_scoped,
                        "error",
                        0.0,
                        f"failed reading sealed generation {gen}: {exc}",
                    )
                    had_failure = True
                    break

                if artifact is None:
                    continue

                # Caller-supplied ArchiveSink MUST run outside internal_io_scope()
                t0 = time.perf_counter()
                sink_ok = False
                sink_err: str | None = None
                try:
                    sink_ok = bool(await self._sink.archive_segment(artifact))
                    if not sink_ok:
                        sink_err = f"ArchiveSink returned False for generation {gen}"
                except asyncio.CancelledError:
                    raise
                except Exception as exc:  # noqa: BLE001 - isolate untrusted caller ArchiveSink errors
                    sink_ok = False
                    sink_err = f"ArchiveSink raised {type(exc).__name__}: {exc}"
                duration_ms = (time.perf_counter() - t0) * 1000.0

                if not sink_ok:
                    await asyncio.to_thread(
                        self._record_attempt_scoped,
                        "error",
                        duration_ms,
                        sink_err or f"ArchiveSink failed for generation {gen}",
                    )
                    had_failure = True
                    break

                await asyncio.to_thread(self._record_attempt_scoped, "ok", duration_ms, None)

                try:
                    unlinked, unlink_err = await asyncio.to_thread(self._unlink_scoped, gen)
                except OSError as exc:
                    unlinked = False
                    unlink_err = f"failed unlinking generation {gen}: {exc}"
                    await asyncio.to_thread(self._record_error_scoped, unlink_err)

                if not unlinked:
                    if unlink_err is not None:
                        had_failure = True
                        break
                    continue

                attempt = 0

            await self._notify_cycle_complete()
            if stop_ev.is_set():
                break

            if had_failure:
                base_delay = min(
                    self._retry_max_seconds,
                    self._retry_base_seconds * (2 ** min(attempt, 20)),
                )
                jitter = 0.5 + (secrets.randbelow(501) / 1000.0)
                delay = base_delay * jitter
                attempt += 1
                try:
                    await asyncio.wait_for(stop_ev.wait(), timeout=delay)
                    break
                except TimeoutError:
                    pass


__all__ = [
    "ArchiveStoreHooks",
    "ArchiveWorker",
    "format_archive_name",
    "sanitize_archive_component",
]
