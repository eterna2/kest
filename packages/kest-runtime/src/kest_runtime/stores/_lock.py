from __future__ import annotations

import contextlib
import os
import sys
import threading
from pathlib import Path
from types import TracebackType
from typing import Self

from kest_kernel import DenialCode

from kest_runtime._internal_io import internal_io_scope
from kest_runtime.errors import KestDeniedError

if sys.platform == "win32":
    import msvcrt
else:
    import fcntl


class DirectoryFileLock:
    """Cross-platform exclusive OS advisory file lock for rotated SQLite directories.

    Never unlinks `.kest.lock` on close to prevent POSIX inode split-brain races.
    On Windows, always seeks to byte 0 before both `LK_NBLCK` and `LK_UNLCK`.
    """

    def __init__(self, lock_path: str | Path) -> None:
        self.lock_path = Path(lock_path)
        self._fd: int | None = None
        self._guard = threading.Lock()

    @property
    def is_locked(self) -> bool:
        with self._guard:
            return self._fd is not None

    def acquire(self) -> None:
        with self._guard:
            if self._fd is not None:
                return
            with internal_io_scope():
                try:
                    self.lock_path.parent.mkdir(parents=True, exist_ok=True)
                    fd = os.open(str(self.lock_path), os.O_CREAT | os.O_RDWR, 0o600)
                except OSError as exc:
                    raise KestDeniedError(
                        DenialCode.SESSION_STORE_UNAVAILABLE,
                        "",
                        "",
                        f"failed to open store lock file {self.lock_path}: {exc}",
                    ) from exc

                try:
                    if sys.platform == "win32":
                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    else:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError as exc:
                    with contextlib.suppress(OSError):
                        os.close(fd)
                    raise KestDeniedError(
                        DenialCode.SESSION_STORE_UNAVAILABLE,
                        "",
                        "",
                        f"store directory is already locked by another process: {self.lock_path}",
                    ) from exc

                self._fd = fd

    def close(self) -> None:
        with self._guard:
            fd = self._fd
            if fd is None:
                return
            self._fd = None
            with internal_io_scope():
                try:
                    if sys.platform == "win32":
                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                    else:
                        fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
                finally:
                    with contextlib.suppress(OSError):
                        os.close(fd)

    def __enter__(self) -> Self:
        self.acquire()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()


__all__ = ["DirectoryFileLock"]
