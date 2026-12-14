"""Cross-platform non-blocking file locks and deadlock-free lock hierarchy."""

from __future__ import annotations

import contextlib
import os
import re
import stat
import time
from pathlib import Path
from typing import Iterator, Sequence

from codex_handoff.paths import ensure_private_subdir, verify_managed_subpath

_LOCK_SEGMENT_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")

if os.name == "nt":
    import msvcrt
else:
    import fcntl


class LockTimeoutError(TimeoutError):
    """Raised when a file lock cannot be acquired within timeout_ms."""


def _try_acquire_fd(fd: int) -> bool:
    if os.name == "nt":
        try:
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            return True
        except OSError:
            return False
    else:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except BlockingIOError:
            return False
        except OSError:
            return False


def _release_fd(fd: int) -> None:
    try:
        if os.name == "nt":
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        else:
            fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:
        pass


def _open_lock_fd(lock_path: Path, *, root_dir: Path | None = None) -> int:
    if root_dir is not None:
        verify_managed_subpath(root_dir, lock_path)
        ensure_private_subdir(lock_path.parent, root_dir=root_dir)
    else:
        ensure_private_subdir(lock_path.parent)
    try:
        st = os.lstat(lock_path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing non-regular or symlinked lock file: {lock_path}")
    except FileNotFoundError:
        pass
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(lock_path), flags, 0o600)
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise ValueError(f"Refusing non-regular lock descriptor: {lock_path}")
        if os.name != "nt":
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
        else:
            try:
                if fst.st_size == 0:
                    os.write(fd, b"0")
            except OSError:
                pass
    except BaseException:
        os.close(fd)
        raise
    return fd


@contextlib.contextmanager
def file_lock(
    lock_path: Path,
    *,
    timeout_ms: int = 2000,
    root_dir: Path | None = None,
) -> Iterator[None]:
    """Acquire an exclusive non-blocking advisory lock within timeout_ms."""
    deadline = time.monotonic() + max(0, timeout_ms) / 1000.0
    fd = _open_lock_fd(lock_path, root_dir=root_dir)
    acquired = False
    sleep_s = 0.002
    try:
        while True:
            if _try_acquire_fd(fd):
                if os.name != "nt":
                    try:
                        if os.fstat(fd).st_nlink == 0:
                            _release_fd(fd)
                            os.close(fd)
                            fd = _open_lock_fd(lock_path, root_dir=root_dir)
                            continue
                    except OSError:
                        pass
                acquired = True
                break
            now = time.monotonic()
            if now >= deadline:
                raise LockTimeoutError(
                    f"Timed out waiting {timeout_ms}ms for lock: {lock_path}"
                )
            remaining = deadline - now
            time.sleep(min(sleep_s, remaining))
            sleep_s = min(sleep_s * 1.6, 0.02)
        yield
    finally:
        if acquired:
            _release_fd(fd)
        try:
            os.close(fd)
        except OSError:
            pass


@contextlib.contextmanager
def acquire_hierarchy(
    data_dir: Path,
    workspace_ids: Sequence[str] = (),
    *,
    include_global: bool = False,
    timeout_ms: int = 2000,
) -> Iterator[list[Path]]:
    """Acquire workspace locks in sorted order followed by .global.lock."""
    for ws in workspace_ids:
        if ws and not _LOCK_SEGMENT_RE.match(ws):
            raise ValueError(f"Invalid workspace lock identifier: {ws!r}")
    unique_ws = sorted({ws for ws in workspace_ids if ws})
    targets: list[Path] = [
        data_dir / "workspaces" / ws / ".lock" for ws in unique_ws
    ]
    if include_global:
        targets.append(data_dir / ".global.lock")
    for target in targets:
        verify_managed_subpath(data_dir, target)

    deadline = time.monotonic() + max(0, timeout_ms) / 1000.0
    acquired: list[Path] = []
    with contextlib.ExitStack() as stack:
        for target in targets:
            remaining_ms = max(0, int((deadline - time.monotonic()) * 1000))
            stack.enter_context(file_lock(target, timeout_ms=remaining_ms, root_dir=data_dir))
            acquired.append(target)
        yield acquired
