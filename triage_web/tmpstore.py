from __future__ import annotations

import atexit
import logging
import os
import shutil
import tempfile
import threading
import time
from collections.abc import Callable, Iterable
from pathlib import Path

log = logging.getLogger("triage-web")

ROOT_PREFIX = "triage-"
OWNED_PREFIXES = ("triage-", "triage_smc_", "triage_member_")
DEFAULT_TTL_SECONDS = 24 * 3600
DEFAULT_MAX_MB = 2048

_lock = threading.RLock()
_root: Path | None = None
_protected: Callable[[], Iterable[str | None]] | None = None


def _env_number(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        return default
    return value if value > 0 else default


def ttl_seconds() -> float:
    return _env_number("TRIAGE_TMP_TTL_SECONDS", DEFAULT_TTL_SECONDS)


def max_bytes() -> int:
    return int(_env_number("TRIAGE_TMP_MAX_MB", DEFAULT_MAX_MB) * 1024 * 1024)


def register_protected(provider: Callable[[], Iterable[str | None]] | None) -> None:
    global _protected
    _protected = provider


def root() -> Path:
    global _root
    with _lock:
        if _root is None or not _root.is_dir():
            _root = Path(tempfile.mkdtemp(prefix=ROOT_PREFIX)).resolve()
            atexit.register(cleanup)
        return _root


def cleanup() -> None:
    global _root
    with _lock:
        if _root is not None:
            shutil.rmtree(_root, ignore_errors=True)
            _root = None


def _remove(path: Path) -> None:
    try:
        if path.is_symlink() or path.is_file():
            path.unlink()
        else:
            shutil.rmtree(path, ignore_errors=True)
    except OSError as exc:
        log.debug("could not remove %s: %s", path, exc)


def _newest_mtime(path: Path) -> float:
    try:
        newest = path.lstat().st_mtime
    except OSError:
        return 0.0
    if path.is_dir() and not path.is_symlink():
        for child in path.rglob("*"):
            try:
                newest = max(newest, child.lstat().st_mtime)
            except OSError:
                continue
    return newest


def _size(path: Path) -> int:
    try:
        if path.is_dir() and not path.is_symlink():
            return sum(c.lstat().st_size for c in path.rglob("*") if c.is_file() and not c.is_symlink())
        return path.lstat().st_size
    except OSError:
        return 0


def sweep_stale(base: str | os.PathLike | None = None, ttl: float | None = None) -> int:
    base_dir = Path(base) if base is not None else Path(tempfile.gettempdir())
    limit = ttl_seconds() if ttl is None else ttl
    own = _root
    cutoff = time.time() - limit
    removed = 0
    try:
        entries = list(base_dir.iterdir())
    except OSError:
        return 0
    for entry in entries:
        if not entry.name.startswith(OWNED_PREFIXES):
            continue
        if own is not None and entry.resolve() == own:
            continue
        if _newest_mtime(entry) < cutoff:
            _remove(entry)
            removed += 1
    return removed


def enforce_limits(keep: Iterable[str | None] = ()) -> int:
    with _lock:
        if _root is None:
            return 0
        pinned = {os.path.realpath(p) for p in keep if p}
        if _protected is not None:
            pinned |= {os.path.realpath(p) for p in _protected() if p}
        cutoff = time.time() - ttl_seconds()
        cap = max_bytes()
        entries = []
        for entry in _root.iterdir():
            real = os.path.realpath(entry)
            if any(p == real or p.startswith(real + os.sep) for p in pinned):
                continue
            entries.append((_newest_mtime(entry), entry))
        entries.sort(key=lambda item: item[0])
        removed = 0
        live = []
        for mtime, entry in entries:
            if mtime < cutoff:
                _remove(entry)
                removed += 1
            else:
                live.append(entry)
        total = sum(_size(e) for e in live) + sum(_size(Path(p)) for p in pinned if Path(p).parent == _root)
        for entry in live:
            if total <= cap:
                break
            total -= _size(entry)
            _remove(entry)
            removed += 1
        return removed


def staging_dir() -> str:
    path = root()
    enforce_limits()
    return str(path)


def new_tempfile(suffix: str = "", prefix: str = "tmp") -> tempfile._TemporaryFileWrapper:
    return tempfile.NamedTemporaryFile(delete=False, suffix=suffix, prefix=prefix, dir=staging_dir())


def make_workdir(prefix: str) -> Path:
    return Path(tempfile.mkdtemp(prefix=prefix, dir=staging_dir()))


def discard(path: str | os.PathLike | None) -> None:
    if path is None:
        return
    real = Path(os.path.realpath(path))
    own = _root
    if own is not None and real != own and real.is_relative_to(own):
        _remove(real)
