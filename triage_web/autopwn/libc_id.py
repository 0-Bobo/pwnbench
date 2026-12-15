from __future__ import annotations

import contextlib
import json
import os
import time
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

_FIND_URL = "https://libc.rip/api/find"
_LIBC_URL = "https://libc.rip/api/libc"


@dataclass
class LibcMatch:
    id: str | None
    symbols: dict[str, int] = field(default_factory=dict)
    download_url: str | None = None
    ambiguous: bool = False
    candidates: tuple[str, ...] = ()


def _cache_path() -> Path:
    env = os.environ.get("TRIAGE_LIBC_CACHE")
    return Path(env) if env else Path.home() / ".triage" / "libc_cache.json"


def _load_cache(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {}
    data.setdefault("signatures", {})
    data.setdefault("builds", {})
    return data


def _save_cache(path: Path, data: dict) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data), encoding="utf-8")
    except OSError:
        pass


def _offset3(addr: int) -> str:
    return f"{addr & 0xFFF:03x}"


def _signature(leaks: dict[str, int]) -> str:
    return ",".join(f"{name}:{_offset3(addr)}" for name, addr in sorted(leaks.items()))


def _stale(ts: float, ttl_days: float) -> bool:
    return (time.time() - ts) > ttl_days * 86400


def _post_json(url: str, body: dict, timeout: float):
    req = urllib.request.Request(
        url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}, method="POST"
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode())


def identify(
    leaks: dict[str, int],
    *,
    want_symbols: tuple[str, ...] = ("system", "execve", "str_bin_sh"),
    ttl_days: float = 7.0,
    allow_network: bool = True,
    cache_path: Path | None = None,
    timeout: float = 10.0,
) -> LibcMatch | None:
    """Identify a glibc build from leaked symbol addresses, via a locally cached,
    weekly-refreshed mirror of the public libc.rip database (same technique as
    libc-database's `find`: match on the low 12 bits of each leaked address)."""
    if not leaks:
        return None
    path = cache_path or _cache_path()
    cache = _load_cache(path)
    sig = _signature(leaks)
    now = time.time()

    entry = cache["signatures"].get(sig)
    ids = list(entry["ids"]) if entry else None
    if allow_network and (entry is None or _stale(entry["ts"], ttl_days)):
        # offline or the service is unreachable - fall back to whatever cache has
        with contextlib.suppress(Exception):
            body = {"symbols": {name: _offset3(addr) for name, addr in leaks.items()}}
            found = _post_json(_FIND_URL, body, timeout)
            ids = sorted({c["id"] for c in found if c.get("id")})
            cache["signatures"][sig] = {"ids": ids, "ts": now}
            _save_cache(path, cache)

    if not ids:
        return None
    if len(ids) > 1:
        return LibcMatch(id=None, ambiguous=True, candidates=tuple(ids))

    build_id = ids[0]
    needed = set(want_symbols) | set(leaks)
    build = cache["builds"].get(build_id)
    have_all = build is not None and needed <= set(build.get("symbols") or {})
    if allow_network and (build is None or not have_all or _stale(build["ts"], ttl_days)):
        with contextlib.suppress(Exception):
            info = _post_json(f"{_LIBC_URL}/{build_id}", {"symbols": sorted(needed)}, timeout)
            symbols = {k: int(v, 16) for k, v in (info.get("symbols") or {}).items()}
            build = {"symbols": symbols, "download_url": info.get("download_url"), "ts": now}
            cache["builds"][build_id] = build
            _save_cache(path, cache)

    if build is None:
        return LibcMatch(id=build_id, candidates=(build_id,))
    return LibcMatch(
        id=build_id,
        symbols=dict(build.get("symbols") or {}),
        download_url=build.get("download_url"),
        candidates=(build_id,),
    )
