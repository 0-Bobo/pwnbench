from __future__ import annotations

import contextlib
import json
import os
import time
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

_API_URL = "https://cwe-api.mitre.org/api/v1/cwe/weakness"


@dataclass
class CweEntry:
    id: str
    name: str
    description: str
    mitigations: tuple[str, ...] = field(default_factory=tuple)


def _cache_path() -> Path:
    env = os.environ.get("TRIAGE_CWE_CACHE")
    return Path(env) if env else Path.home() / ".triage" / "cwe_cache.json"


def _load_cache(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {}
    data.setdefault("entries", {})
    return data


def _save_cache(path: Path, data: dict) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data), encoding="utf-8")
    except OSError:
        pass


def _stale(ts: float, ttl_days: float) -> bool:
    return (time.time() - ts) > ttl_days * 86400


def _get_json(url: str, timeout: float):
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        return json.loads(resp.read().decode())


def _parse(w: dict) -> CweEntry:
    mitigations = tuple(m["Description"] for m in (w.get("PotentialMitigations") or []) if m.get("Description"))
    return CweEntry(
        id=str(w.get("ID", "")),
        name=w.get("Name", ""),
        description=w.get("Description", ""),
        mitigations=mitigations,
    )


def lookup(
    cwe_id: str,
    *,
    ttl_days: float = 7.0,
    allow_network: bool = True,
    cache_path: Path | None = None,
    timeout: float = 10.0,
) -> CweEntry | None:
    path = cache_path or _cache_path()
    cache = _load_cache(path)
    entry = cache["entries"].get(cwe_id)
    if entry is not None and not _stale(entry["ts"], ttl_days):
        return _parse(entry["data"])

    if allow_network:
        with contextlib.suppress(Exception):
            body = _get_json(f"{_API_URL}/{cwe_id}", timeout)
            weaknesses = body.get("Weaknesses") or []
            if weaknesses:
                data = weaknesses[0]
                cache["entries"][cwe_id] = {"data": data, "ts": time.time()}
                _save_cache(path, cache)
                return _parse(data)

    if entry is not None:
        return _parse(entry["data"])
    return None
