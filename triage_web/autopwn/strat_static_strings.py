from __future__ import annotations

import re
from dataclasses import dataclass, field

from triage_web.autopwn.runner import extract_flags
from triage_web.autopwn.trace_snapshots import FLAG_PATTERN

_HEX_BODY_RE = re.compile(r"^[0-9a-fA-F]+$")

_DWORD_RUN_MIN = 6


def _decode_word_runs(raw: bytes) -> list[str]:
    out: list[str] = []
    for stride in (4, 8):
        i = 0
        n = len(raw)
        while i + stride * _DWORD_RUN_MIN <= n:
            j = i
            chunk = bytearray()
            while j + stride <= n and raw[j] != 0 and raw[j + 1 : j + stride].count(0) == stride - 1:
                chunk.append(raw[j])
                j += stride
            if len(chunk) >= _DWORD_RUN_MIN:
                text = chunk.decode("latin-1")
                if re.search(FLAG_PATTERN, text):
                    out.append(text)
                i = j
            else:
                i += stride
    return out


@dataclass
class StaticStringsResult:
    ok: bool
    flag: str | None = None
    candidates: list[str] = field(default_factory=list)
    reason: str = ""


def _rank(candidate: str) -> int:
    if "{" in candidate and "}" in candidate:
        candidate = candidate[candidate.index("{") + 1 : candidate.rindex("}")]
    if _HEX_BODY_RE.fullmatch(candidate):
        return 0
    if candidate.isalnum():
        return 1
    return 2


def solve_static_strings(path: str, *, flag_pattern: str | None = None) -> StaticStringsResult:
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
    except OSError as exc:
        return StaticStringsResult(False, reason=f"unreadable: {exc}")
    candidates = extract_flags(raw.decode("latin-1"), flag_pattern)
    if not candidates:
        word_flags = _decode_word_runs(raw)
        candidates.extend(f for f in word_flags if f not in candidates)
        if not candidates:
            return StaticStringsResult(False, reason="no flag-pattern string in the binary")
        best = sorted(candidates, key=_rank)[0]
        return StaticStringsResult(
            True,
            flag=best,
            candidates=candidates,
            reason="flag encoded as zero-padded word array in data",
        )
    ranked = sorted(candidates, key=_rank)
    return StaticStringsResult(True, flag=ranked[0], candidates=candidates, reason="static flag-pattern string")
