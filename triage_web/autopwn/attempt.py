from __future__ import annotations

from dataclasses import dataclass


@dataclass
class Attempt:
    strategy: str
    ok: bool
    seconds: float
    detail: str = ""
    flag: str | None = None
    script: str = ""
    confidence: str = ""
