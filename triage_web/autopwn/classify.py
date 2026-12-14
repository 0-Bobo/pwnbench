from __future__ import annotations

from triage_web.autopwn.registry import StratPlan, build_view, plan
from triage_web.loader import BinaryLoader

__all__ = ["StratPlan", "classify"]


def classify(
    path: str,
    capa: frozenset[str] = frozenset(),
    companions: dict[str, str] | None = None,
    evidence: tuple[dict, ...] = (),
) -> list[StratPlan]:
    ldr = BinaryLoader(path)
    try:
        return plan(build_view(ldr, capa, companions=companions or {}, evidence=evidence))
    finally:
        ldr.close()
