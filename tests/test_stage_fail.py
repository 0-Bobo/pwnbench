from __future__ import annotations

import pathlib

import pytest

from triage_web.autopwn import solve

SAMPLES = pathlib.Path(__file__).resolve().parent.parent / "samples"


def test_solve_survives_a_stage_dummy_flag_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "triage_web.autopwn.runner.stage_dummy_flag",
        lambda *a, **k: (_ for _ in ()).throw(OSError(1, "staging exploded")),
    )
    events: list = []
    res = solve(str(SAMPLES / "keycheck"), only=["static_strings"], budget_s=60, on_event=events.append)
    assert not any(e.get("kind") == "flag_staged" for e in events)
    assert res.attempts
