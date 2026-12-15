"""POST /api/autopwn solve + companion endpoints."""

from __future__ import annotations

import os

from _autopwn_helpers import _no_evidence
from fastapi.testclient import TestClient

from triage_web import server


def test_api_autopwn_solve_forwards_strategy_and_budget(monkeypatch, autopwn_samples):
    import triage_web.autopwn as ap

    captured = {}

    def fake_solve(
        path,
        *,
        only,
        budget_s,
        flag_pattern,
        use_capa=False,
        companions=None,
        remote=None,
        server_cmd=None,
        args=(),
        stdin="",
        find_binary_flag=False,
    ):
        captured.update(path=path, only=only, budget_s=budget_s, use_capa=use_capa)
        return ap.SolveResult(path, True, "flag{routed}", "emulate", 0.1, proof="p")

    monkeypatch.setattr(ap, "solve", fake_solve)
    c = TestClient(server.app)
    c.post("/api/load", data={"path": str(autopwn_samples["memflag"])})
    body = c.post("/api/autopwn", params={"strategies": "emulate,angr", "budget_s": 5}).json()
    assert body["flag"] == "flag{routed}"
    assert captured["only"] == ["emulate", "angr"]
    assert captured["budget_s"] == 10.0


def test_api_autopwn_no_flag_result_lists_attempts_and_notes(monkeypatch, autopwn_samples):
    import triage_web.autopwn as ap

    def fake_solve(
        path,
        *,
        only,
        budget_s,
        flag_pattern,
        use_capa=False,
        companions=None,
        remote=None,
        server_cmd=None,
        args=(),
        stdin="",
        find_binary_flag=False,
    ):
        return ap.SolveResult(
            path,
            False,
            None,
            None,
            3.4,
            attempts=[
                {
                    "strategy": "ret2win",
                    "ok": False,
                    "seconds": 0.3,
                    "detail": "win=win@0x401234 offset=72 (exploit ran but produced no flag)",
                    "flag": None,
                    "script": "",
                    "confidence": "",
                }
            ],
            notes="ret2win: win=win@0x401234 offset=72 (exploit ran but produced no flag)",
        )

    monkeypatch.setattr(ap, "solve", fake_solve)
    c = TestClient(server.app)
    c.post("/api/load", data={"path": str(autopwn_samples["memflag"])})
    body = c.post("/api/autopwn").json()
    assert body["success"] is False
    assert body["attempts"][0]["strategy"] == "ret2win"
    assert "offset=72" in body["attempts"][0]["detail"]
    assert "ret2win" in body["notes"]


def test_autopwn_companion_threads_end_to_end_to_the_real_run_ctx(monkeypatch, autopwn_samples) -> None:
    import triage_web.autopwn as ap

    captured: dict = {}

    def fake_run_strategy(name, ctx):
        captured["ctx"] = ctx
        return ap.Attempt(name, False, 0.0, "captured for inspection")

    monkeypatch.setattr(ap, "run_strategy", fake_run_strategy)
    _no_evidence(monkeypatch)

    c = TestClient(server.app)
    primary = str(autopwn_samples["memflag"])
    companion = str(autopwn_samples["ret2win"])
    c.post("/api/load", data={"path": primary})
    r = c.post("/api/load/companion", data={"label": "bytecode", "path": companion})
    assert r.status_code == 200
    assert r.json()["companions"] == {"bytecode": os.path.basename(companion)}

    body = c.post("/api/autopwn", params={"strategies": "emulate", "budget_s": 10}).json()
    assert body["recon"]["companions"] == ["bytecode"]
    assert captured["ctx"].companions == {"bytecode": companion}
