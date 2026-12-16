"""Autopwn recon and SSE stream endpoints."""

from __future__ import annotations

import json
import shutil

from _autopwn_helpers import _no_evidence
from fastapi.testclient import TestClient

from triage_web import server


def test_api_autopwn_recon_requires_a_binary(monkeypatch):
    from triage_web.server import Session

    monkeypatch.setattr(server, "_session", Session())
    assert TestClient(server.app).get("/api/autopwn/recon").status_code == 400
    assert TestClient(server.app).post("/api/autopwn").status_code == 400


def test_api_autopwn_recon_and_solve(monkeypatch, tmp_path, autopwn_samples):
    _no_evidence(monkeypatch)
    # a real flag artifact next to the copy keeps the run in flag-hunt mode,
    # the mode where a recovered value may be claimed
    target = tmp_path / "memflag"
    shutil.copy2(autopwn_samples["memflag"], target)
    (tmp_path / "flag.txt").write_text("flag{MEMbuilt_42}\n", encoding="utf-8")
    c = TestClient(server.app)
    assert c.post("/api/load", data={"path": str(target)}).status_code == 200

    rec = c.get("/api/autopwn/recon").json()
    assert rec["arch"] == "x86_64" and rec["plans"]

    body = c.post("/api/autopwn", params={"strategies": "emulate", "budget_s": 40}).json()
    assert body["success"] and body["flag"] == "flag{MEMbuilt_42}"
    assert body["strategy"] == "emulate"
    assert body["attempts"][0]["strategy"] == "emulate"

    writeup = c.post("/api/autopwn/writeup", json=body).json()["markdown"]
    assert "flag{MEMbuilt_42}" in writeup
    assert "Winning strategy: `emulate`" in writeup


def test_api_autopwn_writeup_is_pure_formatting_no_binary_needed():
    c = TestClient(server.app)
    result = {
        "path": "/x/unsolved",
        "success": False,
        "flag": None,
        "strategy": None,
        "seconds": 1.0,
        "proof": "",
        "attempts": [],
        "notes": "every strategy exhausted",
        "recon": {},
    }
    md = c.post("/api/autopwn/writeup", json=result).json()["markdown"]
    assert "Solved: no" in md
    assert "every strategy exhausted" in md


def test_api_autopwn_stream_emits_sse_progress(monkeypatch, tmp_path, autopwn_samples):
    _no_evidence(monkeypatch)
    target = tmp_path / "memflag"
    shutil.copy2(autopwn_samples["memflag"], target)
    (tmp_path / "flag.txt").write_text("flag{MEMbuilt_42}\n", encoding="utf-8")
    c = TestClient(server.app)
    assert c.post("/api/load", data={"path": str(target)}).status_code == 200

    with c.stream(
        "GET",
        "/api/autopwn/stream",
        params={"strategies": "emulate", "budget_s": 40},
        headers={"Origin": "http://localhost:8888"},
    ) as r:
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("text/event-stream")
        events = [json.loads(line[len("data: ") :]) for line in r.iter_lines() if line.startswith("data: ")]

    kinds = [e["kind"] for e in events]
    assert kinds[0] == "recon" and "strategy_done" in kinds and kinds[-1] == "done"
    assert events[-1]["result"]["flag"] == "flag{MEMbuilt_42}"


def test_api_autopwn_stream_no_flag_carries_the_per_strategy_trace(monkeypatch, tmp_path, autopwn_samples):
    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "r.jsonl"))
    _no_evidence(monkeypatch)
    c = TestClient(server.app)
    assert c.post("/api/load", data={"path": str(autopwn_samples["memflag"])}).status_code == 200

    with c.stream(
        "GET",
        "/api/autopwn/stream",
        params={"strategies": "ret2win", "budget_s": 40},
        headers={"Origin": "http://localhost:8888"},
    ) as r:
        assert r.status_code == 200
        events = [json.loads(line[len("data: ") :]) for line in r.iter_lines() if line.startswith("data: ")]

    done_events = [e for e in events if e["kind"] == "strategy_done" and e["name"] == "ret2win"]
    assert len(done_events) == 1
    assert done_events[0]["ok"] is False
    assert done_events[0]["detail"]

    terminal = events[-1]
    assert terminal["kind"] == "done"
    result = terminal["result"]
    assert result["success"] is False
    assert result["attempts"]
    assert result["notes"]


def test_api_autopwn_stream_reports_an_orchestrator_crash(monkeypatch, autopwn_samples):
    c = TestClient(server.app)
    assert c.post("/api/load", data={"path": str(autopwn_samples["memflag"])}).status_code == 200

    def _boom(*a, **k):
        raise RuntimeError("orchestrator exploded")

    monkeypatch.setattr("triage_web.autopwn.solve", _boom)
    with c.stream("GET", "/api/autopwn/stream", headers={"Origin": "http://localhost:8888"}) as r:
        events = [json.loads(line[6:]) for line in r.iter_lines() if line.startswith("data: ")]
    assert events and events[-1]["kind"] == "error" and "orchestrator exploded" in events[-1]["message"]
