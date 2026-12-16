"""Regression tests: Unload vs zip archives (BUG 1) and vs live runs (BUG 2).

BUG 1: a zip upload lands in the archive-tree state (renderArchiveTree) with
`state.archive` set but `loaded` false, and the Unload button was never
enabled in that state, so clicking Unload did nothing. The API half
(POST /api/unload) was already correct for every zip path (the archive itself
and extracted members load/unload fine); only the button was dead.

BUG 2: Session.reset() overwrote autopwn_cancel/trace_cancel with None
without set()ing the live events, so Unload abandoned a running autopwn/trace:
the solve thread kept streaming into a dead SSE and a later
/api/autopwn/cancel found None and reported {"cancelled": false} with no
explanation.
"""

from __future__ import annotations

import threading

from fastapi.testclient import TestClient

from triage_web import server


def test_reset_signals_live_cancel_events_before_clearing() -> None:
    server._session.reset()
    autopwn_ev = threading.Event()
    trace_ev = threading.Event()
    capa_ev = threading.Event()
    server._session.autopwn_cancel = autopwn_ev
    server._session.trace_cancel = trace_ev
    server._session.capa_cancel = capa_ev
    server._session.reset()
    assert autopwn_ev.is_set(), "reset must set() a live autopwn cancel event"
    assert trace_ev.is_set(), "reset must set() a live trace cancel event"
    assert capa_ev.is_set(), "reset must set() a live capa cancel event"
    assert server._session.autopwn_cancel is None
    assert server._session.trace_cancel is None
    assert server._session.capa_cancel is None


def test_unload_cancels_a_live_autopwn_run() -> None:
    server._session.reset()
    ev = threading.Event()
    server._session.autopwn_cancel = ev
    r = TestClient(server.app).post("/api/unload")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}
    assert ev.is_set(), "unload must stop an in-flight autopwn run"
    assert server._session.autopwn_cancel is None


def test_unload_cancels_a_live_trace_run() -> None:
    server._session.reset()
    ev = threading.Event()
    server._session.trace_cancel = ev
    r = TestClient(server.app).post("/api/unload")
    assert r.status_code == 200
    assert ev.is_set(), "unload must stop an in-flight trace run"


def test_unload_cancels_a_live_capa_run() -> None:
    server._session.reset()
    ev = threading.Event()
    server._session.capa_cancel = ev
    r = TestClient(server.app).post("/api/unload")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}
    assert ev.is_set(), "unload must stop an in-flight capa analysis"


def test_autopwn_cancel_without_a_run_reports_a_reason() -> None:
    server._session.autopwn_cancel = None
    body = TestClient(server.app).post("/api/autopwn/cancel").json()
    assert body["cancelled"] is False
    assert body.get("reason"), "a no-op cancel must say why, not silently claim"


def test_trace_cancel_without_a_run_reports_a_reason() -> None:
    server._session.trace_cancel = None
    body = TestClient(server.app).post("/api/trace/cancel").json()
    assert body["cancelled"] is False
    assert body.get("reason"), "a no-op cancel must say why, not silently claim"


def test_archive_view_enables_the_unload_button() -> None:
    # BUG 1: renderArchiveTree is the state a zip upload lands in; the Unload
    # button must be clickable there (unloadBinary already handles
    # state.archive via its `!loaded && !state.archive` guard).
    text = TestClient(server.app).get("/").text
    start = text.index("function renderArchiveTree(")
    end = text.index("function pcapConfBadge(", start + len("function renderArchiveTree("))
    body = text[start:end]
    assert "unload-btn" in body, "archive view never enables the Unload button"
    assert "disabled = false" in body
