"""solve() budget/cancel/telemetry/watchdog behavior."""

from __future__ import annotations

import json

from _autopwn_helpers import _no_evidence


def test_solve_time_budget_skips_later_strategies(monkeypatch, autopwn_samples):
    import triage_web.autopwn as ap

    monkeypatch.setattr(ap, "_run_strategy", lambda *a, **k: ap.Attempt("x", False, 0.0, "no"))
    _no_evidence(monkeypatch)
    monkeypatch.setattr(ap.time, "monotonic", _clock([0, 0, 999, 999, 999, 999]))
    res = ap.solve(str(autopwn_samples["memflag"]), budget_s=1)
    assert any("time budget" in a["detail"] for a in res.attempts)


def test_solve_breaks_immediately_on_a_preset_cancel_token(monkeypatch, autopwn_samples):
    import threading

    import triage_web.autopwn as ap

    def _must_not_run(*a, **k):
        raise AssertionError("must not dispatch a strategy when cancel is already set")

    monkeypatch.setattr(ap, "_run_strategy", _must_not_run)
    _no_evidence(monkeypatch)
    cancel = threading.Event()
    cancel.set()
    events: list[dict] = []
    res = ap.solve(
        str(autopwn_samples["memflag"]), only=["emulate"], budget_s=30, on_event=events.append, cancel=cancel
    )
    assert any(e["kind"] == "cancelled" for e in events)
    assert not res.success


def test_solve_streams_progress_events(monkeypatch, autopwn_samples):
    import triage_web.autopwn as ap

    _no_evidence(monkeypatch)
    events: list[dict] = []
    res = ap.solve(str(autopwn_samples["memflag"]), only=["emulate"], budget_s=30, on_event=events.append)

    kinds = [e["kind"] for e in events]
    assert kinds[0] == "recon"
    # Evidence rows stream between recon and plan; anything before
    # "plan" must be an evidence row kind.
    from triage_web.autopwn.evidence import KINDS

    pre_plan = kinds[1 : kinds.index("plan")]
    assert all(k in KINDS for k in pre_plan)
    assert "strategy_start" in kinds and "strategy_done" in kinds
    assert kinds[-1] == "done"
    done = events[-1]["result"]
    assert done["success"] == res.success and done["flag"] == res.flag
    start = next(e for e in events if e["kind"] == "strategy_start")
    assert start["name"] == "emulate" and start["total"] == 1


def test_solve_without_on_event_is_unchanged(autopwn_samples):
    import triage_web.autopwn as ap

    a = ap.solve(str(autopwn_samples["memflag"]), only=["emulate"], budget_s=30)
    b = ap.solve(str(autopwn_samples["memflag"]), only=["emulate"], budget_s=30, on_event=lambda _e: None)
    assert (a.success, a.flag, a.strategy) == (b.success, b.flag, b.strategy)


def test_solve_carries_recon_and_writes_telemetry(monkeypatch, tmp_path, autopwn_samples):
    import triage_web.autopwn as ap

    log = tmp_path / "results.jsonl"
    monkeypatch.setenv("TRIAGE_RESULTS", str(log))
    _no_evidence(monkeypatch)
    res = ap.solve(str(autopwn_samples["memflag"]), only=["emulate"], budget_s=30)
    assert res.recon.get("arch") == "x86_64"
    rows = [json.loads(x) for x in log.read_text().splitlines()]
    assert rows[-1]["path"].endswith("memflag")
    assert rows[-1]["success"] is True and rows[-1]["strategy"] == "emulate"
    assert rows[-1]["arch"] == "x86_64"


def test_solve_handles_an_unloadable_binary(monkeypatch, tmp_path, autopwn_samples):
    import triage_web.autopwn as ap

    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "r.jsonl"))

    def _boom(_path, **_kw):
        raise ValueError("mangled section header")

    monkeypatch.setattr(ap, "recon", _boom)
    monkeypatch.setattr(ap, "_run_strategy", lambda *a, **k: ap.Attempt("emulate", False, 0.0, "nope"))
    res = ap.solve(str(autopwn_samples["memflag"]), only=["emulate"], budget_s=10)
    assert not res.success
    assert res.recon["error"].startswith("ValueError:")


def test_solve_returns_cleanly_when_the_binary_cannot_be_loaded(monkeypatch, tmp_path):
    import triage_web.autopwn as ap

    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "r.jsonl"))
    res = ap.solve(str(tmp_path / "does-not-exist"), budget_s=5)
    assert not res.success and res.attempts == []
    assert res.recon["error"].startswith("FileNotFoundError:")

    forced = ap.solve(str(tmp_path / "does-not-exist"), only=["emulate"], budget_s=5)
    assert not forced.success and [a["strategy"] for a in forced.attempts] == ["emulate"]


def test_record_swallows_a_write_failure(monkeypatch, tmp_path):
    import triage_web.autopwn as ap

    blocker = tmp_path / "not-a-dir"
    blocker.write_bytes(b"x")
    monkeypatch.setenv("TRIAGE_RESULTS", str(blocker / "sub" / "results.jsonl"))
    ap._record(ap.SolveResult("p", False, None, None, 0.1))


def test_summary_failure_line_names_the_notes():
    from triage_web.autopwn import SolveResult

    r = SolveResult("bin", False, None, None, 2.0, notes="angr: no path", attempts=[{"strategy": "angr"}])
    s = r.summary()
    assert s.startswith("[-]") and "angr: no path" in s and "recon" in s


def _clock(values):
    it = iter(values)
    last = [0]

    def _now():
        try:
            last[0] = next(it)
        except StopIteration:
            pass
        return last[0]

    return _now
