"""Evidence oracle finish paths, staged dummy flags, watchdog/fair-share budget."""

from __future__ import annotations

import shutil
import time
from types import SimpleNamespace

from _autopwn_helpers import _no_evidence

from triage_web import autopwn as autopwn_mod

# ---------------------------------------------------------------------------
# evidence-driven finishing (solve-loop integration)
# ---------------------------------------------------------------------------
from triage_web.autopwn import (
    Attempt,
    solve,
)


def test_solve_finishes_directly_from_oracle_accepted_evidence(monkeypatch, tmp_path, autopwn_samples):
    # decrypted_buffer carries the flag itself -> zero strategy runs, zero human
    # input; the loop submits the recovered value to the oracle and finishes.
    # The run needs flag-hunt mode (a real artifact next to the binary) so the
    # oracle value may be claimed.
    rows = (
        {"kind": "cmp_value", "value": {"a": "hunter2", "b": ""}, "note": "strcmp"},
        {"kind": "decrypted_buffer", "value": "flag{MEMbuilt_42}", "note": "post-run memory scan"},
    )
    monkeypatch.setattr(autopwn_mod, "collect_evidence_rows", lambda *a, **k: rows)
    ran: list[str] = []

    def _no_strategy(name, *a, **k):
        ran.append(name)
        return Attempt(name, False, 0.0, "skipped by test")

    monkeypatch.setattr(autopwn_mod, "_run_strategy", _no_strategy)

    target = tmp_path / "memflag"
    shutil.copy2(autopwn_samples["memflag"], target)
    (tmp_path / "flag.txt").write_text("flag{MEMbuilt_42}\n", encoding="utf-8")
    res = solve(str(target), budget_s=30)

    assert res.success is True
    assert res.flag == "flag{MEMbuilt_42}"
    assert res.strategy == "evidence-oracle"
    assert res.attempts[0]["strategy"] == "evidence-oracle"
    assert res.attempts[0]["confidence"] == "solved"
    assert ran == [], "an oracle-accepted evidence flag must finish before the strategy loop"


def test_solve_direct_finish_respects_the_oracle_pattern(monkeypatch, autopwn_samples):
    # evidence flag the challenge oracle rejects -> no early finish; contract
    # holds: the failed solve still returns full recon.
    rows = ({"kind": "decrypted_buffer", "value": "flag{MEMbuilt_42}", "note": "scan"},)
    monkeypatch.setattr(autopwn_mod, "collect_evidence_rows", lambda *a, **k: rows)
    monkeypatch.setattr(
        autopwn_mod,
        "_run_strategy",
        lambda name, *a, **k: Attempt(name, False, 0.0, "skipped by test"),
    )

    res = solve(
        str(autopwn_samples["memflag"]),
        budget_s=30,
        flag_pattern=r"^flag\{different_[!-~]+\}$",
    )

    assert res.success is False
    assert res.recon.get("plans"), "failed solve must still carry full recon"


def test_solve_replays_cmp_value_input_and_finishes_via_oracle(monkeypatch, autopwn_samples):
    # every strategy fails, but cmp_value recovered the exact expected input ->
    # the finishing pass replays it via run_target (sandbox plumbing) and the
    # oracle accepts the target's flag output.
    rows = ({"kind": "cmp_value", "value": {"a": "hunter2", "b": ""}, "note": "strcmp"},)
    monkeypatch.setattr(autopwn_mod, "collect_evidence_rows", lambda *a, **k: rows)
    monkeypatch.setattr(
        autopwn_mod,
        "_run_strategy",
        lambda name, *a, **k: Attempt(name, False, 0.0, "skipped by test"),
    )

    seen: list[bytes] = []

    def _fake_run_target(path, *, stdin=b"", timeout=15.0, **k):
        seen.append(stdin)
        return SimpleNamespace(stdout=b"good job flag{derived_1}\n", stderr=b"")

    from triage_web.autopwn import runner as ap_runner

    monkeypatch.setattr(ap_runner, "run_target", _fake_run_target)

    res = solve(str(autopwn_samples["keycheck"]), budget_s=30)

    assert res.success is True
    assert res.flag == "flag{derived_1}"
    assert res.strategy == "evidence-input"
    assert seen == [b"hunter2\n"], "the derived input must be replayed as stdin"
    assert res.attempts[-1]["strategy"] == "evidence-input"


def test_solve_derived_input_pass_honours_the_budget_deadline(monkeypatch, autopwn_samples):
    # exhausted budget -> deadline check fires before any target run.
    rows = ({"kind": "cmp_value", "value": {"a": "hunter2", "b": ""}, "note": "strcmp"},)
    monkeypatch.setattr(autopwn_mod, "collect_evidence_rows", lambda *a, **k: rows)
    monkeypatch.setattr(
        autopwn_mod,
        "_run_strategy",
        lambda name, *a, **k: Attempt(name, False, 0.0, "skipped by test"),
    )

    from triage_web.autopwn import runner as ap_runner

    def _must_not_run(*a, **k):
        raise AssertionError("deadline exhausted - no target run may happen")

    monkeypatch.setattr(ap_runner, "run_target", _must_not_run)

    res = solve(str(autopwn_samples["memflag"]), budget_s=-1.0)

    assert res.success is False


def test_evidence_input_flag_returns_none_without_candidates():
    from triage_web.autopwn import _evidence_input_flag

    assert _evidence_input_flag("whatever", (), None, deadline=time.monotonic() + 5) is None
    assert _evidence_input_flag("whatever", None, None, deadline=time.monotonic() + 5) is None


def test_evidence_input_flag_survives_a_raising_target(monkeypatch, autopwn_samples):
    from triage_web.autopwn import _evidence_input_flag
    from triage_web.autopwn import runner as ap_runner

    def _boom(*a, **k):
        raise RuntimeError("sandbox gone")

    monkeypatch.setattr(ap_runner, "run_target", _boom)
    rows = ({"kind": "cmp_value", "value": {"a": "hunter2", "b": ""}},)
    assert _evidence_input_flag(str(autopwn_samples["memflag"]), rows, None, deadline=time.monotonic() + 5) is None


def test_evidence_input_flag_returns_none_when_output_has_no_flag(monkeypatch, autopwn_samples):
    from triage_web.autopwn import _evidence_input_flag
    from triage_web.autopwn import runner as ap_runner

    monkeypatch.setattr(
        ap_runner,
        "run_target",
        lambda *a, **k: SimpleNamespace(stdout=b"wrong!", stderr=b""),
    )
    rows = ({"kind": "cmp_value", "value": {"a": "hunter2", "b": ""}},)
    assert _evidence_input_flag(str(autopwn_samples["memflag"]), rows, None, deadline=time.monotonic() + 5) is None


def test_evidence_oracle_flag_rejects_unmatched_candidates():
    from triage_web.autopwn import _evidence_oracle_flag

    rows = ({"kind": "decrypted_buffer", "value": "flag{MEMbuilt_42}"},)
    assert _evidence_oracle_flag(rows, r"^flag\{other_[!-~]+\}$") is None
    assert _evidence_oracle_flag(rows, None) == "flag{MEMbuilt_42}"


def test_staged_dummy_flags_reads_staged_values_and_tolerates_gaps(monkeypatch, autopwn_samples, tmp_path):
    from triage_web.autopwn import _staged_dummy_flags
    from triage_web.autopwn import runner as ap_runner

    assert _staged_dummy_flags(None) == frozenset()
    assert _staged_dummy_flags(tmp_path / "does-not-exist") == frozenset()

    empty = tmp_path / "empty-stage"
    empty.mkdir()
    (empty / "flag").write_text("", encoding="utf-8")
    assert _staged_dummy_flags(empty) == frozenset()

    monkeypatch.setattr(ap_runner, "synthesize_flag", lambda _t: "flag{dummy42}")
    staged = ap_runner.stage_dummy_flag(str(autopwn_samples["memflag"]), force=True)
    assert staged is not None
    assert _staged_dummy_flags(staged) == frozenset({"flag{dummy42}"})


def test_evidence_oracle_flag_skips_the_staged_dummy(monkeypatch, autopwn_samples, tmp_path):
    from triage_web.autopwn import _evidence_oracle_flag, _staged_dummy_flags
    from triage_web.autopwn import runner as ap_runner

    monkeypatch.setattr(ap_runner, "synthesize_flag", lambda _t: "flag{dummy42}")
    staged = ap_runner.stage_dummy_flag(str(autopwn_samples["memflag"]), force=True)
    assert staged is not None
    dummies = _staged_dummy_flags(staged)

    rows = (
        {"kind": "decrypted_buffer", "value": "flag{dummy42}"},
        {"kind": "decrypted_buffer", "value": "flag{real_one}"},
    )
    assert _evidence_oracle_flag(rows, None, exclude=dummies) == "flag{real_one}"
    assert _evidence_oracle_flag(rows[:1], None, exclude=dummies) is None


def test_evidence_input_flag_skips_the_staged_dummy_input_and_output(monkeypatch, autopwn_samples, tmp_path):
    from triage_web.autopwn import _evidence_input_flag, _staged_dummy_flags
    from triage_web.autopwn import runner as ap_runner

    monkeypatch.setattr(ap_runner, "synthesize_flag", lambda _t: "flag{dummy42}")
    staged = ap_runner.stage_dummy_flag(str(autopwn_samples["memflag"]), force=True)
    assert staged is not None
    dummies = _staged_dummy_flags(staged)

    def _must_not_run(*a, **k):
        raise AssertionError("excluded input must never reach the target")

    monkeypatch.setattr(ap_runner, "run_target", _must_not_run)
    rows = ({"kind": "cmp_value", "value": {"a": "flag{dummy42}", "b": ""}},)
    assert (
        _evidence_input_flag(str(staged / "memflag"), rows, None, deadline=time.monotonic() + 5, exclude=dummies)
        is None
    )

    # the target printing the staged dummy must not finish either
    monkeypatch.setattr(
        ap_runner,
        "run_target",
        lambda *a, **k: SimpleNamespace(stdout=b"flag{dummy42}\n", stderr=b""),
    )
    rows = ({"kind": "cmp_value", "value": {"a": "hunter2", "b": ""}},)
    assert (
        _evidence_input_flag(str(staged / "memflag"), rows, None, deadline=time.monotonic() + 5, exclude=dummies)
        is None
    )


# ---------------------------------------------------------------------------
# Per-strategy budget-slice enforcement (solve-loop watchdog, SMD baseline)
# ---------------------------------------------------------------------------


def test_solve_watchdog_moves_on_when_a_strategy_never_yields_its_slice(monkeypatch, autopwn_samples):
    import triage_web.autopwn as ap

    _no_evidence(monkeypatch)
    calls: list[str] = []

    def _second_call_hangs(name, path, flag_pattern, remaining, **_k):
        calls.append(name)
        if len(calls) == 1:
            return ap.Attempt(name, False, 0.0, "no signal")
        time.sleep(30.0)  # far past any slice: only the watchdog can retire this
        return ap.Attempt(name, False, 30.0, "unreachable - watchdog must move on first")

    monkeypatch.setattr(ap, "_run_strategy", _second_call_hangs)
    events: list[dict] = []
    started = time.monotonic()
    res = ap.solve(str(autopwn_samples["memflag"]), only=["emulate", "angr"], budget_s=10, on_event=events.append)
    wall = time.monotonic() - started

    assert not res.success
    assert len(calls) == 2, "loop must proceed to the next plan row after the watchdog fires"
    assert [a["strategy"] for a in res.attempts] == calls
    first, hung = res.attempts
    assert first["ok"] is False and "watchdog" not in first["detail"]
    assert hung["ok"] is False and hung["flag"] is None
    assert "did not yield its budget slice" in hung["detail"] and "watchdog" in hung["detail"]
    assert hung["seconds"] < 12.0  # slice + grace, never the fake's 30s
    assert wall < 14.0  # slice + grace + slack; without the watchdog this is 30s+
    overrun = [e for e in events if e["kind"] == "strategy_overrun"]
    assert overrun and overrun[-1]["name"] == calls[1]
    done = [e for e in events if e["kind"] == "strategy_done" and e["name"] == calls[1]]
    assert done and done[-1]["timed_out"] is True and "watchdog" in done[-1]["detail"]


def test_solve_gives_each_strategy_a_fair_share_of_the_remaining_budget(monkeypatch, autopwn_samples):
    import triage_web.autopwn as ap

    _no_evidence(monkeypatch)
    seen: list[float] = []

    def _probe(name, path, flag_pattern, remaining, **_k):
        seen.append(remaining)
        time.sleep(1.0)  # burn real wall clock inside the slice
        return ap.Attempt(name, False, 1.0, "no")

    monkeypatch.setattr(ap, "_run_strategy", _probe)
    res = ap.solve(str(autopwn_samples["memflag"]), only=["emulate", "angr"], budget_s=10)

    assert not res.success
    assert len(seen) == 2
    # Fair share: 2 planned rows -> the first slice is roughly half the budget
    # (never a fixed default, never the whole budget).
    assert 4.0 < seen[0] <= 5.2, f"first slice should be ~budget/2, got {seen[0]}"
    # The first row returned early (1s of its ~5s share), so the leftover
    # flows forward: the last row gets everything still remaining.
    assert 7.5 < seen[1] <= 9.2, f"last slice should be the remaining budget, got {seen[1]}"
