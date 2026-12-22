"""Angr symbolic strategy: scoring, timeouts, grade confidence, e2e pin recovery."""

from __future__ import annotations

import pytest

from triage_web.autopwn import solve


@pytest.mark.slow
def test_angr_recovers_the_password_and_flag(autopwn_samples):
    from triage_web.autopwn.strat_angr import solve_with_angr

    r = solve_with_angr(str(autopwn_samples["keycheck"]), input_len=24, step_budget=12000)
    assert r.ok
    assert r.stdin == b"sup3rs3cr3t"
    assert r.flag == "flag{keycheck_symbolic}"


def test_angr_reports_a_reason_when_it_cannot_load(tmp_path):
    from triage_web.autopwn.strat_angr import solve_with_angr

    bad = tmp_path / "bad.elf"
    bad.write_bytes(b"\x7fELF" + b"\x00" * 40)
    r = solve_with_angr(str(bad), step_budget=200)
    assert not r.ok and r.reason
    assert r.confidence == "unconfirmed"


def test_angr_no_success_path_self_grades_unconfirmed_with_a_pattern(autopwn_samples):
    from triage_web.autopwn.strat_angr import solve_with_angr

    r = solve_with_angr(str(autopwn_samples["keycheck"]), step_budget=0, flag_pattern=r"^flag\{[a-z_]+\}$")
    assert not r.ok
    assert r.confidence == "unconfirmed"


@pytest.mark.slow
def test_angr_solves_an_argv_only_overflow_via_the_symbolic_argv_fallback(crackme_path):
    import triage_web.autopwn as ap

    att = ap._run_strategy("angr", str(crackme_path), None, 90)
    assert att.ok and att.flag == "FLAG{ok}"
    assert "via symbolic argv" in att.detail


@pytest.mark.slow
def test_solve_recovers_elf64_crackme_end_to_end(crackme_path):
    res = solve(str(crackme_path), budget_s=90)
    # mechanism mode: FLAG{ok} is derived at runtime from the check itself and
    # no remote or real artifact carries it, so it stays unclaimed
    assert res.success and res.flag is None
    assert res.strategy == "angr"


def test_run_angr_tries_symbolic_argv_only_after_stdin_fails(monkeypatch, autopwn_samples):
    import triage_web.autopwn as ap
    from triage_web.autopwn import registry, strat_angr

    calls = []

    def fake(ref, result_cls, **kwargs):
        calls.append(kwargs.get("use_argv", False))
        if kwargs.get("use_argv"):
            return strat_angr.AngrResult(True, stdin=b"X", flag="flag{argv}", stdout=b"ok\n")
        return strat_angr.AngrResult(False, reason="no success state reached")

    monkeypatch.setattr(registry, "solver_call", fake)
    att = ap._run_strategy("angr", str(autopwn_samples["memflag"]), None, 10)
    assert calls == [False, True]
    assert att.ok and att.flag == "flag{argv}"
    assert "via symbolic argv" in att.detail


def test_run_angr_reports_both_attempts_failed(monkeypatch, autopwn_samples):
    import triage_web.autopwn as ap
    from triage_web.autopwn import registry, strat_angr

    monkeypatch.setattr(
        registry, "solver_call", lambda ref, result_cls, **k: strat_angr.AngrResult(False, reason="no success state")
    )
    att = ap._run_strategy("angr", str(autopwn_samples["memflag"]), None, 10)
    assert not att.ok
    assert "no success state" in att.detail
    assert "also tried symbolic argv" in att.detail


def test_grade_confidence_three_states():
    from triage_web.autopwn.strat_angr import grade_confidence

    assert grade_confidence(None, None) == "unconfirmed"
    assert grade_confidence("flag{x}", None) == "needs-replay"
    assert grade_confidence("SYN{dead}", r"^SYN\{[0-9a-f]{4}\}$") == "verified"
    assert grade_confidence("flag{junk}", r"^SYN\{[0-9a-f]{4}\}$") == "shape-only"
    assert grade_confidence(None, r"^SYN\{[0-9a-f]{4}\}$") == "unconfirmed"


def test_grade_confidence_flags_an_unclosed_brace_as_truncated_not_shape_only():
    from triage_web.autopwn.strat_angr import grade_confidence

    assert grade_confidence("flag{0xr0ll0v3r", None) == "truncated"
    assert grade_confidence("flag{0xr0ll0v3r", r"^flag\{.*") == "truncated"
    assert grade_confidence("flag{0xr0ll0v3r}", None) == "needs-replay"


def test_grade_confidence_flags_a_complete_unpatterned_flag_as_needs_replay():
    from triage_web.autopwn.strat_angr import grade_confidence

    assert grade_confidence("flag{this_is_a_test_flag}", None) == "needs-replay"
    assert grade_confidence(None, None) == "unconfirmed"
    assert grade_confidence("SYN{dead}", r"^SYN\{[0-9a-f]{4}\}$") == "verified"
    assert grade_confidence("flag{junk}", r"^SYN\{[0-9a-f]{4}\}$") == "shape-only"
    assert grade_confidence("flag{0xr0ll0v3r", None) == "truncated"


def test_run_angr_threads_confidence_into_the_attempt(monkeypatch, autopwn_samples):
    import triage_web.autopwn as ap
    from triage_web.autopwn import registry, strat_angr

    monkeypatch.setattr(
        registry,
        "solver_call",
        lambda ref, result_cls, **k: strat_angr.AngrResult(True, flag="flag{x}", confidence="verified"),
    )
    att = ap._run_strategy("angr", str(autopwn_samples["memflag"]), None, 10)
    assert att.ok and att.confidence == "verified"


def test_strat_angr_and_ret2win_fall_back_to_angr_claripy_when_unbundled():
    import importlib
    import sys
    import types

    from triage_web.autopwn import strat_angr, strat_ret2win

    sentinel = object()
    fake_angr = types.ModuleType("angr")
    fake_angr.claripy = sentinel
    real_angr, real_claripy = sys.modules.get("angr"), sys.modules.get("claripy")
    sys.modules["angr"] = fake_angr
    sys.modules["claripy"] = None
    try:
        reloaded_angr = importlib.reload(strat_angr)
        reloaded_ret2win = importlib.reload(strat_ret2win)
        assert reloaded_angr.HAS_ANGR and reloaded_angr.claripy is sentinel
        assert reloaded_ret2win.HAS_ANGR and reloaded_ret2win.claripy is sentinel
    finally:
        sys.modules["angr"] = real_angr
        if real_claripy is None:
            sys.modules.pop("claripy", None)
        else:
            sys.modules["claripy"] = real_claripy
        importlib.reload(strat_angr)
        importlib.reload(strat_ret2win)
