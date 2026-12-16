"""VM strategy: scoring, pipeline order, ORM emulator dispatch."""

from __future__ import annotations

import pytest
from _autopwn_helpers import _view


@pytest.mark.slow
def test_vm_solves_a_companion_bytecode_program(vm_samples):
    from triage_web.autopwn.strat_vm import solve_vm

    r = solve_vm(str(vm_samples["binary"]), str(vm_samples["bytecode"]), timeout=30)
    assert r.ok and r.flag == "flag{vm_bytecode_ok}"


def test_vm_reports_no_flag_without_the_right_bytecode(vm_samples, tmp_path):
    from triage_web.autopwn.strat_vm import solve_vm

    wrong_path = tmp_path / "wrong.bytecode"
    wrong_path.write_bytes(bytes([1, 2, 3]) * 5)
    r = solve_vm(str(vm_samples["binary"]), str(wrong_path), timeout=10)
    assert not r.ok and r.flag is None


def test_score_vm_requires_both_a_companion_and_a_static_hint():
    from triage_web.autopwn.registry import _score_vm

    assert _score_vm(_view()) is None
    assert _score_vm(_view(companions={"bytecode": "/x"})) is None
    scored = _score_vm(_view(companions={"bytecode": "/x"}, strings_lc="unknown opcode encountered"))
    assert scored is not None


def test_run_vm_reports_no_bytecode_companion_loaded():
    from triage_web.autopwn.registry import RunCtx, _run_vm

    att = _run_vm(RunCtx(path="x", flag_pattern=None, remaining=30))
    assert not att.ok
    assert "no bytecode companion" in att.detail


@pytest.mark.slow
def test_autopwn_solves_end_to_end_through_the_vm_strategy_with_a_companion(vm_samples, tmp_path, monkeypatch):
    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "r.jsonl"))
    import triage_web.autopwn as ap

    res = ap.solve(
        str(vm_samples["binary"]), companions={"bytecode": str(vm_samples["bytecode"])}, only=["vm"], budget_s=30
    )
    # mechanism mode: the bytecode computes the value at runtime and neither a
    # remote nor a real artifact carries it, so the run completes without
    # claiming a flag
    assert res.success and res.flag is None and res.strategy == "vm"


def test_writeup_vuln_class_covers_the_vm_strategy():
    from triage_web.autopwn.writeup import _VULN_CLASS

    assert _VULN_CLASS["vm"] == "custom VM-interpreter bytecode decode (not a memory-safety bug)"
