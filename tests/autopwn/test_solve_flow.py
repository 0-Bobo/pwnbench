"""solve() flow: strategy choice, summary, findings, notes."""

from __future__ import annotations

import shutil

import pytest
from _autopwn_helpers import _no_evidence

from triage_web.autopwn import recon, solve


def _hunt_target(tmp_path, autopwn_samples):
    # a real flag artifact next to the binary flips the run into flag-hunt
    # mode, the only mode where a strategy-produced flag may be claimed
    target = tmp_path / "memflag"
    shutil.copy2(autopwn_samples["memflag"], target)
    return target


def test_solve_memflag_end_to_end(monkeypatch, autopwn_samples):
    _no_evidence(monkeypatch)
    res = solve(str(autopwn_samples["memflag"]), budget_s=40)
    assert res.success and res.strategy == "emulate"
    # mechanism mode: no remote or real artifact exists, so the runtime-built
    # value stays unclaimed even though the exploit completed
    assert res.flag is None
    assert res.attempts[0]["strategy"] == "emulate"


def test_solve_emits_evidence_rows_and_threads_them_into_the_plan(autopwn_samples):
    # solve() runs the evidence pass between recon and classify; rows
    # flow through the SSE queue as their own kind values and boost the plan.
    pytest.importorskip("unicorn")
    from triage_web.autopwn import strat_emulate

    if not strat_emulate.HAS_UNICORN:
        pytest.skip("unicorn import failed inside strat_emulate")
    events: list[dict] = []
    solve(str(autopwn_samples["memflag"]), budget_s=120, on_event=events.append)
    kinds = [e.get("kind") for e in events]
    rows = [e for e in events if e.get("schema") == "triage-evidence/1"]
    assert rows, "solve must emit evidence rows between recon and plan"
    # ordering holds positionally regardless of duplicate kinds
    positions = [i for i, e in enumerate(events) if e.get("schema") == "triage-evidence/1"]
    assert kinds.index("recon") < positions[0] < kinds.index("plan")
    recon_event = next(e for e in events if e.get("kind") == "recon")
    assert recon_event["recon"].get("evidence"), "recon payload carries the evidence rows"
    plan_event = next(e for e in events if e.get("kind") == "plan")
    assert any("dynamic evidence" in p["why"] for p in plan_event["plan"])


def test_solve_records_every_attempt_on_failure(tmp_path):
    bad = tmp_path / "x.elf"
    bad.write_bytes(b"\x7fELF" + b"\x00" * 60)
    res = solve(str(bad), only=["emulate"], budget_s=10)
    assert not res.success
    assert res.attempts and res.notes


def test_solve_only_filter_forces_an_unlisted_strategy(monkeypatch, autopwn_samples):
    _no_evidence(monkeypatch)
    res = solve(str(autopwn_samples["keycheck"]), only=["ret2win"], budget_s=20)
    assert [a["strategy"] for a in res.attempts] == ["ret2win"]


def test_solve_rejects_a_non_flag_shaped_candidate(monkeypatch, tmp_path, autopwn_samples):
    import triage_web.autopwn as ap
    from triage_web.autopwn import strat_emulate

    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "r.jsonl"))
    monkeypatch.setattr(
        strat_emulate,
        "emulate_for_flag",
        lambda *a, **k: strat_emulate.EmulateResult(True, flag="admin", reason="emulated"),
    )
    res = ap.solve(str(autopwn_samples["memflag"]), only=["emulate"], budget_s=10)
    assert not res.success and res.flag is None
    assert "rejected non-flag-shaped candidate 'admin'" in res.attempts[-1]["detail"]


def test_solve_accepts_a_short_flag_shaped_candidate(monkeypatch, tmp_path, autopwn_samples):
    import triage_web.autopwn as ap
    from triage_web.autopwn import strat_emulate

    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "r.jsonl"))
    monkeypatch.setattr(
        strat_emulate,
        "emulate_for_flag",
        lambda *a, **k: strat_emulate.EmulateResult(True, flag="FLAG{ok}", reason="emulated"),
    )
    target = _hunt_target(tmp_path, autopwn_samples)
    (tmp_path / "flag.txt").write_text("FLAG{ok}\n", encoding="utf-8")
    res = ap.solve(str(target), only=["emulate"], budget_s=10)
    assert res.success and res.flag == "FLAG{ok}"


def test_solve_honours_a_custom_flag_pattern(monkeypatch, tmp_path, autopwn_samples):
    import triage_web.autopwn as ap
    from triage_web.autopwn import strat_emulate

    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "r.jsonl"))
    monkeypatch.setattr(
        strat_emulate,
        "emulate_for_flag",
        lambda *a, **k: strat_emulate.EmulateResult(True, flag="SERIAL-424242", reason="emulated"),
    )
    target = _hunt_target(tmp_path, autopwn_samples)
    (tmp_path / "flag.txt").write_text("SERIAL-424242\n", encoding="utf-8")
    res = ap.solve(str(target), only=["emulate"], budget_s=10, flag_pattern=r"SERIAL-\d+")
    assert res.success and res.flag == "SERIAL-424242"


def test_solve_preserves_angr_verified_confidence(monkeypatch, tmp_path, autopwn_samples):
    import triage_web.autopwn as ap
    from triage_web.autopwn import registry, strat_angr

    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "r.jsonl"))
    _no_evidence(monkeypatch)
    monkeypatch.setattr(
        registry,
        "solver_call",
        lambda ref, result_cls, **k: strat_angr.AngrResult(True, flag="SYN{dead}", confidence="verified"),
    )
    target = _hunt_target(tmp_path, autopwn_samples)
    (tmp_path / "flag.txt").write_text("SYN{dead}\n", encoding="utf-8")
    res = ap.solve(str(target), only=["angr"], budget_s=10)
    assert res.success and res.flag == "SYN{dead}" and res.strategy == "angr"
    assert res.attempts[-1]["confidence"] == "verified"


def test_solve_preserves_angr_shape_only_confidence_on_a_recovered_flag(monkeypatch, tmp_path, autopwn_samples):
    import triage_web.autopwn as ap
    from triage_web.autopwn import registry, strat_angr

    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "r.jsonl"))
    _no_evidence(monkeypatch)
    monkeypatch.setattr(
        registry,
        "solver_call",
        lambda ref, result_cls, **k: strat_angr.AngrResult(True, flag="flag{junk}", confidence="shape-only"),
    )
    target = _hunt_target(tmp_path, autopwn_samples)
    (tmp_path / "flag.txt").write_text("flag{junk}\n", encoding="utf-8")
    res = ap.solve(str(target), only=["angr"], budget_s=10)
    assert res.success and res.flag == "flag{junk}"
    assert res.attempts[-1]["confidence"] == "shape-only"


def test_solve_finish_solved_default_still_applies_to_a_non_angr_strategy(monkeypatch, tmp_path, autopwn_samples):
    import triage_web.autopwn as ap
    from triage_web.autopwn import strat_emulate

    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "r.jsonl"))
    monkeypatch.setattr(
        strat_emulate,
        "emulate_for_flag",
        lambda *a, **k: strat_emulate.EmulateResult(ok=True, flag="flag{nonangr}", stdout=b"flag{nonangr}"),
    )
    target = _hunt_target(tmp_path, autopwn_samples)
    (tmp_path / "flag.txt").write_text("flag{nonangr}\n", encoding="utf-8")
    res = ap.solve(str(target), only=["emulate"], budget_s=10)
    assert res.success and res.flag == "flag{nonangr}"
    assert res.attempts[0]["confidence"] == "solved"


def test_recon_shape(autopwn_samples):
    data = recon(str(autopwn_samples["ret2win"]))
    assert data["arch"] == "x86_64"
    assert data["format"] == "ELF"
    assert any(p["name"] == "ret2win" for p in data["plans"])
    assert "protections" in data


def test_solve_strategy_crash_is_contained(monkeypatch, autopwn_samples):
    import triage_web.autopwn as ap

    def boom(*_a, **_k):
        raise RuntimeError("kaboom")

    monkeypatch.setattr(ap, "_run_strategy", boom)
    _no_evidence(monkeypatch)
    res = solve(str(autopwn_samples["memflag"]), budget_s=10)
    assert not res.success
    assert any("crashed" in a["detail"] for a in res.attempts)


def test_solve_no_flag_notes_name_every_attempted_strategy(monkeypatch, tmp_path):
    import triage_web.autopwn as ap

    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "r.jsonl"))
    res = ap.solve(str(tmp_path / "does-not-exist"), only=["emulate", "ret2win"], budget_s=10)
    assert not res.success
    assert res.attempts
    for att in res.attempts:
        assert {"strategy", "ok", "detail", "confidence"} <= att.keys()
    assert "emulate" in res.notes and "ret2win" in res.notes


def test_solve_no_flag_notes_keep_a_short_finding_but_drop_a_long_one(monkeypatch, tmp_path, autopwn_samples):
    import triage_web.autopwn as ap
    from triage_web.autopwn import strat_ret2win

    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "r.jsonl"))
    _no_evidence(monkeypatch)

    monkeypatch.setattr(
        strat_ret2win,
        "solve_ret2win",
        lambda path, **k: strat_ret2win.Ret2WinResult(
            ok=False, win="win", win_addr=0x401234, offset=40, reason="exploit ran but produced no flag"
        ),
    )
    short_res = ap.solve(str(autopwn_samples["memflag"]), only=["ret2win"], budget_s=10)
    assert "win=win@0x401234 offset=40" in short_res.notes
    assert "win=win@0x401234 offset=40" in short_res.attempts[0]["detail"]

    monkeypatch.setattr(
        strat_ret2win,
        "solve_ret2win",
        lambda path, **k: strat_ret2win.Ret2WinResult(
            ok=False, win="w" * 200, win_addr=0x401234, offset=40, reason="exploit ran but produced no flag"
        ),
    )
    long_res = ap.solve(str(autopwn_samples["memflag"]), only=["ret2win"], budget_s=10)
    assert "offset=40" not in long_res.notes
    assert "offset=40" in long_res.attempts[0]["detail"]
