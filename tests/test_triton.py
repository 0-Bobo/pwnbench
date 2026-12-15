"""Phase 51 Triton concolic tests: availability probe, evidence knob
gathering, auto-populated script emission, honest score gating, the
sandbox-solve flow with a fake run_script, and registry wiring."""

from __future__ import annotations

import threading
from pathlib import Path

import pytest

from triage_web.autopwn import registry
from triage_web.autopwn.runner import ProcResult
from triage_web.autopwn.strat_triton import (
    TritonPlanData,
    TritonResult,
    _build_script,
    _parse_candidate,
    gather,
    solve_triton,
    triton_probe,
)

FLAG = "flag{triton_concolic_test}"
CANDIDATE = b"AAAABBBB"


@pytest.fixture(autouse=True)
def _fresh_probe_cache():
    # triton_probe() is lru_cached; keep tests independent of call order
    triton_probe.cache_clear()
    yield
    triton_probe.cache_clear()


def _cmp_row(addr: str | None = "0x401234", value: object = None, note: str = "strcmp") -> dict:
    if value is None:
        value = {"a": "AAAA", "b": FLAG, "result": 1}
    return {
        "schema": "triage-evidence/1",
        "seq": 0,
        "kind": "cmp_value",
        "addr": addr,
        "value": value,
        "size": None,
        "note": note,
        "ts": 0.0,
    }


def _view(target: Path | str, evidence: tuple[dict, ...] = (), **overrides: object) -> registry.StaticView:
    fields: dict = {
        "path": str(target),
        "fmt": "ELF",
        "arch": "x86_64",
        "bits": 64,
        "imports": frozenset({"strcmp"}),
        "func_names": frozenset({"main"}),
        "strings_lc": "",
        "wins": (),
        "smc_reason": None,
        "evidence": evidence,
    }
    fields.update(overrides)
    return registry.StaticView(**fields)


def _proc(stdout: bytes = b"", returncode: int = 0, **kw: object) -> ProcResult:
    return ProcResult(returncode=returncode, stdout=stdout, stderr=b"", timed_out=False, seconds=1.0, cmd="fake", **kw)


# --- availability probe -------------------------------------------------------


def test_probe_native_uses_find_spec(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("importlib.util.find_spec", lambda name: object() if name == "triton" else None)
    assert triton_probe() == "native"
    triton_probe.cache_clear()  # the probe caches; clear before the negative case
    monkeypatch.setattr("importlib.util.find_spec", lambda name: None)
    assert triton_probe() == "missing"


# --- gather: auto-populating the template knobs --------------------------------


def test_gather_populates_knobs_from_rows(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(
        "triage_web.autopwn.strat_angr.resolve_branch_targets",
        lambda p, **k: ((0x401500,), (0x401520,), ["resolved win at 0x401500"]),
    )
    rows = (
        _cmp_row(addr="0x401234"),
        _cmp_row(addr="0x401300", value={"a": "ABCDEFGH", "b": "XYZ", "result": 0}, note="strncmp"),
    )
    data = gather(str(tmp_path / "t"), rows)
    assert data is not None
    assert data.check_addr == 0x401234
    assert data.input_addr == 0x70000000
    assert data.side_len == len(FLAG)  # longest printable compare side
    assert data.input_len == len(FLAG)
    assert data.success_addr == 0x401500
    assert data.fail_addr == 0x401520
    assert any("0x401234" in n for n in data.notes)


def test_gather_defaults_input_len_without_sides(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("triage_web.autopwn.strat_angr.resolve_branch_targets", lambda p, **k: ([], [], []))
    data = gather(str(tmp_path / "t"), (_cmp_row(value=1),))
    assert data is not None
    assert data.side_len is None
    assert data.input_len == 32
    assert any("defaulted" in n for n in data.notes)


def test_gather_declines_without_cmp_rows(tmp_path: Path):
    assert gather(str(tmp_path / "t"), ()) is None
    assert gather(str(tmp_path / "t"), ({"kind": "syscall", "addr": "0x401000", "value": 1},)) is None


def test_gather_declines_with_unusable_address(tmp_path: Path):
    assert gather(str(tmp_path / "t"), (_cmp_row(addr="zz"),)) is None
    assert gather(str(tmp_path / "t"), (_cmp_row(addr=None),)) is None


# --- script emission -----------------------------------------------------------


def test_build_script_embeds_auto_populated_knobs():
    data = TritonPlanData(check_addr=0x401234, input_len=26, side_len=26, success_addr=0x401500, fail_addr=0x401520)
    script = _build_script("tgt", 64, data)
    assert "CHECK_ADDR   = 0x401234" in script
    assert "INPUT_ADDR   = 0x70000000" in script
    assert "INPUT_LEN    = 26" in script
    assert "SUCCESS_ADDR = 0x401500" in script
    assert "FAIL_ADDR    = 0x401520" in script
    assert "ARCH.X86_64 if 64 == 64" in script
    assert "ctx.symbolizeMemory" in script
    assert "TT-CANDIDATE" in script
    compile(script, "t", "exec")  # standalone-valid python


def test_build_script_32bit_variant():
    script = _build_script("tgt", 32, TritonPlanData(check_addr=0x401000))
    assert "ARCH.X86_64 if 32 == 64" in script
    assert "ctx.registers.esp" in script
    assert "MemoryAccess(sp + 4, 4), INPUT_ADDR" in script
    compile(script, "t", "exec")


def test_parse_candidate_takes_last_marker():
    text = "TT-CANDIDATE 41414141\nTT-CANDIDATE " + FLAG.encode().hex() + "\n"
    assert _parse_candidate(text) == FLAG.encode()
    assert _parse_candidate("no marker here") is None
    assert _parse_candidate("TT-CANDIDATE zzzz") is None


# --- score gating ---------------------------------------------------------------


def test_score_triton_full_tier_with_compare_evidence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("triage_web.autopwn.strat_triton.triton_probe", lambda: "native")
    monkeypatch.setattr("triage_web.autopwn.registry._score_angr", lambda v: (35, "angr low"))
    monkeypatch.setattr(
        "triage_web.autopwn.strat_angr.resolve_branch_targets", lambda p, **k: ((0x401500,), (0x401520,), [])
    )
    score, why = registry._score_triton(_view(tmp_path / "t", evidence=(_cmp_row(),)))
    assert score == 58
    assert "inline compare at 0x401234" in why
    assert f"{len(FLAG)} bytes expected" in why
    assert "below the stack family" in why


def test_score_triton_degraded_tier_without_input_length(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("triage_web.autopwn.strat_triton.triton_probe", lambda: "native")
    monkeypatch.setattr("triage_web.autopwn.registry._score_angr", lambda v: (35, "angr low"))
    monkeypatch.setattr("triage_web.autopwn.strat_angr.resolve_branch_targets", lambda p, **k: ([], [], []))
    score, why = registry._score_triton(_view(tmp_path / "t", evidence=(_cmp_row(value=1),)))
    assert score == 46
    assert "no input-length signal" in why


def test_score_triton_static_gate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("triage_web.autopwn.strat_triton.triton_probe", lambda: "native")
    monkeypatch.setattr("triage_web.autopwn.registry._score_angr", lambda v: None)
    target = tmp_path / "t"
    assert registry._score_triton(_view(target, evidence=(_cmp_row(),), fmt="PE")) is None
    assert registry._score_triton(_view(target, evidence=(_cmp_row(),), arch="arm")) is None


def test_score_triton_declines_when_probe_missing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("triage_web.autopwn.strat_triton.triton_probe", lambda: "missing")
    assert registry._score_triton(_view(tmp_path / "t", evidence=(_cmp_row(),))) is None


def test_score_triton_declines_without_cmp_evidence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("triage_web.autopwn.strat_triton.triton_probe", lambda: "native")
    assert registry._score_triton(_view(tmp_path / "t")) is None
    assert registry._score_triton(_view(tmp_path / "t", evidence=({"kind": "syscall", "addr": "0x401000"},))) is None


def test_score_triton_declines_when_angr_confident(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("triage_web.autopwn.strat_triton.triton_probe", lambda: "native")
    monkeypatch.setattr("triage_web.autopwn.strat_angr.resolve_branch_targets", lambda p, **k: ([], [], []))
    v = _view(tmp_path / "t", evidence=(_cmp_row(),))
    monkeypatch.setattr("triage_web.autopwn.registry._score_angr", lambda v: (60, "angr confident"))
    assert registry._score_triton(v) is None
    monkeypatch.setattr("triage_web.autopwn.registry._score_angr", lambda v: (75, "angr very confident"))
    assert registry._score_triton(v) is None
    monkeypatch.setattr("triage_web.autopwn.registry._score_angr", lambda v: (59, "angr just below confident"))
    assert registry._score_triton(v) is not None and registry._score_triton(v)[0] == 58


def test_score_triton_declines_when_evidence_lacks_address(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("triage_web.autopwn.strat_triton.triton_probe", lambda: "native")
    monkeypatch.setattr("triage_web.autopwn.registry._score_angr", lambda v: None)
    assert registry._score_triton(_view(tmp_path / "t", evidence=(_cmp_row(addr="zz"),))) is None


def test_score_ordering_against_documented_neighbors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    # 58 slots between pie_ret2libc (63) and heap (55); the degraded tier 46
    # sits below heap (55) and pivot (52); angr at its confident baseline (60,
    # registry._ANGR_CONFIDENT) excludes triton entirely.
    monkeypatch.setattr("triage_web.autopwn.strat_triton.triton_probe", lambda: "native")
    monkeypatch.setattr("triage_web.autopwn.registry._score_angr", lambda v: None)
    monkeypatch.setattr("triage_web.autopwn.strat_angr.resolve_branch_targets", lambda p, **k: ([], [], []))
    assert registry._ANGR_CONFIDENT == 60
    full = registry._score_triton(_view(tmp_path / "t", evidence=(_cmp_row(),)))
    partial = registry._score_triton(_view(tmp_path / "t", evidence=(_cmp_row(value=1),)))
    assert full is not None and full[0] == 58
    assert partial is not None and partial[0] == 46
    assert 46 < 52 < 55 < 58 < 60 <= 63  # pivot, heap, triton, angr gate, pie_ret2libc


# --- solve flow over the sandbox plumbing ---------------------------------------


def test_solve_declines_non_elf(tmp_path: Path):
    txt = tmp_path / "plain.txt"
    txt.write_text("hello")
    assert solve_triton(str(txt)).reason == "not an ELF target"


def test_solve_declines_when_probe_missing(crackme_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("triage_web.autopwn.strat_triton.triton_probe", lambda: "missing")
    r = solve_triton(str(crackme_path))
    assert r.reason == "triton unavailable in the solver environment; strategy cannot run"
    assert r.script == ""


def test_solve_declines_unsupported_arch(crackme_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("triage_web.autopwn.strat_triton.triton_probe", lambda: "native")

    class FakeLoader:
        arch = "arm"
        bits = 64

        def __init__(self, path):
            pass

        def close(self):
            pass

    monkeypatch.setattr("triage_web.loader.BinaryLoader", FakeLoader)
    assert "unsupported arch for Triton concolic" in solve_triton(str(crackme_path)).reason


def test_solve_declines_when_loader_fails(crackme_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("triage_web.autopwn.strat_triton.triton_probe", lambda: "native")

    class BoomLoader:
        def __init__(self, path):
            raise Exception("boom")

    monkeypatch.setattr("triage_web.loader.BinaryLoader", BoomLoader)
    assert solve_triton(str(crackme_path)).reason == "loader failed (boom)"


def test_solve_declines_without_compare_evidence(crackme_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("triage_web.autopwn.strat_triton.triton_probe", lambda: "native")
    monkeypatch.setattr("triage_web.autopwn.evidence.collect", lambda p, **k: ())
    r = solve_triton(str(crackme_path))
    assert r.reason == "no usable compare evidence: evidence.collect returned no cmp_value rows"


def test_solve_declines_when_rows_lack_address(crackme_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("triage_web.autopwn.strat_triton.triton_probe", lambda: "native")
    monkeypatch.setattr("triage_web.autopwn.evidence.collect", lambda p, **k: (_cmp_row(addr="zz"),))
    r = solve_triton(str(crackme_path))
    assert r.reason == "no usable compare evidence: cmp_value rows exist but none carries a usable compare address"


def test_solve_declines_when_cancelled(crackme_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("triage_web.autopwn.strat_triton.triton_probe", lambda: "native")
    monkeypatch.setattr("triage_web.autopwn.evidence.collect", lambda p, **k: (_cmp_row(),))
    cancel = threading.Event()
    cancel.set()
    assert solve_triton(str(crackme_path), cancel=cancel).reason == "cancelled"


def test_solve_emits_script_and_validates_candidate_directly(crackme_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("triage_web.autopwn.strat_triton.triton_probe", lambda: "native")
    monkeypatch.setattr(
        "triage_web.autopwn.evidence.collect",
        lambda p, **k: (_cmp_row(addr="0x401234"), _cmp_row(addr="0x401300", note="strncmp")),
    )
    monkeypatch.setattr(
        "triage_web.autopwn.strat_angr.resolve_branch_targets", lambda p, **k: ((0x401500,), (0x401520,), ["log"])
    )
    seen: dict = {}
    out = f"TT-STATE hit_success=True insns=137 model_vars=26\nTT-CANDIDATE {FLAG.encode().hex()}\n"

    def fake_run_script(src, **kw):
        seen["script"] = src
        seen["kw"] = kw
        return _proc(stdout=out.encode())

    monkeypatch.setattr("triage_web.autopwn.strat_triton.run_script", fake_run_script)
    r = solve_triton(str(crackme_path))
    assert r.ok is True
    assert r.flag == FLAG
    assert r.candidate == FLAG.encode()
    assert "oracle" in r.reason
    # the addresses from the fake evidence land in the emitted script
    script = seen["script"]
    assert "CHECK_ADDR   = 0x401234" in script
    assert "INPUT_ADDR   = 0x70000000" in script
    assert f"INPUT_LEN    = {len(FLAG)}" in script
    assert "SUCCESS_ADDR = 0x401500" in script
    assert "FAIL_ADDR    = 0x401520" in script
    assert r.script == script
    assert seen["kw"]["cancel"] is None


def test_solve_replays_candidate_on_target_when_oracle_declines(crackme_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("triage_web.autopwn.strat_triton.triton_probe", lambda: "native")
    monkeypatch.setattr("triage_web.autopwn.evidence.collect", lambda p, **k: (_cmp_row(addr="0x401234"),))
    monkeypatch.setattr(
        "triage_web.autopwn.strat_angr.resolve_branch_targets", lambda p, **k: ((0x401500,), (0x401520,), [])
    )
    out = f"TT-STATE hit_success=True insns=90 model_vars=8\nTT-CANDIDATE {CANDIDATE.hex()}\n"
    monkeypatch.setattr(
        "triage_web.autopwn.strat_triton.run_script",
        lambda src, **kw: _proc(stdout=out.encode()),
    )
    seen: dict = {}

    def fake_run_target(path, stdin=b"", **kw):
        seen["stdin"] = stdin
        return _proc(stdout=b"nice job, the flag is flag{triton_concolic_test}\n")

    monkeypatch.setattr("triage_web.autopwn.strat_triton.run_target", fake_run_target)
    r = solve_triton(str(crackme_path))
    assert r.ok is True
    assert r.flag == FLAG
    assert "replayed" in r.reason
    assert seen["stdin"] == b"AAAABBBB\n"


def test_solve_miss_reason_when_candidate_fails_everywhere(crackme_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("triage_web.autopwn.strat_triton.triton_probe", lambda: "native")
    monkeypatch.setattr("triage_web.autopwn.evidence.collect", lambda p, **k: (_cmp_row(addr="0x401234"),))
    monkeypatch.setattr(
        "triage_web.autopwn.strat_angr.resolve_branch_targets", lambda p, **k: ((0x401500,), (0x401520,), [])
    )
    out = f"TT-STATE hit_success=False insns=5 model_vars=8\nTT-CANDIDATE {CANDIDATE.hex()}\n"
    monkeypatch.setattr(
        "triage_web.autopwn.strat_triton.run_script",
        lambda src, **kw: _proc(stdout=out.encode()),
    )
    monkeypatch.setattr(
        "triage_web.autopwn.strat_triton.run_target",
        lambda path, **kw: _proc(stdout=b"wrong\n"),
    )
    r = solve_triton(str(crackme_path))
    assert r.ok is False
    assert r.flag is None
    assert r.candidate == b"AAAABBBB"
    # the run's TT- diagnostic is the honest reason, joined with the replay note
    assert "TT-STATE hit_success=False insns=5 model_vars=8" in r.reason
    assert "replay produced no oracle-accepted flag" in r.reason


def test_solve_reports_nomodel_diagnostic(crackme_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("triage_web.autopwn.strat_triton.triton_probe", lambda: "native")
    monkeypatch.setattr("triage_web.autopwn.evidence.collect", lambda p, **k: (_cmp_row(addr="0x401234"),))
    monkeypatch.setattr(
        "triage_web.autopwn.strat_angr.resolve_branch_targets", lambda p, **k: ((0x401500,), (0x401520,), [])
    )
    monkeypatch.setattr(
        "triage_web.autopwn.strat_triton.run_script",
        lambda src, **kw: _proc(
            returncode=4,
            stdout=b"TT-NOMODEL no path-predicate model after 200000 insns (hit_success=False)\n",
        ),
    )
    r = solve_triton(str(crackme_path))
    assert r.ok is False
    assert r.candidate is None
    assert r.reason == "TT-NOMODEL no path-predicate model after 200000 insns (hit_success=False)"


def test_solve_reports_timeout(crackme_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("triage_web.autopwn.strat_triton.triton_probe", lambda: "native")
    monkeypatch.setattr("triage_web.autopwn.evidence.collect", lambda p, **k: (_cmp_row(addr="0x401234"),))
    monkeypatch.setattr(
        "triage_web.autopwn.strat_angr.resolve_branch_targets", lambda p, **k: ((0x401500,), (0x401520,), [])
    )
    monkeypatch.setattr(
        "triage_web.autopwn.strat_triton.run_script",
        lambda src, **kw: ProcResult(returncode=0, stdout=b"", stderr=b"", timed_out=True, seconds=90.0, cmd="fake"),
    )
    assert solve_triton(str(crackme_path)).reason == "solver script timed out after 90s"


def test_solve_reports_unrunnable(crackme_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("triage_web.autopwn.strat_triton.triton_probe", lambda: "native")
    monkeypatch.setattr("triage_web.autopwn.evidence.collect", lambda p, **k: (_cmp_row(addr="0x401234"),))
    monkeypatch.setattr(
        "triage_web.autopwn.strat_angr.resolve_branch_targets", lambda p, **k: ((0x401500,), (0x401520,), [])
    )
    monkeypatch.setattr(
        "triage_web.autopwn.strat_triton.run_script",
        lambda src, **kw: ProcResult(
            returncode=-1,
            stdout=b"",
            stderr=b"",
            timed_out=False,
            seconds=0.0,
            cmd="fake",
            runnable=False,
            note="no python runtime for solver scripts (this build requires Linux)",
        ),
    )
    assert solve_triton(str(crackme_path)).reason == "no python runtime for solver scripts (this build requires Linux)"


def test_solve_reports_runtime_triton_unavailable(crackme_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("triage_web.autopwn.strat_triton.triton_probe", lambda: "native")
    monkeypatch.setattr("triage_web.autopwn.evidence.collect", lambda p, **k: (_cmp_row(addr="0x401234"),))
    monkeypatch.setattr(
        "triage_web.autopwn.strat_angr.resolve_branch_targets", lambda p, **k: ((0x401500,), (0x401520,), [])
    )
    monkeypatch.setattr(
        "triage_web.autopwn.strat_triton.run_script",
        lambda src, **kw: _proc(
            returncode=3,
            stdout=b"TRITON_UNAVAILABLE: the solver environment has no triton; cannot run\n",
        ),
    )
    assert (
        solve_triton(str(crackme_path)).reason
        == "solver environment reported triton unavailable at run time (probe raced or drifted)"
    )


# --- registry wiring ------------------------------------------------------------


def test_triton_strategy_wired_last():
    names = [s.name for s in registry.STRATEGIES]
    assert "triton_concolic" in names
    assert names[-8] == "triton_concolic"  # appended before the Phase 56 tail, heap/pivot discipline
    assert names[-9] == "pivot"
    assert names[-6] == "gs_vm"  # Phase 54 trails it
    assert names[-5] == "meda" and names[-4] == "medisplay"  # Phase 56 trail that
    assert names[-1] == "partial_overwrite" and names[-2] == "one_gadget" and names[-3] == "fmt_write"
    strat = registry._BY_NAME["triton_concolic"]
    assert strat.score is registry._score_triton
    assert strat.run is registry._run_triton
    assert strat.remote_capable is False


def test_run_triton_declines_remote(tmp_path: Path):
    ctx = registry.RunCtx(path=str(tmp_path), flag_pattern=None, remaining=60.0, remote=("127.0.0.1", 9999))
    attempt = registry._run_triton(ctx)
    assert attempt.ok is False
    assert attempt.strategy == "triton_concolic"
    assert attempt.detail == "triton solver is local-only this phase"


def test_run_triton_forwards_ctx_and_builds_attempt(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    captured: dict = {}

    def fake_solve(path, *, flag_pattern=None, timeout=90.0, cancel=None):
        captured.update(path=path, flag_pattern=flag_pattern, timeout=timeout, cancel=cancel)
        return TritonResult(ok=True, flag=FLAG, candidate=b"c" * 60, script="SCRIPT", reason="accepted")

    monkeypatch.setattr("triage_web.autopwn.strat_triton.solve_triton", fake_solve)
    cancel = threading.Event()
    ctx = registry.RunCtx(path=str(tmp_path / "t"), flag_pattern=r"flag\{[^}]*\}", remaining=300.0, cancel=cancel)
    attempt = registry._run_triton(ctx)
    assert captured["path"] == str(tmp_path / "t")
    assert captured["flag_pattern"] == r"flag\{[^}]*\}"
    assert captured["timeout"] == 120.0  # min(120, max(40, remaining))
    assert captured["cancel"] is cancel
    assert attempt.ok is True
    assert attempt.flag == FLAG
    assert attempt.script == "SCRIPT"
    assert "candidate=" in attempt.detail
    assert "accepted" in attempt.detail
