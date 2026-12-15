"""Phase 56 (Lane A x10) tests: one_gadget, the constraint-checked
execve("/bin/sh") fallback for the ret2libc family.

Candidates come from bundled one_gadget tool output (never fabricated); the
constraint model runs against a synthetic all-zero stack frame. No real
one_gadget tool or runtime is needed anywhere in this file.
"""

from __future__ import annotations

import dataclasses

from test_heap import _GLIBC_235, _build_dyn_elf, _view_of

from triage_web.autopwn import registry, strat_one_gadget, strat_pivot
from triage_web.autopwn.strat_one_gadget import (
    OneGadget,
    parse_one_gadgets,
    satisfying,
    synthetic_frame,
    unsatisfied_constraints,
)

_TOOL_OUTPUT = """
0x4f2c5e execve("/bin/sh", rsp+0x70, environ)
constraints:
  rsp + 0x70 == NULL

0x4f322e execve("/bin/sh", rsp+0x28, environ)
constraints:
  rsp + 0x28 == NULL
  r12 == NULL

0x10a2fc execve("/bin/sh", rsp+0x400, environ)
constraints:
  rsp + 0x400 == NULL
"""


# --------------------------------------------------------------------------
# pure constraint core
# --------------------------------------------------------------------------


def test_parse_one_gadgets_extracts_addr_and_constraints():
    cands = parse_one_gadgets(_TOOL_OUTPUT)
    assert [(hex(c.addr), c.constraints) for c in cands] == [
        ("0x4f2c5e", ["rsp + 0x70 == NULL"]),
        ("0x4f322e", ["rsp + 0x28 == NULL", "r12 == NULL"]),
        ("0x10a2fc", ["rsp + 0x400 == NULL"]),
    ]


def test_parse_one_gadgets_empty_and_garbage():
    assert parse_one_gadgets("") == []
    assert parse_one_gadgets("one_gadget: no candidates found") == []


def test_synthetic_frame_is_all_zero():
    frame = synthetic_frame()
    assert len(frame) > 0
    assert frame == b"\x00" * len(frame)


def test_rsp_offset_constraints_checked_on_the_frame():
    cands = parse_one_gadgets(_TOOL_OUTPUT)
    frame = synthetic_frame()
    by_addr = {c.addr: c for c in cands}
    # in-bounds offset on an all-zero slot: satisfied
    assert unsatisfied_constraints(by_addr[0x4F2C5E], frame) == []
    # offset beyond the synthetic frame: cannot be verified, declined
    assert unsatisfied_constraints(by_addr[0x10A2FC], frame) != []
    # register == NULL form: satisfied on the NULL frame
    assert unsatisfied_constraints(by_addr[0x4F322E], frame) == []


def test_unrecognized_constraint_form_declines():
    g = OneGadget(0x401000, ["r9 == 0x1337"])
    assert unsatisfied_constraints(g) != []


def test_satisfying_filters_in_order():
    cands = parse_one_gadgets(_TOOL_OUTPUT)
    got = satisfying(cands)
    assert [g.addr for g in got] == [0x4F2C5E, 0x4F322E]
    assert satisfying([]) == []


# --------------------------------------------------------------------------
# gating and scoring
# --------------------------------------------------------------------------


def _view(tmp_path, companions=None):
    fx = _build_dyn_elf(tmp_path / "bin", imports=("read", "puts"))
    return _view_of(fx, companions)


def _scarce_probe():
    # pressure(need_qwords=3): est 0x18 + 24 = 48 > cap 40 -> the system()
    # chain does not fit the readable window
    return strat_pivot.PivotProbe(stack_cap=0x28, est_offset=0x18, staging=None)


def test_score_none_without_bundled_libc(tmp_path, monkeypatch):
    monkeypatch.setattr(strat_pivot, "probe_pivot", lambda path: _scarce_probe())
    assert registry._score_one_gadget(_view(tmp_path)) is None


def test_score_none_without_tool_output(tmp_path, monkeypatch):
    # scarcity fires, libc is bundled, but no one_gadget tool output: the
    # candidates are unknown and are never fabricated
    monkeypatch.setattr(strat_pivot, "probe_pivot", lambda path: _scarce_probe())
    libc = tmp_path / "libc.so.6"
    libc.write_bytes(_GLIBC_235)
    assert registry._score_one_gadget(_view(tmp_path, {"libc": str(libc)})) is None


def test_score_none_when_chain_fits_and_no_seccomp(tmp_path, monkeypatch):
    # roomy sink: the 4-slot system() chain fits, no scarcity, no seccomp
    monkeypatch.setattr(strat_pivot, "probe_pivot", lambda path: strat_pivot.PivotProbe())
    libc = tmp_path / "libc.so.6"
    libc.write_bytes(_GLIBC_235)
    view = _view(tmp_path, {"libc": str(libc), "one_gadget": _TOOL_OUTPUT})
    assert registry._score_one_gadget(view) is None


def test_score_tier_56_when_chain_does_not_fit(tmp_path, monkeypatch):
    monkeypatch.setattr(strat_pivot, "probe_pivot", lambda path: _scarce_probe())
    libc = tmp_path / "libc.so.6"
    libc.write_bytes(_GLIBC_235)
    view = _view(tmp_path, {"libc": str(libc), "one_gadget": _TOOL_OUTPUT})
    scored = registry._score_one_gadget(view)
    assert scored is not None
    score, why = scored
    assert score == 56
    assert "does not fit the bounded sink" in why
    assert "2.35" in why and "3 candidate(s)" in why


def test_score_tier_56_on_seccomp_signal_without_scarcity(tmp_path, monkeypatch):
    monkeypatch.setattr(strat_pivot, "probe_pivot", lambda path: strat_pivot.PivotProbe())
    libc = tmp_path / "libc.so.6"
    libc.write_bytes(_GLIBC_235)
    view = _view(tmp_path, {"libc": str(libc), "one_gadget": _TOOL_OUTPUT})
    view = dataclasses.replace(view, capa=frozenset({"seccomp: sandbox filter detected"}))
    scored = registry._score_one_gadget(view)
    assert scored is not None
    score, why = scored
    assert score == 56
    assert "seccomp" in why


# --------------------------------------------------------------------------
# solve: honest declines and emitted script
# --------------------------------------------------------------------------


def test_solve_rejects_non_elf(tmp_path):
    bad = tmp_path / "notelf.bin"
    bad.write_bytes(b"MZ" + bytes(64))
    r = strat_one_gadget.solve_one_gadget(str(bad))
    assert not r.ok
    assert "not an elf" in r.reason.lower()
    assert not r.script


def test_solve_declines_without_libc_companion(tmp_path):
    fx = _build_dyn_elf(tmp_path / "bin", imports=("read", "puts"))
    r = strat_one_gadget.solve_one_gadget(str(fx))
    assert not r.ok
    assert "no bundled libc identity" in r.reason
    assert "fabricating" in r.reason


def test_solve_declines_with_empty_tool_output(tmp_path):
    fx = _build_dyn_elf(tmp_path / "bin", imports=("read", "puts"))
    libc = tmp_path / "libc.so.6"
    libc.write_bytes(_GLIBC_235)
    r = strat_one_gadget.solve_one_gadget(str(fx), companions={"libc": str(libc)})
    assert not r.ok
    assert "tool output missing or empty" in r.reason


def test_solve_declines_when_no_candidate_satisfies(tmp_path):
    fx = _build_dyn_elf(tmp_path / "bin", imports=("read", "puts"))
    libc = tmp_path / "libc.so.6"
    libc.write_bytes(_GLIBC_235)
    # every candidate needs an rsp zone beyond the synthetic frame: all declined
    unsat = (
        '0x10a2fc execve("/bin/sh", rsp+0x400, environ)\n'
        "constraints:\n  rsp + 0x400 == NULL\n\n"
        '0x10a3aa execve("/bin/sh", rsp+0x800, environ)\n'
        "constraints:\n  rsp + 0x800 == NULL\n"
    )
    r = strat_one_gadget.solve_one_gadget(
        str(fx),
        companions={"libc": str(libc), "one_gadget": unsat},
    )
    assert not r.ok
    assert "none of 2 bundled candidate(s)" in r.reason
    assert "synthetic NULL frame" in r.reason


def _solvable_companions(tmp_path):
    libc = tmp_path / "libc.so.6"
    libc.write_bytes(_GLIBC_235)
    return {"libc": str(libc), "one_gadget": _TOOL_OUTPUT}


def test_solve_emits_script_with_payload_and_markers(tmp_path, monkeypatch):
    fx = _build_dyn_elf(tmp_path / "bin", imports=("read", "puts"))

    class FakeProc:
        stdout = b"OG-MISS\n"
        stderr = b""
        timed_out = False
        runnable = True
        text = ""

    monkeypatch.setattr(strat_one_gadget, "run_script", lambda script, timeout=120.0: FakeProc())
    r = strat_one_gadget.solve_one_gadget(str(fx), companions=_solvable_companions(tmp_path))
    assert r.script is not None
    s = r.script
    assert str(0x4F2C5E) in s  # first satisfying candidate is swept (int form)
    assert "OG-HIT" in s and "OG-MISS" in s
    assert "\u2014" not in s and "\u2013" not in s  # no em-dashes: parity guard
    assert "no bundled candidate produced a shell locally" in r.reason


def test_solve_oracle_hit_with_fake_run_script(tmp_path, monkeypatch):
    fx = _build_dyn_elf(tmp_path / "bin", imports=("read", "puts"))

    class FakeProc:
        stdout = b'OG-HIT {"candidate": 5190558, "offset": 40, "flag": "flag{og}"}\n'
        stderr = b""
        timed_out = False
        runnable = True
        text = ""

    monkeypatch.setattr(strat_one_gadget, "run_script", lambda script, timeout=120.0: FakeProc())
    r = strat_one_gadget.solve_one_gadget(str(fx), companions=_solvable_companions(tmp_path))
    assert r.ok, r.reason
    assert r.flag == "flag{og}"
    assert r.candidate == 5190558


# --------------------------------------------------------------------------
# solve: every decline branch and the retry path (coverage parity)
# --------------------------------------------------------------------------


def _junk_elf64(tmp_path, machine=62, name="junk.elf"):
    import struct

    hdr = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
    hdr += struct.pack("<HHI", 2, machine, 1)
    hdr += struct.pack("<QQQ", 0, 0, 64)
    hdr += struct.pack("<IHHHHHH", 0, 64, 0, 0, 0, 0, 0)
    p = tmp_path / name
    p.write_bytes(hdr)
    return p


def test_solve_unreadable_target_declines(tmp_path, monkeypatch):
    monkeypatch.setattr(strat_one_gadget, "target_kind", lambda p: "elf")
    r = strat_one_gadget.solve_one_gadget(str(tmp_path / "gone.elf"))
    assert not r.ok
    assert "unreadable target" in r.reason


def test_solve_non_elf_magic_declines(tmp_path, monkeypatch):
    junk = tmp_path / "junk.bin"
    junk.write_bytes(b"JUNKJUNKJUNKJUNK")
    monkeypatch.setattr(strat_one_gadget, "target_kind", lambda p: "elf")
    r = strat_one_gadget.solve_one_gadget(str(junk))
    assert not r.ok
    assert "not a 64-bit ELF" in r.reason


def test_solve_wrong_machine_declines(tmp_path):
    r = strat_one_gadget.solve_one_gadget(str(_junk_elf64(tmp_path, machine=243, name="arm.elf")))
    assert not r.ok
    assert "unsupported machine for one_gadget" in r.reason


def test_solve_no_exec_segment_declines(tmp_path):
    # phoff = 0: the image declares no program headers, so no executable segment
    r = strat_one_gadget.solve_one_gadget(str(_junk_elf64(tmp_path)))
    assert not r.ok
    assert "no executable segment" in r.reason


def test_solve_reports_spawn_failure_reason(tmp_path, monkeypatch):
    fx = _build_dyn_elf(tmp_path / "bin", imports=("read", "puts"))

    class FakeProc:
        stdout = b""
        stderr = b""
        timed_out = False
        runnable = False
        text = "solver runtime unavailable on this host"

    monkeypatch.setattr(strat_one_gadget, "run_script", lambda script, timeout=120.0: FakeProc())
    r = strat_one_gadget.solve_one_gadget(str(fx), companions=_solvable_companions(tmp_path))
    assert r.script is not None
    assert not r.ok
    assert "solver script could not run" in r.reason


def test_solve_reports_timeout_reason(tmp_path, monkeypatch):
    fx = _build_dyn_elf(tmp_path / "bin", imports=("read", "puts"))

    class FakeProc:
        stdout = b"no verdict marker here\n"
        stderr = b""
        timed_out = True
        runnable = True
        text = ""

    monkeypatch.setattr(strat_one_gadget, "run_script", lambda script, timeout=120.0: FakeProc())
    r = strat_one_gadget.solve_one_gadget(str(fx), companions=_solvable_companions(tmp_path))
    assert not r.ok
    assert "local solve timed out" in r.reason


def test_solve_retries_once_without_marker_then_reports_miss(tmp_path, monkeypatch):
    fx = _build_dyn_elf(tmp_path / "bin", imports=("read", "puts"))

    class Proc:
        def __init__(self, out):
            self.stdout = out
            self.stderr = b""
            self.timed_out = False
            self.runnable = True
            self.text = ""

    runs = iter([Proc(b"transient spawn noise\n"), Proc(b"OG-MISS\n")])
    monkeypatch.setattr(strat_one_gadget, "run_script", lambda script, timeout=120.0: next(runs))
    r = strat_one_gadget.solve_one_gadget(str(fx), companions=_solvable_companions(tmp_path))
    assert any("one retry with the same script" in ln for ln in r.log)
    assert not r.ok
    assert "no bundled candidate produced a shell locally" in r.reason


# --------------------------------------------------------------------------
# solve loop: ret2libc family sibling skip
# --------------------------------------------------------------------------


def test_solve_skips_ret2libc_family_siblings_after_a_marker_failure(tmp_path, monkeypatch):
    import triage_web.autopwn as ap

    fx = _build_dyn_elf(tmp_path / "bin", imports=("read", "puts"))
    plans = [
        {"name": "ret2libc", "score": 70, "why": "libc identity + leak chain"},
        {"name": "menu_ret2libc", "score": 60, "why": "menu variant of the same chain"},
        {"name": "ret2win", "score": 55, "why": "direct win path"},
    ]
    monkeypatch.setattr(ap, "recon", lambda *a, **k: {"plans": plans})
    ran: list[str] = []

    def fake_run(name, path, flag_pattern, remaining, **_k):
        ran.append(name)
        if name == "ret2libc":
            return ap.Attempt(name, False, 0.1, "GADGET_ERROR: no register-setting gadget in range")
        return ap.Attempt(name, False, 0.1, "no flag")

    monkeypatch.setattr(ap, "_run_strategy", fake_run)
    res = ap.solve(str(fx), budget_s=60)
    attempts = {a["strategy"]: a for a in res.attempts}
    # the sibling row still shows up in the attempts, but its solver never ran
    assert "skipped - ret2libc family sibling ret2libc already failed" in attempts["menu_ret2libc"]["detail"]
    assert "menu_ret2libc" not in ran
    # the first family failure armed the skip via its own emitter marker ...
    assert "GADGET_ERROR:" in attempts["ret2libc"]["detail"]
    # ... while unrelated rows still ran
    assert "ret2libc" in ran and "ret2win" in ran


# --------------------------------------------------------------------------
# registry wiring
# --------------------------------------------------------------------------


def test_registry_wiring():
    assert registry._BY_NAME["one_gadget"].name == "one_gadget"
    assert registry.is_remote_capable("one_gadget") is False
    names = [s.name for s in registry.STRATEGIES]
    assert names[-2] == "one_gadget"
    assert names[-3] == "fmt_write" and names[-1] == "partial_overwrite"
    assert len(names) == 36
    strat = registry._BY_NAME["one_gadget"]
    assert strat.score is registry._score_one_gadget
    assert len(names) == len(set(names))
