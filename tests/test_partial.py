"""Phase 56 (Lane A x10) tests: partial_overwrite, the 1-2 byte saved-RIP
partial overwrite for bounded stack sinks.

The pivot probe is monkeypatched throughout (the real probe needs
disassemblable code); the tail cores are pinned byte-exactly and the retry
loop's 1/16 property is checked combinatorially. No runtime needed.
"""

from __future__ import annotations

from test_heap import BASE, ET_DYN, WIN, _build_dyn_elf, _view_of

from triage_web.autopwn import registry, strat_partial, strat_pivot
from triage_web.autopwn.strat_partial import (
    partial_one_byte,
    partial_payloads,
    partial_tails,
    partial_two_byte,
    partial_two_byte_variants,
)

# --------------------------------------------------------------------------
# pure payload cores
# --------------------------------------------------------------------------


def test_one_byte_tail_is_low_byte():
    assert partial_one_byte(WIN) == bytes([WIN & 0xFF])


def test_two_byte_tail_is_low_two_bytes():
    assert partial_two_byte(WIN) == bytes([WIN & 0xFF, (WIN >> 8) & 0xFF])


def test_non_pie_tails_are_exact():
    assert partial_tails(WIN, pie=False) == [bytes([WIN & 0xFF]), bytes([WIN & 0xFF, (WIN >> 8) & 0xFF])]


def test_pie_tails_are_sixteen_high_nibble_variants():
    tails = partial_tails(WIN, pie=True)
    assert len(tails) == 16
    low12 = WIN & 0x0FFF
    for t in tails:
        assert len(t) == 2
        got12 = (t[0] | (t[1] << 8)) & 0x0FFF
        assert got12 == low12  # bits 0-11 are load-base independent: exact
    seen = {(t[0], t[1]) for t in tails}
    assert len(seen) == 16  # all 16 high-nibble guesses are distinct


def test_pie_variants_lead_with_the_exact_guess():
    tails = partial_two_byte_variants(WIN)
    assert tails[0] == partial_two_byte(WIN)


def test_payloads_prefix_the_padding():
    pads = partial_payloads(40, WIN, pie=False)
    assert [mode for mode, _ in pads] == ["1byte", "2byte"]
    for _, payload in pads:
        assert payload[:40] == b"A" * 40
    assert pads[0][1][40:] == partial_one_byte(WIN)
    assert pads[1][1][40:] == partial_two_byte(WIN)


def test_pie_payloads_count_sixteen():
    pads = partial_payloads(24, WIN, pie=True)
    assert len(pads) == 16
    assert pads[0][0] != "1byte"  # PIE cannot pin bits 8+: no 1-byte mode
    assert all(mode.startswith("2byte_pie_") for mode, _ in pads)


# --------------------------------------------------------------------------
# gating and scoring (pivot probe patched)
# --------------------------------------------------------------------------


def _view(tmp_path):
    fx = _build_dyn_elf(tmp_path / "bin", imports=("read", "puts"), funcs=(("get_flag", WIN),))
    return _view_of(fx)


def test_score_none_without_probe(tmp_path, monkeypatch):
    monkeypatch.setattr(strat_pivot, "probe_pivot", lambda path: None)
    assert registry._score_partial(_view(tmp_path)) is None


def test_score_none_when_window_misses(tmp_path, monkeypatch):
    # cap 4+ bytes past the ret slot: a real chain fits, not a partial
    monkeypatch.setattr(
        strat_pivot, "probe_pivot", lambda path: strat_pivot.PivotProbe(stack_cap=0x40, est_offset=0x30)
    )
    assert registry._score_partial(_view(tmp_path)) is None
    # cap at/below the ret slot: the write cannot reach the return address
    monkeypatch.setattr(
        strat_pivot, "probe_pivot", lambda path: strat_pivot.PivotProbe(stack_cap=0x30, est_offset=0x30)
    )
    assert registry._score_partial(_view(tmp_path)) is None


def test_score_tier_51_in_window_and_pivot_declines(tmp_path, monkeypatch):
    monkeypatch.setattr(
        strat_pivot,
        "probe_pivot",
        lambda path: strat_pivot.PivotProbe(stack_cap=0x32, est_offset=0x30, staging=None),
    )
    scored = registry._score_partial(_view(tmp_path))
    assert scored is not None
    score, why = scored
    assert score == 51
    assert "bounded sink (50 bytes, ret at ~+48)" in why
    assert "pivot declines" in why


def test_score_none_when_pivot_would_fire(tmp_path, monkeypatch):
    # a usable global staging buffer means pivot owns this frame
    monkeypatch.setattr(
        strat_pivot,
        "probe_pivot",
        lambda path: strat_pivot.PivotProbe(
            stack_cap=0x32,
            est_offset=0x30,
            pivots={"leave; ret": BASE + 0x1000},
            staging=BASE + 0x4200,
            staging_src="global_sink",
        ),
    )
    assert registry._score_partial(_view(tmp_path)) is None


# --------------------------------------------------------------------------
# solve: honest declines and emitted script
# --------------------------------------------------------------------------


def test_solve_rejects_non_elf(tmp_path):
    bad = tmp_path / "notelf.bin"
    bad.write_bytes(b"MZ" + bytes(64))
    r = strat_partial.solve_partial(str(bad))
    assert not r.ok
    assert "not an elf" in r.reason.lower()
    assert not r.script


def test_solve_declines_without_bounded_sink(tmp_path):
    fx = _build_dyn_elf(tmp_path / "bin", imports=("read", "puts"), funcs=(("get_flag", WIN),))
    r = strat_partial.solve_partial(str(fx))
    assert not r.ok
    assert "no bounded stack sink" in r.reason


def test_solve_declines_when_window_misses(tmp_path, monkeypatch):
    fx = _build_dyn_elf(tmp_path / "bin", imports=("read", "puts"), funcs=(("get_flag", WIN),))
    monkeypatch.setattr(
        strat_pivot, "probe_pivot", lambda path: strat_pivot.PivotProbe(stack_cap=0x60, est_offset=0x30)
    )
    r = strat_partial.solve_partial(str(fx))
    assert not r.ok
    assert "bounded sink cap 96 vs ret offset 48" in r.reason
    assert "1-3 bytes past the return slot" in r.reason


def test_solve_declines_without_win(tmp_path, monkeypatch):
    fx = _build_dyn_elf(tmp_path / "bin", imports=("read", "puts"))
    monkeypatch.setattr(
        strat_pivot, "probe_pivot", lambda path: strat_pivot.PivotProbe(stack_cap=0x32, est_offset=0x30)
    )
    r = strat_partial.solve_partial(str(fx))
    assert not r.ok
    assert "no win function" in r.reason


def _writable_fixture(tmp_path, monkeypatch, *, pie=False):
    fx = _build_dyn_elf(
        tmp_path / ("piebin" if pie else "bin"),
        imports=("read", "puts"),
        funcs=(("get_flag", WIN),),
        e_type=ET_DYN if pie else 2,
    )
    monkeypatch.setattr(
        strat_pivot,
        "probe_pivot",
        lambda path: strat_pivot.PivotProbe(stack_cap=0x32, est_offset=0x30),
    )
    return fx


def test_solve_emits_script_with_all_tails_and_markers(tmp_path, monkeypatch):
    fx = _writable_fixture(tmp_path, monkeypatch)

    class FakeProc:
        stdout = b"PTL-MISS\n"
        stderr = b""
        timed_out = False
        runnable = True
        text = ""

    monkeypatch.setattr(strat_partial, "run_script", lambda script, timeout=120.0: FakeProc())
    r = strat_partial.solve_partial(str(fx))
    assert r.script is not None
    s = r.script
    assert "PTL-HIT" in s and "PTL-MISS" in s
    assert "1byte" in s and "2byte" in s
    assert "\u2014" not in s and "\u2013" not in s  # no em-dashes: parity guard
    assert not r.ok
    assert "no partial tail landed on the win function locally" in r.reason


def test_solve_oracle_hit_1byte_with_fake_run_script(tmp_path, monkeypatch):
    fx = _writable_fixture(tmp_path, monkeypatch)

    class FakeProc:
        stdout = b'PTL-HIT {"mode": "1byte", "flag": "flag{ptl}"}\n'
        stderr = b""
        timed_out = False
        runnable = True
        text = ""

    monkeypatch.setattr(strat_partial, "run_script", lambda script, timeout=120.0: FakeProc())
    r = strat_partial.solve_partial(str(fx))
    assert r.ok, r.reason
    assert r.flag == "flag{ptl}"
    assert r.mode == "1byte"


def test_solve_pie_emits_sixteen_variants(tmp_path, monkeypatch):
    fx = _writable_fixture(tmp_path, monkeypatch, pie=True)

    class FakeProc:
        stdout = b"PTL-MISS\n"
        stderr = b""
        timed_out = False
        runnable = True
        text = ""

    monkeypatch.setattr(strat_partial, "run_script", lambda script, timeout=120.0: FakeProc())
    r = strat_partial.solve_partial(str(fx))
    assert r.script is not None
    assert "2byte_pie_15" in r.script  # the 1/16 retry loop is fully emitted
    assert r.log and "PIE 1/16 variants" in r.log[-1]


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
    monkeypatch.setattr(strat_partial, "target_kind", lambda p: "elf")
    r = strat_partial.solve_partial(str(tmp_path / "gone.elf"))
    assert not r.ok
    assert "unreadable target" in r.reason


def test_solve_non_elf_magic_declines(tmp_path, monkeypatch):
    junk = tmp_path / "junk.bin"
    junk.write_bytes(b"JUNKJUNKJUNKJUNK")
    monkeypatch.setattr(strat_partial, "target_kind", lambda p: "elf")
    r = strat_partial.solve_partial(str(junk))
    assert not r.ok
    assert "not a 64-bit ELF" in r.reason


def test_solve_wrong_machine_declines(tmp_path):
    r = strat_partial.solve_partial(str(_junk_elf64(tmp_path, machine=243, name="arm.elf")))
    assert not r.ok
    assert "unsupported machine for partial overwrite" in r.reason


def test_solve_loader_failure_declines(tmp_path, monkeypatch):
    # the loader ctor is lazy, so the failure branch is exercised with a
    # failing BinaryLoader (same stubbing discipline as run_script)
    import triage_web.loader as loader_mod

    fx = _build_dyn_elf(tmp_path / "bin", imports=("read", "puts"), funcs=(("get_flag", WIN),))
    monkeypatch.setattr(
        strat_pivot, "probe_pivot", lambda path: strat_pivot.PivotProbe(stack_cap=0x32, est_offset=0x30)
    )

    def boom(_path):
        raise RuntimeError("loader exploded")

    monkeypatch.setattr(loader_mod, "BinaryLoader", boom)
    r = strat_partial.solve_partial(str(fx))
    assert not r.ok
    assert "target did not load" in r.reason


def test_solve_reports_spawn_failure_reason(tmp_path, monkeypatch):
    fx = _writable_fixture(tmp_path, monkeypatch)

    class FakeProc:
        stdout = b""
        stderr = b""
        timed_out = False
        runnable = False
        text = "solver runtime unavailable on this host"

    monkeypatch.setattr(strat_partial, "run_script", lambda script, timeout=120.0: FakeProc())
    r = strat_partial.solve_partial(str(fx))
    assert r.script is not None
    assert not r.ok
    assert "solver script could not run" in r.reason


def test_solve_reports_timeout_reason(tmp_path, monkeypatch):
    fx = _writable_fixture(tmp_path, monkeypatch)

    class FakeProc:
        stdout = b"no verdict marker here\n"
        stderr = b""
        timed_out = True
        runnable = True
        text = ""

    monkeypatch.setattr(strat_partial, "run_script", lambda script, timeout=120.0: FakeProc())
    r = strat_partial.solve_partial(str(fx))
    assert not r.ok
    assert "local solve timed out" in r.reason


def test_solve_retries_once_without_marker_then_reports_miss(tmp_path, monkeypatch):
    fx = _writable_fixture(tmp_path, monkeypatch)

    class Proc:
        def __init__(self, out):
            self.stdout = out
            self.stderr = b""
            self.timed_out = False
            self.runnable = True
            self.text = ""

    runs = iter([Proc(b"transient spawn noise\n"), Proc(b"PTL-MISS\n")])
    monkeypatch.setattr(strat_partial, "run_script", lambda script, timeout=120.0: next(runs))
    r = strat_partial.solve_partial(str(fx))
    assert any("one retry with the same script" in ln for ln in r.log)
    assert not r.ok
    assert "no partial tail landed on the win function locally" in r.reason


# --------------------------------------------------------------------------
# registry wiring
# --------------------------------------------------------------------------


def test_registry_wiring():
    assert registry._BY_NAME["partial_overwrite"].name == "partial_overwrite"
    assert registry.is_remote_capable("partial_overwrite") is False
    names = [s.name for s in registry.STRATEGIES]
    assert names[-1] == "partial_overwrite"
    assert names[-3] == "fmt_write" and names[-2] == "one_gadget"
    assert len(names) == 36
    strat = registry._BY_NAME["partial_overwrite"]
    assert strat.score is registry._score_partial
    assert len(names) == len(set(names))
