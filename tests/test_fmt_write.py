"""Phase 56 (Lane A x10) tests: fmt_write, the format-string arbitrary write.

Fixtures are hand-built ELF64 executables imported from test_heap (same
minimal dynamic image the heap family tests use). The sink sweep needs real
disassembly, so gating tests monkeypatch registry._fmt_sink_for; the pure
%hn chunk math is pinned byte-exactly and needs no runtime at all.
"""

from __future__ import annotations

import re

import pytest
from test_heap import BASE, ET_DYN, TARGET, WIN, _build_dyn_elf, _view_of

from triage_web.autopwn import registry, strat_fmt_write
from triage_web.autopwn.strat_fmt_write import build_write_payload, pick_got_target, write_chunks

FAKE_SINK = BASE + 0x1192


# --------------------------------------------------------------------------
# pure payload core: (fmt_arg_offset, {addr: value}, bits) -> bytes
# --------------------------------------------------------------------------


def test_write_chunks_64_bit_splits_into_four_hn_chunks():
    assert write_chunks(TARGET, WIN, 64) == [
        (TARGET, WIN & 0xFFFF),
        (TARGET + 2, (WIN >> 16) & 0xFFFF),
        (TARGET + 4, 0),
        (TARGET + 6, 0),
    ]


def test_write_chunks_32_bit_splits_into_two():
    assert write_chunks(TARGET, WIN, 32) == [(TARGET, WIN & 0xFFFF), (TARGET + 2, (WIN >> 16) & 0xFFFF)]


def test_build_write_payload_exact_bytes():
    # offset 6, one 64-bit GOT write at TARGET -> WIN. Counts are emitted
    # ascending (0, 0, 0x40, 0x1160) so the printed total never decreases;
    # the address block trails the format text and lands at args 11..14
    # (fmt words + pad = 5 stack slots after the offset-6 slot).
    got = build_write_payload(6, {TARGET: WIN}, 64)
    assert got == (
        b"%11$hn%12$hn%64c%13$hn%4384c%14$hnAAAAAA"
        b"\x1c@@\x00\x00\x00\x00\x00"
        b"\x1e@@\x00\x00\x00\x00\x00"
        b"\x1a@@\x00\x00\x00\x00\x00"
        b"\x18@@\x00\x00\x00\x00\x00"
    )
    assert len(got) == 72


def test_build_write_payload_printed_total_equals_max_count():
    # the %Nc totals must sum to the largest 16-bit chunk, or later %hn
    # writes clobber earlier ones
    got = build_write_payload(6, {TARGET: WIN}, 64)
    counts = [int(m) for m in re.findall(rb"%(\d+)c", got)]
    assert sum(counts) == WIN & 0xFFFF


def test_build_write_payload_rejects_bad_inputs():
    with pytest.raises(ValueError):
        build_write_payload(0, {TARGET: WIN}, 64)
    with pytest.raises(ValueError):
        build_write_payload(6, {TARGET: WIN}, 16)


# --------------------------------------------------------------------------
# gating and scoring (sink sweep patched; the real sweep needs disassembly)
# --------------------------------------------------------------------------


def test_score_positive_tier_58_local(tmp_path, monkeypatch):
    fx = _build_dyn_elf(tmp_path / "bin", imports=("printf", "puts"))
    monkeypatch.setattr(registry, "_fmt_sink_for", lambda v: FAKE_SINK)
    scored = registry._score_fmt_write(_view_of(fx))
    assert scored is not None
    score, why = scored
    assert score == 58
    assert f"{FAKE_SINK:#x}" in why and "%hn" in why


def test_score_tier_66_networked(tmp_path, monkeypatch):
    fx = _build_dyn_elf(tmp_path / "bin", imports=("printf", "puts", "socket"))
    monkeypatch.setattr(registry, "_fmt_sink_for", lambda v: FAKE_SINK)
    scored = registry._score_fmt_write(_view_of(fx))
    assert scored is not None
    score, _ = scored
    assert score == 66


def test_score_none_without_detected_sink(tmp_path):
    # printf imports alone are not enough: the real sweep on this fixture
    # finds no call site (padding bytes, no disassemblable code)
    fx = _build_dyn_elf(tmp_path / "bin", imports=("printf", "puts"))
    assert registry._score_fmt_write(_view_of(fx)) is None


def test_score_none_when_stack_family_owns_the_sink(tmp_path, monkeypatch):
    # "read" is a BOF sink: the stack family owns it, fmt_write declines
    fx = _build_dyn_elf(tmp_path / "bin", imports=("printf", "puts", "read"))
    monkeypatch.setattr(registry, "_fmt_sink_for", lambda v: FAKE_SINK)
    assert registry._score_fmt_write(_view_of(fx)) is None


def test_score_none_without_reads_input(tmp_path, monkeypatch):
    fx = _build_dyn_elf(tmp_path / "bin", imports=("printf", "puts"), with_fmt=False, blob=b"")
    monkeypatch.setattr(registry, "_fmt_sink_for", lambda v: FAKE_SINK)
    assert registry._score_fmt_write(_view_of(fx)) is None


def test_format_string_gate_requires_detected_sink(tmp_path, monkeypatch):
    # the tightened format_string row: fires on the detected sink ...
    fx = _build_dyn_elf(tmp_path / "bin", imports=("printf", "puts"))
    monkeypatch.setattr(registry, "_fmt_sink_for", lambda v: FAKE_SINK)
    scored = registry._score_format_string(_view_of(fx))
    assert scored is not None
    score, why = scored
    assert score == 45 and "detected" in why
    # ... and stays silent when the sweep finds nothing
    monkeypatch.setattr(registry, "_fmt_sink_for", lambda v: None)
    assert registry._score_format_string(_view_of(fx)) is None


def test_plan_orders_fmt_write_between_angr_and_uncalled_fn(tmp_path, monkeypatch):
    fx = _build_dyn_elf(tmp_path / "bin", imports=("printf", "puts"))
    monkeypatch.setattr(registry, "_fmt_sink_for", lambda v: FAKE_SINK)
    names = [p.name for p in registry.plan(_view_of(fx))]
    assert "fmt_write" in names
    assert names.index("fmt_write") == names.index("angr") + 1


# --------------------------------------------------------------------------
# solve: honest declines and emitted script
# --------------------------------------------------------------------------


def test_solve_rejects_non_elf(tmp_path):
    bad = tmp_path / "notelf.bin"
    bad.write_bytes(b"MZ" + bytes(64))
    r = strat_fmt_write.solve_fmt_write(str(bad))
    assert not r.ok
    assert "not an elf" in r.reason.lower()
    assert not r.script


def test_solve_rejects_wrong_machine(tmp_path):
    fx = _build_dyn_elf(tmp_path / "bin", imports=("printf", "puts"))
    raw = bytearray(fx.read_bytes())
    raw[0x12:0x14] = (243).to_bytes(2, "little")  # e_machine = 243 (AArch64-ish): not x86
    fx.write_bytes(bytes(raw))
    r = strat_fmt_write.solve_fmt_write(str(fx))
    assert not r.ok
    assert "unsupported machine" in r.reason


def test_solve_no_sink_declines_honestly(tmp_path):
    fx = _build_dyn_elf(tmp_path / "bin", imports=("printf", "puts"))
    r = strat_fmt_write.solve_fmt_write(str(fx))
    assert not r.ok
    assert "no uncontrolled printf sink" in r.reason


def test_solve_pie_declines_honestly(tmp_path, monkeypatch):
    fx = _build_dyn_elf(tmp_path / "piebin", imports=("printf", "puts"), funcs=(("get_flag", WIN),), e_type=ET_DYN)
    monkeypatch.setattr(strat_fmt_write, "find_fmt_sink_site", lambda *a, **k: FAKE_SINK)
    r = strat_fmt_write.solve_fmt_write(str(fx))
    assert not r.ok
    assert "pie" in r.reason.lower() and "recon only" in r.reason


def _solve_with_writable_gates(tmp_path, monkeypatch):
    """A non-PIE image with sink + GOT slot + win, so solve reaches the runtime
    phase (which the fake run_script answers)."""
    fx = _build_dyn_elf(tmp_path / "bin", imports=("printf", "puts", "exit"), funcs=(("get_flag", WIN),))
    monkeypatch.setattr(strat_fmt_write, "find_fmt_sink_site", lambda *a, **k: FAKE_SINK)
    return fx


def test_solve_no_runtime_emits_script_with_payload(tmp_path, monkeypatch):
    fx = _solve_with_writable_gates(tmp_path, monkeypatch)

    class FakeProc:  # pragma: no cover - attribute shape only
        stdout = b""
        stderr = b""
        timed_out = False
        runnable = False
        text = "python not available"

    monkeypatch.setattr(strat_fmt_write, "run_script", lambda script, timeout=60.0: FakeProc())
    r = strat_fmt_write.solve_fmt_write(str(fx))
    assert r.script is not None
    s = r.script
    assert re.search(r"GOT = 0x[0-9a-f]+", s)  # concrete GOT slot for the write
    assert f"WIN = {WIN:#x}" in s
    assert "%hn" in s and "%n" not in s.replace("%hn", "")
    assert "FMTW-HIT" in s and "FMTW-MISS" in s and "FMTW-NOOFF" in s
    assert "\u2014" not in s and "\u2013" not in s  # no em-dashes: parity guard
    assert not r.ok
    assert "could not run" in r.reason


def test_solve_oracle_hit_with_fake_run_script(tmp_path, monkeypatch):
    fx = _solve_with_writable_gates(tmp_path, monkeypatch)

    class FakeProc:
        stdout = b'FMTW-HIT {"offset": 8, "flag": "flag{fmtw}"}\n'
        stderr = b""
        timed_out = False
        runnable = True
        text = ""

    monkeypatch.setattr(strat_fmt_write, "run_script", lambda script, timeout=60.0: FakeProc())
    r = strat_fmt_write.solve_fmt_write(str(fx))
    assert r.ok, r.reason
    assert r.flag == "flag{fmtw}"
    assert r.offset == 8


def test_solve_noooff_honest_reason(tmp_path, monkeypatch):
    fx = _solve_with_writable_gates(tmp_path, monkeypatch)

    class FakeProc:
        stdout = b"FMTW-NOOFF\n"
        stderr = b""
        timed_out = False
        runnable = True
        text = ""

    monkeypatch.setattr(strat_fmt_write, "run_script", lambda script, timeout=60.0: FakeProc())
    r = strat_fmt_write.solve_fmt_write(str(fx))
    assert not r.ok
    assert "stack crawl found no slot-aligned input marker" in r.reason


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


def test_pick_got_target_prefers_in_order_and_declines_without_slots():
    assert pick_got_target({}) is None
    assert pick_got_target({"memcpy": TARGET}) is None  # not a preferred import
    assert pick_got_target({"memcpy": TARGET, "puts": BASE + 0x800}) == (BASE + 0x800, "puts")


def test_solve_unreadable_target_declines(tmp_path, monkeypatch):
    monkeypatch.setattr(strat_fmt_write, "target_kind", lambda p: "elf")
    r = strat_fmt_write.solve_fmt_write(str(tmp_path / "gone.elf"))
    assert not r.ok
    assert "unreadable target" in r.reason


def test_solve_non_elf_magic_declines(tmp_path, monkeypatch):
    junk = tmp_path / "junk.bin"
    junk.write_bytes(b"JUNKJUNKJUNKJUNK")
    monkeypatch.setattr(strat_fmt_write, "target_kind", lambda p: "elf")
    r = strat_fmt_write.solve_fmt_write(str(junk))
    assert not r.ok
    assert "not an ELF image" in r.reason


def test_solve_unknown_elf_class_declines(tmp_path, monkeypatch):
    weird = tmp_path / "weird.elf"
    weird.write_bytes(b"\x7fELF" + bytes([9]) + bytes(19))
    monkeypatch.setattr(strat_fmt_write, "target_kind", lambda p: "elf")
    r = strat_fmt_write.solve_fmt_write(str(weird))
    assert not r.ok
    assert "not a 32/64-bit little-endian x86 ELF" in r.reason


def test_solve_32bit_non_x86_declines(tmp_path):
    # ELF class 1 (32-bit) wants e_machine 3; an x86_64 machine byte mismatches
    p32 = tmp_path / "m32.elf"
    p32.write_bytes(b"\x7fELF" + bytes([1, 1, 1, 0]) + bytes(8) + (62).to_bytes(2, "little") + bytes(6))
    r = strat_fmt_write.solve_fmt_write(str(p32))
    assert not r.ok
    assert "unsupported machine for fmt_write" in r.reason


def test_solve_loader_failure_declines(tmp_path, monkeypatch):
    # the loader ctor is lazy, so the failure branch is exercised with a
    # failing BinaryLoader (same stubbing discipline as run_script)
    import triage_web.loader as loader_mod

    fx = _build_dyn_elf(tmp_path / "bin", imports=("printf", "puts"))

    def boom(_path):
        raise RuntimeError("loader exploded")

    monkeypatch.setattr(loader_mod, "BinaryLoader", boom)
    r = strat_fmt_write.solve_fmt_write(str(fx))
    assert not r.ok
    assert "target did not load" in r.reason


def test_solve_no_disassembler_declines(tmp_path, monkeypatch):
    from triage_web.autopwn import strat_fmt

    fx = _build_dyn_elf(tmp_path / "bin", imports=("printf", "puts"))
    monkeypatch.setattr(strat_fmt, "_mk_disasm", lambda info: None)
    r = strat_fmt_write.solve_fmt_write(str(fx))
    assert not r.ok
    assert "no disassembler for this arch/bits" in r.reason


def test_solve_no_got_slot_declines(tmp_path, monkeypatch):
    from triage_web.autopwn import strat_heap

    fx = _build_dyn_elf(tmp_path / "bin", imports=("printf", "puts"))
    monkeypatch.setattr(strat_fmt_write, "find_fmt_sink_site", lambda *a, **k: FAKE_SINK)
    monkeypatch.setattr(strat_heap, "_got_slots", lambda ldr: {})
    r = strat_fmt_write.solve_fmt_write(str(fx))
    assert not r.ok
    assert "no GOT slot to hijack" in r.reason


def test_solve_no_win_declines(tmp_path, monkeypatch):
    # GOT slots exist for the preferred imports, but the image has no win function
    fx = _build_dyn_elf(tmp_path / "bin", imports=("printf", "puts", "exit"))
    monkeypatch.setattr(strat_fmt_write, "find_fmt_sink_site", lambda *a, **k: FAKE_SINK)
    r = strat_fmt_write.solve_fmt_write(str(fx))
    assert not r.ok
    assert "no win function in the image" in r.reason


def test_solve_retries_once_without_marker_then_reports_miss(tmp_path, monkeypatch):
    fx = _solve_with_writable_gates(tmp_path, monkeypatch)

    class Proc:
        def __init__(self, out):
            self.stdout = out
            self.stderr = b""
            self.timed_out = False
            self.runnable = True
            self.text = ""

    runs = iter([Proc(b"transient spawn noise\n"), Proc(b"FMTW-MISS\n")])
    monkeypatch.setattr(strat_fmt_write, "run_script", lambda script, timeout=60.0: next(runs))
    r = strat_fmt_write.solve_fmt_write(str(fx))
    assert any("one retry with the same script" in ln for ln in r.log)
    assert not r.ok
    assert "write did not land or produced no flag" in r.reason


def test_solve_reports_timeout_reason(tmp_path, monkeypatch):
    fx = _solve_with_writable_gates(tmp_path, monkeypatch)

    class FakeProc:
        stdout = b"no verdict marker here\n"
        stderr = b""
        timed_out = True
        runnable = True
        text = ""

    monkeypatch.setattr(strat_fmt_write, "run_script", lambda script, timeout=60.0: FakeProc())
    r = strat_fmt_write.solve_fmt_write(str(fx))
    assert not r.ok
    assert "local solve timed out" in r.reason


def test_solve_reports_nofmt_reason(tmp_path, monkeypatch):
    fx = _solve_with_writable_gates(tmp_path, monkeypatch)

    class FakeProc:
        stdout = b"FMTW-NOFMT\n"
        stderr = b""
        timed_out = False
        runnable = True
        text = ""

    monkeypatch.setattr(strat_fmt_write, "run_script", lambda script, timeout=60.0: FakeProc())
    r = strat_fmt_write.solve_fmt_write(str(fx))
    assert not r.ok
    assert "write layout did not converge for the %hn chunks" in r.reason


# --------------------------------------------------------------------------
# registry wiring
# --------------------------------------------------------------------------


def test_registry_wiring():
    assert registry._BY_NAME["fmt_write"].name == "fmt_write"
    assert registry.is_remote_capable("fmt_write") is False
    # appended at the END of STRATEGIES so a concurrent lane adding entries
    # mid-list does not conflict (heap/pivot/triton discipline)
    names = [s.name for s in registry.STRATEGIES]
    assert names[-3] == "fmt_write"
    assert names[-2] == "one_gadget" and names[-1] == "partial_overwrite"
    assert len(names) == 36
    strat = registry._BY_NAME["fmt_write"]
    assert strat.score is registry._score_fmt_write
    assert len(names) == len(set(names))
