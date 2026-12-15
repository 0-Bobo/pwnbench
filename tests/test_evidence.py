"""tests/test_evidence.py: the fail_under=100 gate for the evidence schema module.

Sections: constants → normalizer matrix → flag-shape routing → collector caps →
unicorn collect() gating. All rows are plain dict literals; collect() is driven
through a monkeypatched strat_emulate (no emulator needed on any host).
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from triage_web.autopwn import evidence as ev

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------


def test_schema_constants_match_the_phase36_contract():
    assert ev.SCHEMA_VERSION == "triage-evidence/1"
    assert ev.KINDS == (
        "branch_taken",
        "cmp_value",
        "decrypted_buffer",
        "syscall",
        "stdout_write",
        "flag_candidate",
    )
    assert ev.MAX_ROWS == 512
    assert ev.KIND_TARGETS == {
        "cmp_value": ("argv_checker", "gdb_answers"),
        "decrypted_buffer": ("smc", "emulate"),
        "stdout_write": ("format_string", "fmt_write"),
        "syscall": ("ret2libc", "menu_ret2libc"),
    }


# ---------------------------------------------------------------------------
# Normalizer matrix
# ---------------------------------------------------------------------------


def _cmp_row_raw() -> dict:
    return {
        "kind": "cmp_value",
        "addr": 0x401234,
        "value": {"a": "flag{ok}", "b": "FLAG{no}", "result": 1},
        "size": 9,
        "note": "strcmp@plt",
        "ts": 12.5,
        "evil": "must-be-dropped",
    }


def test_normalize_round_trips_a_fully_populated_row():
    out = ev.normalize(_cmp_row_raw(), seq=3)
    assert out is not None
    assert out["schema"] == "triage-evidence/1"
    assert out["seq"] == 3
    assert out["kind"] == "cmp_value"
    # hex-string address rule: ints survive as lowercase "0x…" strings
    assert out["addr"] == "0x401234"
    assert out["value"] == {"a": "flag{ok}", "b": "FLAG{no}", "result": 1}
    assert out["size"] == 9
    assert out["note"] == "strcmp@plt"
    assert out["ts"] == 12.5
    assert "evil" not in out


def test_normalize_rejects_non_dict_rows_and_unknown_kinds():
    assert ev.normalize(None, seq=0) is None
    assert ev.normalize("cmp_value", seq=0) is None
    assert ev.normalize({"kind": "branch_missed", "addr": 1, "value": 0}, seq=0) is None


def test_normalize_requires_an_address_and_a_supported_value():
    row = {"kind": "cmp_value", "value": 0}
    assert ev.normalize(row, seq=0) is None  # addr missing
    assert ev.normalize({**row, "addr": "zzz"}, seq=0) is None
    assert ev.normalize({**row, "addr": -1}, seq=0) is None
    assert ev.normalize({**row, "addr": True}, seq=0) is None
    assert ev.normalize({**row, "addr": ["0x40"]}, seq=0) is None
    # value missing / bool / None / list all reject the row
    assert ev.normalize({"kind": "cmp_value", "addr": 1}, seq=0) is None
    assert ev.normalize({"kind": "cmp_value", "addr": 1, "value": True}, seq=0) is None
    assert ev.normalize({"kind": "cmp_value", "addr": 1, "value": None}, seq=0) is None
    assert ev.normalize({"kind": "cmp_value", "addr": 1, "value": [1, 2]}, seq=0) is None
    # float values are not part of the schema
    assert ev.normalize({"kind": "cmp_value", "addr": 1, "value": 0.5}, seq=0) is None


def test_normalize_accepts_int_and_truncated_str_values():
    assert ev.normalize({"kind": "syscall", "addr": "0XFF", "value": 1}, seq=0)["value"] == 1
    long = ev.normalize({"kind": "decrypted_buffer", "addr": 1, "value": "x" * 400}, seq=0)
    assert long is not None
    assert len(long["value"]) == ev.MAX_VALUE_CHARS


def test_normalize_dict_values_keep_scalars_and_drop_garbage():
    raw = {
        "kind": "cmp_value",
        "addr": 1,
        "value": {"a": "ok", "b": 7, "c": 0.5, "d": True, "e": None, "f": [1], 2: "no-str-key"},
    }
    out = ev.normalize(raw, seq=0)
    assert out is not None
    assert out["value"] == {"a": "ok", "b": 7, "c": 0.5}
    long = ev.normalize({"kind": "cmp_value", "addr": 1, "value": {"a": "y" * 400}}, seq=0)
    assert long is not None
    assert len(long["value"]["a"]) == ev.MAX_VALUE_CHARS


def test_normalize_defaults_and_size_sanitation():
    out = ev.normalize({"kind": "cmp_value", "addr": 1, "value": 0}, seq=0)
    assert out is not None
    assert out["size"] is None
    assert out["note"] == ""
    assert out["ts"] == 0.0
    for garbage in (True, "64", -1, 1.5):
        out = ev.normalize({"kind": "cmp_value", "addr": 1, "value": 0, "size": garbage}, seq=0)
        assert out is not None
        assert out["size"] is None
    long_note = ev.normalize({"kind": "cmp_value", "addr": 1, "value": 0, "note": "n" * 400}, seq=0)
    assert long_note is not None
    assert len(long_note["note"]) == ev.MAX_NOTE_CHARS


# ---------------------------------------------------------------------------
# flag-shape routing
# ---------------------------------------------------------------------------


def test_flag_shaped_matches_str_and_dict_values_against_flag_pattern():
    assert ev.flag_shaped("flag{MEMbuilt_42}") is True
    assert ev.flag_shaped("no plaintext here") is False
    assert ev.flag_shaped({"a": "FLAG{okay}"}) is True
    assert ev.flag_shaped({"a": 1, "b": None}) is False
    assert ev.flag_shaped(7) is False


# ---------------------------------------------------------------------------
# Collector caps
# ---------------------------------------------------------------------------


def test_collector_assigns_sequential_seqs_and_preserves_order():
    collector = ev.EvidenceCollector()
    assert collector.max_rows == ev.MAX_ROWS
    first = collector.add({"kind": "cmp_value", "addr": 1, "value": 0})
    second = collector.add({"kind": "syscall", "addr": 2, "value": 1})
    assert first is not None and second is not None
    assert (first["seq"], second["seq"]) == (0, 1)
    assert [row["kind"] for row in collector.rows] == ["cmp_value", "syscall"]
    assert collector.as_tuple() == (first, second)
    assert collector.capped is False
    assert collector.dropped == 0


def test_collector_silently_drops_malformed_rows():
    collector = ev.EvidenceCollector()
    assert collector.add("junk") is None
    assert collector.add({"kind": "nope"}) is None
    assert collector.rows == []
    assert collector.dropped == 0


def test_collector_caps_rows_and_counts_dropped():
    collector = ev.EvidenceCollector(max_rows=2)
    assert collector.add({"kind": "cmp_value", "addr": 1, "value": 0}) is not None
    assert collector.add({"kind": "cmp_value", "addr": 2, "value": 1}) is not None
    assert collector.capped is True
    assert collector.add({"kind": "cmp_value", "addr": 3, "value": 2}) is None
    assert collector.dropped == 1
    assert len(collector.rows) == 2


def test_collector_zero_or_negative_caps_drop_everything():
    zero = ev.EvidenceCollector(max_rows=0)
    assert zero.capped is True
    assert zero.add({"kind": "cmp_value", "addr": 1, "value": 0}) is None
    assert zero.dropped == 1
    assert ev.EvidenceCollector(max_rows=-5).max_rows == 0


# ---------------------------------------------------------------------------
# collect() gating (monkeypatched strat_emulate: emulator-free)
# ---------------------------------------------------------------------------


def _fake_emulate(monkeypatch, *, evidence, exc=None):
    calls: list[dict] = []

    def fake(path, **kwargs):
        calls.append({"path": path, **kwargs})
        if exc is not None:
            raise exc
        return SimpleNamespace(evidence=evidence)

    monkeypatch.setattr("triage_web.autopwn.strat_emulate.emulate_for_flag", fake)
    return calls


def test_collect_returns_empty_without_unicorn(monkeypatch):
    monkeypatch.setattr("triage_web.autopwn.strat_emulate.HAS_UNICORN", False)
    assert ev.collect("samples/memflag") == ()


def test_collect_returns_empty_when_emulation_raises(monkeypatch):
    monkeypatch.setattr("triage_web.autopwn.strat_emulate.HAS_UNICORN", True)
    _fake_emulate(monkeypatch, evidence=(), exc=RuntimeError("boom"))
    assert ev.collect("samples/memflag") == ()


def test_collect_returns_rows_and_threads_the_volume_bounds(monkeypatch):
    monkeypatch.setattr("triage_web.autopwn.strat_emulate.HAS_UNICORN", True)
    row = {"schema": ev.SCHEMA_VERSION, "seq": 0, "kind": "cmp_value", "addr": "0x401000", "value": 0}
    calls = _fake_emulate(monkeypatch, evidence=(row,))
    assert ev.collect("samples/memflag", flag_pattern="flag{", max_insns=1234) == (row,)
    assert calls == [{"path": "samples/memflag", "max_insns": 1234, "flag_pattern": "flag{"}]


def test_collect_handles_evidence_less_results(monkeypatch):
    monkeypatch.setattr("triage_web.autopwn.strat_emulate.HAS_UNICORN", True)
    _fake_emulate(monkeypatch, evidence=None)
    assert ev.collect("samples/memflag") == ()
    _fake_emulate(monkeypatch, evidence=[1, 2])
    assert ev.collect("samples/memflag") == (1, 2)


# ---------------------------------------------------------------------------
# Real-sample integration (unicorn required: skipped where it is absent)
# The three concrete research beneficiaries must produce evidence rows.
# ---------------------------------------------------------------------------


def _samples() -> Path:
    return Path(__file__).resolve().parent.parent / "samples"


def _unicorn_or_skip() -> None:
    pytest.importorskip("unicorn")
    from triage_web.autopwn import strat_emulate

    if not strat_emulate.HAS_UNICORN:
        pytest.skip("unicorn import failed inside strat_emulate")


def test_collect_produces_cmp_value_rows_for_secret_cmp():
    _unicorn_or_skip()
    rows = ev.collect(str(_samples() / "secret_cmp"))
    cmp_rows = [r for r in rows if r["kind"] == "cmp_value"]
    assert cmp_rows, "secret_cmp's strcmp must be observed"
    assert cmp_rows[0]["note"] == "strcmp"
    assert set(cmp_rows[0]["value"]) >= {"a", "b"}


def test_collect_produces_flag_shaped_decrypted_buffer_for_memflag():
    _unicorn_or_skip()
    rows = ev.collect(str(_samples() / "memflag"))
    buffers = [r for r in rows if r["kind"] == "decrypted_buffer"]
    assert any(r["value"] == "flag{MEMbuilt_42}" for r in buffers), rows
    assert all(r["size"] == len(r["value"]) for r in buffers)


def test_collect_emulate_path_degrades_honestly_for_elf64_crackme():
    # main without argv never reaches check(), the emulate path yields no
    # evidence here (its cmp evidence comes from the tracer's argv run instead).
    _unicorn_or_skip()
    assert ev.collect(str(_samples() / "elf64_crackme")) == ()


def test_collect_degrades_honestly_for_pe():
    _unicorn_or_skip()
    assert ev.collect(str(_samples() / "pe64_hello.exe")) == ()


# ---------------------------------------------------------------------------
# Phase 50 capture expansion: new-hook fixtures on synthetic emulated targets.
# Each fixture is a hand-built ELF whose symtab marks stub addresses with libc
# handler names, so _symbol_hook_targets routes the direct calls through the
# real _EmuState handlers (the same dispatch static binaries use).
# ---------------------------------------------------------------------------


def _p32(value: int) -> bytes:
    import struct

    return struct.pack("<I", value & 0xFFFFFFFF)


def _p64(value: int) -> bytes:
    import struct

    return struct.pack("<Q", value)


def _movabs(reg: int, imm8: bytes) -> bytes:
    # B8+r for rax..rdi (rax=0, rdi=7); 49 B8 for r8 (reg=8).
    return (b"\x49" if reg == 8 else b"\x48") + bytes([0xB8 + (reg & 7)]) + imm8


def _store64(disp: int, imm8: bytes) -> bytes:
    # movabs rax, imm8 ; mov [disp32], rax
    return _movabs(0, imm8) + b"\x48\x89\x04\x25" + _p32(disp)


def _mov_rdx_imm32(value: int) -> bytes:
    return b"\x48\xc7\xc2" + _p32(value)


def _movabs_rsi(disp: int) -> bytes:
    return _movabs(6, _p64(disp))


def _movabs_rdi(disp: int) -> bytes:
    return _movabs(7, _p64(disp))


def _asm_call(code: bytes) -> tuple[bytes, int]:
    # Append `call rel32` with a placeholder and return (code, patch index).
    idx = len(code)
    return code + b"\xe8\x00\x00\x00\x00", idx


def _patch_call(code: bytearray, idx: int, target: int, base: int = 0x400000) -> None:
    rel = target - (base + idx + 5)
    code[idx + 1 : idx + 5] = _p32(rel)


def _append_stubs(code: bytes, names: list[str]) -> dict[str, int]:
    # One ret-stub per handler name, 16 bytes apart from 0x400000+0x100.
    code = code.ljust(0x100, b"\x90")
    addrs = {}
    for i, name in enumerate(names):
        addrs[name] = 0x400000 + 0x100 + i * 0x10
        code += b"\xc3" + b"\x90" * 0x0F
    return code, addrs


def _build_hook_elf(symbols: dict[str, int], code: bytes, *, rw_memsz: int = 0) -> bytes:
    # Minimal ELF64 like test_autopwn's _build_min_elf, plus section headers
    # carrying a .symtab so _symbol_hook_targets can see the handler-named
    # function symbols. Symbols are SHN_ABS/GLOBAL/FUNC with st_size > 0.
    import struct

    base = 0x400000
    phnum = 2 if rw_memsz else 1
    ehsize, phentsize, shentsize = 64, 56, 64
    code_off = ehsize + phentsize * phnum
    blob = code.ljust(0x1000, b"\x00")

    shstr = b"\x00"
    name_off = {}
    for nm in (b".shstrtab", b".symtab", b".strtab"):
        name_off[nm] = len(shstr)
        shstr += nm + b"\x00"

    strtab = b"\x00"
    syms = [b"\x00" * 24]  # null symbol first
    all_syms = dict(symbols)
    all_syms.setdefault("main", base)
    for name, addr in all_syms.items():
        st_name = len(strtab)
        strtab += name.encode() + b"\x00"
        # st_info = GLOBAL<<4 | FUNC; shndx = SHN_ABS.
        syms.append(struct.pack("<IBBHQQ", st_name, 0x12, 0, 0xFFF1, addr, 16))
    symtab = b"".join(syms)

    sym_off = code_off + len(blob)
    str_off = sym_off + len(symtab)
    shstr_off = str_off + len(strtab)
    sh_off = (shstr_off + len(shstr) + 7) & ~7

    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ehdr = ident + struct.pack(
        "<HHIQQQIHHHHHH",
        2,
        62,
        1,
        base,
        ehsize,
        sh_off,
        0,
        ehsize,
        phentsize,
        phnum,
        shentsize,
        4,
        1,
    )
    phdrs = struct.pack("<IIQQQQQQ", 1, 5, code_off, base, base, len(blob), len(blob), 0x1000)
    if rw_memsz:
        phdrs += struct.pack("<IIQQQQQQ", 1, 6, 0, 0x600000, 0x600000, 0, rw_memsz, 0x1000)
    shdrs = [
        b"\x00" * shentsize,
        struct.pack("<IIQQQQIIQQ", name_off[b".shstrtab"], 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0),
        struct.pack("<IIQQQQIIQQ", name_off[b".symtab"], 2, 0, 0, sym_off, len(symtab), 3, 1, 8, 24),
        struct.pack("<IIQQQQIIQQ", name_off[b".strtab"], 3, 0, 0, str_off, len(strtab), 0, 0, 1, 0),
    ]
    pad = b"\x00" * (sh_off - shstr_off - len(shstr))
    return ehdr + phdrs + blob + symtab + strtab + shstr + pad + b"".join(shdrs)


def _write_hook_fixture(tmp_path, name: str, blob: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(blob)
    return str(path)


def _memcpy_cmp_elf() -> bytes:
    # read(0, src, 16) -> memcpy(dst, src, 16) -> memcmp(dst, secret, 16):
    # stdin flows through the read + memcpy handlers into the memcmp compare.
    code = b"\x48\x31\xff"
    code += _movabs_rsi(0x11000040)
    code += _mov_rdx_imm32(16)
    code, at_read = _asm_call(code)
    code += _movabs_rdi(0x11000100)
    code += _movabs_rsi(0x11000040)
    code += _mov_rdx_imm32(16)
    code, at_memcpy = _asm_call(code)
    code += _store64(0x11000020, b"flag{m3m")
    code += _store64(0x11000028, b"cpy_cmp}")
    code += _movabs_rdi(0x11000100)
    code += _movabs_rsi(0x11000020)
    code += _mov_rdx_imm32(16)
    code, at_memcmp = _asm_call(code)
    code += b"\xc3"
    code, stubs = _append_stubs(code, ["read", "memcpy", "memcmp"])
    buf = bytearray(code)
    for idx, name in ((at_read, "read"), (at_memcpy, "memcpy"), (at_memcmp, "memcmp")):
        _patch_call(buf, idx, stubs[name])
    return _build_hook_elf(stubs, bytes(buf))


def _getchar_loop_elf() -> bytes:
    # getchar byte loop into a heap buffer, then memcmp against a rodata-in-heap
    # secret: proves the getchar handler feeds byte-loop consumers.
    code = _movabs(3, _p64(0x11000100))  # movabs rbx, buf
    code += _movabs(8, _p64(0x11000110))  # movabs r8, buf_end
    loop = len(code)
    code, at_getchar = _asm_call(code)
    code += b"\x48\x85\xc0"  # test rax, rax
    at_js = len(code)
    code += b"\x78\x00"  # js done (patched below)
    code += b"\x88\x03"  # mov [rbx], al
    code += b"\x48\xff\xc3"  # inc rbx
    code += b"\x4c\x39\xc3"  # cmp rbx, r8
    code += b"\x72" + bytes([(loop - len(code) - 2) & 0xFF])  # jb loop
    done = len(code)
    buf = bytearray(code)
    buf[at_js + 1] = (done - at_js - 2) & 0xFF
    code = bytes(buf)
    code += b"\xc6\x03\x00"  # mov byte [rbx], 0
    code += _store64(0x11000040, b"flag{g3t")
    code += _store64(0x11000048, b"charlp}\x00")
    code += _movabs_rdi(0x11000100)
    code += _movabs_rsi(0x11000040)
    code += _mov_rdx_imm32(15)
    code, at_memcmp = _asm_call(code)
    code += b"\xc3"
    code, stubs = _append_stubs(code, ["getchar", "memcmp"])
    buf = bytearray(code)
    _patch_call(buf, at_getchar, stubs["getchar"])
    _patch_call(buf, at_memcmp, stubs["memcmp"])
    return _build_hook_elf(stubs, bytes(buf))


def _mem_family_elf() -> bytes:
    # strdup(src) -> strncpy(copy, src, 16) -> memchr(src, 'n', 16) ->
    # memcmp(copy, src, 16): the mem/string family together; the strdup copy
    # must show up in the post-run sweep, the strncpy copy in the memcmp row.
    code = _store64(0x11000040, b"flag{str")
    code += _store64(0x11000048, b"dupnchr}")
    code += b"\xc6\x04\x25" + _p32(0x11000050) + b"\x00"
    code += _movabs_rdi(0x11000040)
    code, at_strdup = _asm_call(code)
    code += b"\x48\x89\x04\x25" + _p32(0x11000100)  # keep strdup result
    code += _movabs_rdi(0x11000110)
    code += _movabs_rsi(0x11000040)
    code += _mov_rdx_imm32(16)
    code, at_strncpy = _asm_call(code)
    code += _movabs_rdi(0x11000040)
    code += b"\x48\xc7\xc6" + _p32(0x6E)  # mov rsi, 'n'
    code += _mov_rdx_imm32(16)
    code, at_memchr = _asm_call(code)
    code += b"\x48\x89\x04\x25" + _p32(0x11000120)
    code += _movabs_rdi(0x11000110)
    code += _movabs_rsi(0x11000040)
    code += _mov_rdx_imm32(16)
    code, at_memcmp = _asm_call(code)
    code += b"\xc3"
    code, stubs = _append_stubs(code, ["strdup", "strncpy", "memchr", "memcmp"])
    buf = bytearray(code)
    for idx, name in ((at_strdup, "strdup"), (at_strncpy, "strncpy"), (at_memchr, "memchr"), (at_memcmp, "memcmp")):
        _patch_call(buf, idx, stubs[name])
    return _build_hook_elf(stubs, bytes(buf))


def _sweep_cap_elf() -> bytes:
    # Flag in the heap plus a 5 MiB RW segment: the sweep must skip the
    # oversized region with an honest note and still sweep the small heap.
    code = _store64(0x11000020, b"flag{swp")
    code += _store64(0x11000028, b"capok}\x00\x00")
    code += b"\xc3"
    return _build_hook_elf({}, code, rw_memsz=0x500000)


def _sigredirect_elf() -> bytes:
    # Phase 51: sigaction(SIGILL, act) with a SA_SIGINFO handler that edits
    # ucontext->gregs[REG_RIP] to jump PAST the ud2 + poison pair. The poison
    # store between them would corrupt the heap flag under Phase 50's
    # skip-fault modeling, so a surviving flag proves handler-RIP redirection
    # ran (the handler executes on a synthesized kernel frame and its
    # modified context wins over the linear skip).
    gregs_rip_off = 40 + 16 * 8  # strat_emulate._UCONTEXT_GREGS_OFF + gregs[REG_RIP]
    code = _store64(0x600000, b"\x00" * 8)  # act.__handler (patched below)
    at_handler_imm = 2  # movabs rax, imm8 operand inside that first store64
    code += _store64(0x600088, (4).to_bytes(8, "little"))  # sa_flags = SA_SIGINFO
    code += _movabs_rdi(4)  # SIGILL
    code += _movabs_rsi(0x600000)  # act
    code += b"\x31\xd2"  # xor edx, edx
    code, at_sigaction = _asm_call(code)
    code += _store64(0x11000040, b"flag{rdr")
    code += _store64(0x11000048, b"_x51_42}")
    code += b"\x0f\x0b"  # ud2
    code += b"\xc7\x04\x25" + _p32(0x11000040) + b"\x4e\x4e\x4e\x4e"  # poison: flag -> "NNNN"
    code += _store64(0x600200, b"REDIRLED")  # redirect-landing marker
    code += b"\xc3"
    code, stubs = _append_stubs(code, ["sigaction"])
    handler = 0x400000 + len(code)  # right after the stub slots
    code += b"\x48\x8b\x82" + _p32(gregs_rip_off)  # mov rax, [uctx + gregs[REG_RIP]]
    code += b"\x48\x05" + _p32(13)  # add rax, 13 (skip ud2 + the 11-byte poison store)
    code += b"\x48\x89\x82" + _p32(gregs_rip_off)  # mov [uctx + gregs[REG_RIP]], rax
    code += b"\xc3"
    buf = bytearray(code)
    buf[at_handler_imm : at_handler_imm + 8] = _p64(handler)
    _patch_call(buf, at_sigaction, stubs["sigaction"])
    return _build_hook_elf(stubs, bytes(buf), rw_memsz=0x1000)


_IFSTREAM_CTOR = "_ZNSt14basic_ifstreamIcSt11char_traitsIcEEC1EPKcSt13_Ios_Openmode"
_IFSTREAM_ISOPEN = "_ZNSt14basic_ifstreamIcSt11char_traitsIcEE7is_openEv"
_IFSTREAM_GETLINE = (
    "_ZSt7getlineIcSt11char_traitsIcESaIcEERSt13basic_istreamIT_T0_ES7_RNSt7__cxx1112basic_stringIS4_S5_T1_EE"
)


def _ifstream_elf(path_bytes: bytes, expected: bytes) -> bytes:
    # Phase 52: ifstream(path) -> is_open() -> getline(istream, string) ->
    # memcmp(string.data(), const, len): staged flag content must flow through
    # the modeled stream into the compare hook, while the value-exclusion
    # guard keeps the staged value out of the flag rows. A closed stream
    # takes the fail ret without ever reaching the compare.
    code = _movabs_rdi(0x600000)  # ifstream object
    at_path = len(code)
    code += _movabs(6, b"\x00" * 8)  # rsi = path (patched below)
    code += _mov_rdx_imm32(8)  # std::ios::in
    code, at_ctor = _asm_call(code)
    code += _movabs_rdi(0x600000)
    code, at_isopen = _asm_call(code)
    code += b"\x84\xc0"  # test al, al
    at_je = len(code)
    code += b"\x74\x00"  # je fail (patched below)
    code += _movabs_rdi(0x600000)  # istream
    code += _movabs(6, _p64(0x600010))  # std::string object
    code, at_getline = _asm_call(code)
    code += b"\x48\x8b\x3c\x25" + _p32(0x600010)  # mov rdi, [sobj] (_M_p -> SSO data)
    at_exp = len(code)
    code += _movabs(6, b"\x00" * 8)  # rsi = expected constant (patched below)
    code += _mov_rdx_imm32(len(expected))
    code, at_memcmp = _asm_call(code)
    code += b"\xc3"
    fail = len(code)  # closed-stream path: plain ret, no compare
    code += b"\xc3"
    code, stubs = _append_stubs(code, [_IFSTREAM_CTOR, _IFSTREAM_ISOPEN, _IFSTREAM_GETLINE, "memcmp"])
    path_addr = 0x400000 + len(code)
    code += path_bytes
    exp_addr = 0x400000 + len(code)
    code += expected
    buf = bytearray(code)
    buf[at_path + 2 : at_path + 10] = _p64(path_addr)
    buf[at_exp + 2 : at_exp + 10] = _p64(exp_addr)
    buf[at_je + 1] = (fail - at_je - 2) & 0xFF
    for idx, name in (
        (at_ctor, _IFSTREAM_CTOR),
        (at_isopen, _IFSTREAM_ISOPEN),
        (at_getline, _IFSTREAM_GETLINE),
        (at_memcmp, "memcmp"),
    ):
        _patch_call(buf, idx, stubs[name])
    return _build_hook_elf(stubs, bytes(buf), rw_memsz=0x1000)


def test_collect_captures_memcmp_row_for_memcpy_compare_fixture(tmp_path):
    _unicorn_or_skip()
    from triage_web.autopwn import strat_emulate

    path = _write_hook_fixture(tmp_path, "memcpy_cmp", _memcpy_cmp_elf())
    result = strat_emulate.emulate_for_flag(path, stdin=b"flag{m3mcpy_cmp}")
    cmp_rows = [r for r in result.evidence if r["kind"] == "cmp_value"]
    assert cmp_rows, result.evidence
    row = cmp_rows[0]
    assert row["note"] == "memcmp"
    assert row["value"]["a"] == "flag{m3mcpy_cmp}" == row["value"]["b"]
    assert row["value"]["result"] == 0
    # the copied stdin materialized in memory -> the sweep finds it
    assert result.ok and result.flag == "flag{m3mcpy_cmp}"


def test_collect_captures_stdin_through_getchar_loop_fixture(tmp_path):
    _unicorn_or_skip()
    from triage_web.autopwn import strat_emulate

    path = _write_hook_fixture(tmp_path, "getchar_loop", _getchar_loop_elf())
    result = strat_emulate.emulate_for_flag(path, stdin=b"flag{g3tcharlp}")
    cmp_rows = [r for r in result.evidence if r["kind"] == "cmp_value"]
    assert cmp_rows, result.evidence
    assert cmp_rows[0]["note"] == "memcmp"
    assert cmp_rows[0]["value"]["a"] == "flag{g3tcharlp}"
    assert cmp_rows[0]["value"]["result"] == 0
    assert result.ok and result.flag == "flag{g3tcharlp}"


def test_collect_captures_mem_family_fixture_strdup_strncpy_memchr(tmp_path):
    _unicorn_or_skip()
    from triage_web.autopwn import strat_emulate

    path = _write_hook_fixture(tmp_path, "mem_family", _mem_family_elf())
    result = strat_emulate.emulate_for_flag(path)
    cmp_rows = [r for r in result.evidence if r["kind"] == "cmp_value"]
    assert cmp_rows, result.evidence
    assert cmp_rows[0]["note"] == "memcmp"
    assert cmp_rows[0]["value"]["a"] == "flag{strdupnchr}"
    # strdup's heap copy and the strncpy copy are sweepable evidence
    sweeps = [r for r in result.evidence if r["kind"] == "decrypted_buffer"]
    assert any(r["value"] == "flag{strdupnchr}" for r in sweeps), result.evidence


def test_collect_sweep_skips_oversized_writable_region_with_honest_note(tmp_path):
    _unicorn_or_skip()
    from triage_web.autopwn import strat_emulate

    path = _write_hook_fixture(tmp_path, "sweep_cap", _sweep_cap_elf())
    result = strat_emulate.emulate_for_flag(path)
    assert any("over the 0x400000 cap" in note for note in result.notes), result.notes
    # the oversized skip must not suppress the small-region sweep
    assert any(r["kind"] == "decrypted_buffer" and r["value"] == "flag{swpcapok}" for r in result.evidence), (
        result.evidence
    )


def test_collect_budget_guard_hook_expansion_does_not_multiply_runtime():
    # The hook count grew from the strcmp family to the mem/getchar/scanf
    # families, but every hook stays stub-gated (zero per-inspection cost):
    # benign-fixture runtime must stay in the sub-second league it had before
    # the expansion. Measured before/after: secret_cmp 0.298s -> ~0.29s,
    # memflag 0.292s -> ~0.27s. The bound only guards against budget blowups.
    _unicorn_or_skip()
    import time

    for name in ("secret_cmp", "memflag"):
        t0 = time.perf_counter()
        rows = ev.collect(str(_samples() / name))
        elapsed = time.perf_counter() - t0
        assert rows, name
        assert elapsed < 10.0, (name, elapsed)


def test_collect_no_drift_secret_cmp_rows_identical_after_expansion():
    # Drift guard: the target the pre-expansion hooks captured must produce
    # byte-identical rows after the expansion (ordering + content; ts varies).
    _unicorn_or_skip()
    rows = ev.collect(str(_samples() / "secret_cmp"))
    assert len(rows) == 1
    assert {k: v for k, v in rows[0].items() if k != "ts"} == {
        "schema": "triage-evidence/1",
        "seq": 0,
        "kind": "cmp_value",
        "addr": "0x401100",
        "value": {"a": "", "b": "aaaaaaaa", "result": -8},
        "size": None,
        "note": "strcmp",
    }


def test_collect_no_drift_memflag_rows_identical_after_expansion():
    _unicorn_or_skip()
    rows = ev.collect(str(_samples() / "memflag"))
    assert len(rows) == 1
    assert {k: v for k, v in rows[0].items() if k != "ts"} == {
        "schema": "triage-evidence/1",
        "seq": 0,
        "kind": "decrypted_buffer",
        "addr": "0x11000000",
        "value": "flag{MEMbuilt_42}",
        "size": 17,
        "note": "post-run memory scan",
    }


def test_collect_delivers_sigaction_handler_rip_redirection_fixture(tmp_path):
    _unicorn_or_skip()
    from triage_web.autopwn import strat_emulate

    path = _write_hook_fixture(tmp_path, "sigredirect", _sigredirect_elf())
    result = strat_emulate.emulate_for_flag(path)
    # The poison store sits between ud2 and the redirect target: only a
    # handler-driven RIP redirect skips it. Phase 50's skip modeling would
    # have resumed INTO the poison and corrupted the heap flag.
    assert result.ok and result.flag == "flag{rdr_x51_42}", (result.flag, result.trace_tail)
    assert any("delivered: handler" in line for line in result.trace_tail), result.trace_tail
    assert not any("SIGILL modeled: skipped ud2" in line for line in result.trace_tail), result.trace_tail


def test_collect_ifstream_staged_content_reaches_compare_with_exclusion_guard(tmp_path, monkeypatch):
    _unicorn_or_skip()
    from triage_web.autopwn import runner, strat_emulate

    monkeypatch.setattr(
        runner,
        "synthesize_flag",
        lambda template: "flag{staged99}" if "[random 8]" in template else None,
    )
    path = _write_hook_fixture(tmp_path, "ifstream_cmp", _ifstream_elf(b"/home/user/flag\x00", b"flag{expected}"))
    result = strat_emulate.emulate_for_flag(path)
    cmp_rows = [r for r in result.evidence if r["kind"] == "cmp_value"]
    assert len(cmp_rows) == 1, result.evidence
    row = cmp_rows[0]
    assert row["note"] == "memcmp"
    assert row["value"]["a"] == "flag{staged99}"  # staged content reached the compare hook
    assert row["value"]["b"] == "flag{expected}"
    assert row["value"]["result"] == 14  # byte-level compare evidence, not a flag claim
    # False-positive guard: the staged value is compare fodder, never a flag.
    assert not result.ok and result.flag is None
    assert result.memory_hits == []
    assert not any(r["kind"] == "decrypted_buffer" and r["value"] == "flag{staged99}" for r in result.evidence), (
        result.evidence
    )
    assert any("ifstream(/home/user/flag) modeled" in line for line in result.trace_tail), result.trace_tail
    assert any("staged flag value excluded from" in line for line in result.trace_tail), result.trace_tail


def test_collect_ifstream_unmodeled_path_stays_closed_fixture(tmp_path):
    _unicorn_or_skip()
    from triage_web.autopwn import strat_emulate

    path = _write_hook_fixture(tmp_path, "ifstream_closed", _ifstream_elf(b"/etc/passwd\x00", b"flag{expected}"))
    result = strat_emulate.emulate_for_flag(path)
    assert not result.ok
    assert not [r for r in result.evidence if r["kind"] == "cmp_value"], result.evidence
    assert any("not a modeled flag path (stream stays closed)" in line for line in result.trace_tail), result.trace_tail
    assert not any("getline" in line for line in result.trace_tail), result.trace_tail


# ---------------------------------------------------------------------------
# Phase 37 finishing-pass candidate extraction
# ---------------------------------------------------------------------------


def test_flag_candidates_extracts_flag_shaped_values_in_row_order():
    rows = [
        {"kind": "cmp_value", "value": {"a": "hunter2", "b": ""}, "note": "strcmp"},
        {"kind": "decrypted_buffer", "value": "flag{MEMbuilt_42}", "note": "post-run memory scan"},
        {"kind": "flag_candidate", "value": "flag{second_hit}", "note": "stdout"},
    ]
    assert ev.flag_candidates(rows) == ("flag{MEMbuilt_42}", "flag{second_hit}")


def test_flag_candidates_takes_flag_shaped_cmp_sides():
    rows = [{"kind": "cmp_value", "value": {"a": "flag{cmp_side}", "b": "hunter2"}, "note": "memcmp"}]
    assert ev.flag_candidates(rows) == ("flag{cmp_side}",)


def test_flag_candidates_skips_junk_rows_and_non_strings():
    rows = [
        "not-a-dict",
        {"kind": "decrypted_buffer", "value": 42},
        {"kind": "stdout_write", "value": "flag{wrong_kind}"},
        {"kind": "cmp_value", "value": {"a": "flag{right_side}", "b": None}},
        {"kind": "cmp_value", "value": "not-a-dict"},
        {"kind": "decrypted_buffer", "value": "plain string, no flag"},
    ]
    assert ev.flag_candidates(rows) == ("flag{right_side}",)


def test_flag_candidates_handles_none_and_dedupes():
    assert ev.flag_candidates(None) == ()
    rows = [
        {"kind": "decrypted_buffer", "value": "flag{dedup_me}"},
        {"kind": "flag_candidate", "value": "flag{dedup_me}"},
    ]
    assert ev.flag_candidates(rows) == ("flag{dedup_me}",)


def test_input_candidates_prefers_flag_shaped_and_dedupes():
    rows = [
        {"kind": "cmp_value", "value": {"a": "hunter2", "b": ""}, "note": "strcmp"},
        {"kind": "cmp_value", "value": {"a": "flag{cmp_side}", "b": "letmein"}, "note": "memcmp"},
        {"kind": "cmp_value", "value": {"a": "hunter2", "b": ""}, "note": "strcmp"},
    ]
    assert ev.input_candidates(rows) == ("flag{cmp_side}", "hunter2", "letmein")


def test_input_candidates_rejects_fill_padding_and_non_printable():
    rows = [
        {"kind": "cmp_value", "value": {"a": "AAAAAAAA", "b": ""}},  # fill padding
        {"kind": "cmp_value", "value": {"a": "ok\x01key", "b": ""}},  # non-printable
        {"kind": "cmp_value", "value": {"a": "k", "b": ""}},  # too short
        {"kind": "cmp_value", "value": {"a": "x" * 300, "b": ""}},  # over MAX_VALUE_CHARS
        {"kind": "cmp_value", "value": "not-a-dict"},
        {"kind": "decrypted_buffer", "value": "not-a-cmp-row"},
    ]
    assert ev.input_candidates(rows) == ()


def test_input_candidates_caps_at_input_candidate_cap(monkeypatch):
    monkeypatch.setattr(ev, "INPUT_CANDIDATE_CAP", 2)
    rows = [{"kind": "cmp_value", "value": {"a": f"key{i}", "b": ""}} for i in range(5)]
    assert ev.input_candidates(rows) == ("key0", "key1")


def test_input_candidates_handles_none():
    assert ev.input_candidates(None) == ()
