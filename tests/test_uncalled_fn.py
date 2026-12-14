from __future__ import annotations

import subprocess

import pytest
from capstone import CS_ARCH_X86, CS_MODE_64, Cs

from triage_web.autopwn import strat_uncalled_fn as strat
from triage_web.autopwn.strat_uncalled_fn import (
    _call_graph,
    _insn_target,
    _reachable,
    solve_uncalled_fn,
)

FIXTURE_FLAG = "flag{unc4ll3d_xor_jump}"


def test_reachable_bfs_marks_only_what_the_roots_call():
    edges = {0x1000: {0x1040}, 0x1040: set(), 0x1050: {0x1000, 0x1060}, 0x1060: set(), 0x1070: set()}
    assert _reachable(edges, {0x1000}) == {0x1000, 0x1040}
    assert _reachable(edges, {0x1050}) == {0x1000, 0x1040, 0x1050, 0x1060}
    assert _reachable(edges, {0x1070}) == {0x1070}
    assert _reachable(edges, {0xDEAD}) == set()


def test_insn_target_parses_direct_calls_and_jumps_ignores_indirect_and_data():
    assert _insn_target("call", "0x1050") == 0x1050
    assert _insn_target("jmp", "0x1188") == 0x1188
    assert _insn_target("jle", "0x115e") == 0x115E
    assert _insn_target("call", "qword ptr [rip + 0x2f62]") is None
    assert _insn_target("mov", "0x4010") is None
    assert _insn_target("ret", "") is None


def test_call_graph_built_from_hand_built_x86_64_code_bytes():
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    code = b"\xe8\x3b\x00\x00\x00\xc3" + b"\x90" * 0x3A + b"\xeb\x00\xc3" + b"\x90" * 0xD + b"\xc3"
    base = 0x1000
    edges = _call_graph(md, code, base, [0x1000, 0x1040, 0x1050])
    assert edges == {0x1000: {0x1040}, 0x1040: set(), 0x1050: set()}
    assert _reachable(edges, {0x1000}) == {0x1000, 0x1040}
    assert _reachable(edges, {0x1050}) == {0x1050}


def test_solve_rejects_non_elf_paths(tmp_path):
    p = tmp_path / "not-elf.txt"
    p.write_text("plainly not a binary", encoding="utf-8")
    r = solve_uncalled_fn(str(p))
    assert not r.ok
    assert "ELF" in r.reason
    assert r.candidates == []


def _fixture_src(flag: str) -> str:
    enc = ", ".join(f"0x{ord(c) ^ i:02x}" for i, c in enumerate(flag))
    n = len(flag)
    return (
        "#include <stdio.h>\n"
        f"static unsigned char enc[{n + 2}] = {{{enc}, 0, 0}};\n"
        "void uncalled_from_main(void) {\n"
        f"    for (int i = 0; i < {n}; i++)\n"
        "        enc[i] = (unsigned char)(enc[i] ^ i);\n"
        "    puts((const char *)enc);\n"
        "}\n"
        "int main(void) {\n"
        '    puts("nothing to see here");\n'
        "    return 0;\n"
        "}\n"
    )


def _gcc_available() -> bool:
    try:
        probe = subprocess.run(["gcc", "--version"], capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return probe.returncode == 0


def test_accepts_gate_rejects_non_flag_shaped_decoder_hits():
    assert strat._accepts("20101000", None) is False
    assert strat._accepts("flag{g0_4h3ad}", None) is True
    assert strat._accepts("20101000", r"2010") is True
    assert strat._accepts("flag{abc}", r"^serial-") is False


@pytest.mark.skipif(not strat.HAS_UNICORN or not _gcc_available(), reason="gcc/unicorn unavailable")
def test_solve_finds_the_flag_in_the_uncalled_xor_function(tmp_path):
    src = tmp_path / "uncalled_fixture.c"
    src.write_text(_fixture_src(FIXTURE_FLAG), encoding="utf-8")
    elf = tmp_path / "uncalled_fixture"
    compiled = subprocess.run(
        ["gcc", "-O0", "-fno-stack-protector", "-no-pie", "-o", str(elf), str(src)],
        capture_output=True,
        timeout=60,
    )
    assert compiled.returncode == 0, compiled.stderr.decode("utf-8", "replace")
    r = solve_uncalled_fn(str(elf))
    assert r.ok, r.reason
    assert r.flag == FIXTURE_FLAG
    assert r.candidates[0] == FIXTURE_FLAG
    assert "uncalled_from_main" in r.uncalled
