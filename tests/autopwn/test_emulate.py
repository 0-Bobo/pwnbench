# ruff: noqa: S603, S607

"""Emulation strategy: flags, scanf, TLS fs/gs modeling, secretleak scoring, real-libc e2e."""

from __future__ import annotations

import pytest
from _autopwn_helpers import _CAN_BUILD_ELF_FIXTURES, _secret_cmp_path


def test_bytecmp_matches_c_strcmp_semantics():
    from triage_web.autopwn.strat_emulate import _bytecmp

    assert _bytecmp(b"abc", b"abc") == 0
    assert _bytecmp(b"abc", b"abd") < 0
    assert _bytecmp(b"abd", b"abc") > 0
    assert _bytecmp(b"ab", b"abc") < 0
    assert _bytecmp(b"abc", b"ab") > 0


def test_emulate_recovers_an_in_memory_flag(autopwn_samples):
    from triage_web.autopwn.strat_emulate import emulate_for_flag

    r = emulate_for_flag(str(autopwn_samples["memflag"]))
    assert r.ok and r.flag == "flag{MEMbuilt_42}"
    assert "flag{MEMbuilt_42}" in r.memory_hits


def test_emulate_rejects_non_x86(pe_path):
    from triage_web.autopwn.strat_emulate import emulate_for_flag

    r = emulate_for_flag(str(pe_path))
    assert not r.ok and "x86 ELF only" in r.reason


def test_emulate_does_not_find_a_rodata_flag_the_program_never_printed(autopwn_samples):
    from triage_web.autopwn.strat_emulate import emulate_for_flag

    r = emulate_for_flag(str(autopwn_samples["keygate"]), stdin=b"0\n")
    assert not r.ok and r.flag is None
    assert "nope, wrong key" in r.stdout.decode()


def test_emulate_models_scanf_and_wins_with_the_real_key(autopwn_samples):
    from triage_web.autopwn.strat_emulate import emulate_for_flag

    r = emulate_for_flag(str(autopwn_samples["keygate"]), stdin=b"deadbeef\n")
    assert r.ok and r.flag == "flag{keygate_static}"
    assert b"flag{keygate_static}" in r.stdout


def test_emulate_strcmp_strcspn_reject_a_wrong_password(autopwn_samples):
    from triage_web.autopwn.strat_emulate import emulate_for_flag

    r = emulate_for_flag(str(autopwn_samples["keycheck"]), stdin=b"definitely_wrong\n")
    assert not r.ok and r.flag is None


def test_emulate_strcmp_strcspn_accept_the_real_password(autopwn_samples):
    from triage_web.autopwn.strat_emulate import emulate_for_flag

    r = emulate_for_flag(str(autopwn_samples["keycheck"]), stdin=b"sup3rs3cr3t\n")
    assert r.ok and r.flag == "flag{keycheck_symbolic}"


def test_emulate_instruction_cap_bounds_a_pathological_non_terminating_function(tmp_path):
    import subprocess
    import sys
    from pathlib import Path

    from triage_web.autopwn.strat_emulate import HAS_UNICORN

    if not (_CAN_BUILD_ELF_FIXTURES and HAS_UNICORN):
        pytest.skip("needs a Linux host + unicorn to build and emulate an ELF fixture")

    src = tmp_path / "loop_forever.c"
    src.write_text(
        "void loop_forever(void) {\n    volatile int x = 0;\n    while (1) { x++; }\n}\nint main(void) { return 0; }\n"
    )
    binpath = tmp_path / "loop_forever"
    subprocess.run(
        ["gcc", "-O0", "-fno-stack-protector", "-no-pie", "-o", str(binpath), str(src)],
        check=True,
        capture_output=True,
        text=True,
    )

    repo_root = Path(__file__).resolve().parents[2]
    script = (
        "from triage_web.autopwn.strat_emulate import emulate_for_flag\n"
        f"r = emulate_for_flag({str(binpath)!r}, func='loop_forever', max_insns=2000)\n"
        "print('BOUNDED_OK')\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert proc.returncode == 0, f"rc={proc.returncode} stdout={proc.stdout!r} stderr={proc.stderr!r}"
    assert "BOUNDED_OK" in proc.stdout


def _build_rand_probe(tmp_path):
    import subprocess

    src = tmp_path / "rand_probe.c"
    src.write_text(
        "#include <stdlib.h>\n"
        "char *probe(void) {\n"
        "    char *buf = malloc(2);\n"
        "    buf[0] = 'a' + (rand() % 26);\n"
        "    buf[1] = 0;\n"
        "    return buf;\n"
        "}\n"
        "int main(void) { return 0; }\n"
    )
    binpath = tmp_path / "rand_probe"
    subprocess.run(
        ["gcc", "-O0", "-fno-stack-protector", "-no-pie", "-o", str(binpath), str(src)],
        check=True,
        capture_output=True,
        text=True,
    )
    return binpath


def test_secretleak_real_libc_minimal_rand_path_does_not_segfault(tmp_path):
    import subprocess
    import sys
    from pathlib import Path

    from triage_web.autopwn.strat_emulate import HAS_UNICORN

    if not (_CAN_BUILD_ELF_FIXTURES and HAS_UNICORN):
        pytest.skip("needs a Linux host + unicorn to build and emulate an ELF fixture")

    binpath = _build_rand_probe(tmp_path)
    repo_root = Path(__file__).resolve().parents[2]

    script = (
        "from triage_web.autopwn.strat_emulate import emulate_for_flag\n"
        f"r = emulate_for_flag({str(binpath)!r}, func='probe', real_libc='libc.so.6', capture_retval_cstr=True)\n"
        "print('RETVAL_OK' if r.retval_cstr else 'RETVAL_NONE', repr(r.retval_cstr))\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, (
        f"real_libc rand()-in-hook path crashed or raised in the host process "
        f"(rc={proc.returncode}): stdout={proc.stdout!r} stderr={proc.stderr!r}"
    )
    assert "RETVAL_OK" in proc.stdout, f"no usable retval C-string: {proc.stdout!r} {proc.stderr!r}"


def test_emulate_real_libc_missing_rand_symbol_degrades_instead_of_raising(tmp_path):
    import subprocess

    from triage_web.autopwn.strat_emulate import HAS_UNICORN, emulate_for_flag

    if not (_CAN_BUILD_ELF_FIXTURES and HAS_UNICORN):
        pytest.skip("needs a Linux host + unicorn to build and emulate an ELF fixture")

    binpath = _build_rand_probe(tmp_path)
    bare_src = tmp_path / "bare_companion.c"
    bare_src.write_text("void dummy(void) {}\n")
    bare_so = tmp_path / "bare_companion.so"
    subprocess.run(
        ["gcc", "-nostdlib", "-shared", "-fPIC", "-o", str(bare_so), str(bare_src)],
        check=True,
        capture_output=True,
        text=True,
    )

    r = emulate_for_flag(str(binpath), func="probe", real_libc=str(bare_so), capture_retval_cstr=True)
    assert r.retval_cstr == b"a"


# --- differential emulation (synthetic GS/FS TLS modeling) ---


def _build_min_elf(code: bytes, *, is64: bool) -> bytes:
    # Hand-built minimal ELF: one R+X PT_LOAD, no sections, entry = code vaddr.
    # Emulates under unicorn on any host (no gcc, unlike the Linux-only fixture
    # builders). Note the ELF64/ELF32 Phdr field orders differ.
    import struct

    if is64:
        vaddr, ehsize, phentsize, phoff, data_off = 0x400000, 64, 56, 64, 120
        ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
        ehdr = ident + struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, vaddr, phoff, 0, 0, ehsize, phentsize, 1, ehsize, 0, 0)
        phdr = struct.pack("<IIQQQQQQ", 1, 5, data_off, vaddr, vaddr, len(code), len(code), 0x1000)
    else:
        vaddr, ehsize, phentsize, phoff, data_off = 0x08048000, 52, 32, 52, 84
        ident = b"\x7fELF" + bytes([1, 1, 1, 0]) + b"\x00" * 8
        ehdr = ident + struct.pack("<HHIIIIIHHHHHH", 2, 3, 1, vaddr, phoff, 0, 0, ehsize, phentsize, 1, 0, 0, 0)
        phdr = struct.pack("<IIIIIIII", 1, data_off, vaddr, vaddr, len(code), len(code), 5, 0x1000)
    return ehdr + phdr + code


def _write_tls_fixture(tmp_path, name: str, code: bytes, *, is64: bool) -> str:
    path = tmp_path / name
    path.write_bytes(_build_min_elf(code, is64=is64))
    return str(path)


_GS_TEB_CODE = (
    b"\x65\x48\x8b\x04\x25\x30\x00\x00\x00"  # mov rax, gs:0x30
    b"\x65\x48\x8b\x1c\x25\x18\x00\x00\x00"  # mov rbx, gs:0x18
    b"\x48\x39\xd8"  # cmp rax, rbx
    b"\x75\x24"  # jne .fail
    b"\x48\xb8" + b"flag{gs_"  # movabs rax, "flag{gs_"
    b"\x48\x89\x04\x25\x00\x01\x00\x11"  # mov [0x11000100], rax
    b"\x48\xb8" + b"teb_ok}\x00"  # movabs rax, "teb_ok}\0"
    b"\x48\x89\x04\x25\x08\x01\x00\x11"  # mov [0x11000108], rax
    b"\xc3"  # .fail: ret
)
_FS_CANARY_CODE = (
    b"\x64\x48\x8b\x04\x25\x28\x00\x00\x00"  # mov rax, fs:0x28
    b"\x48\x85\xc0"  # test rax, rax
    b"\x74\x24"  # je .fail (taken iff canary == 0)
    b"\x48\xb8" + b"flag{fs_"
    b"\x48\x89\x04\x25\x00\x01\x00\x11"
    b"\x48\xb8" + b"canary}\x00"
    b"\x48\x89\x04\x25\x08\x01\x00\x11"
    b"\xc3"
)
_GS32_CODE = b"\x65\xa1\x18\x00\x00\x00" + b"\xc3"  # mov eax, gs:0x18; ret


def test_emulate_vanilla_degrades_honestly_on_gs_teb_reads(tmp_path):
    from triage_web.autopwn.strat_emulate import HAS_UNICORN, emulate_for_flag

    if not HAS_UNICORN:
        pytest.skip("needs unicorn")

    path = _write_tls_fixture(tmp_path, "gs_teb64", _GS_TEB_CODE, is64=True)
    r = emulate_for_flag(path, tls_model=False)
    assert not r.ok and r.flag is None
    assert any("unmapped access @ 0x30" in line for line in r.trace_tail)
    assert r.notes == ()


def test_emulate_differential_mode_prefers_the_tls_modeled_run(tmp_path):
    from triage_web.autopwn.strat_emulate import HAS_UNICORN, emulate_for_flag

    if not HAS_UNICORN:
        pytest.skip("needs unicorn")

    path = _write_tls_fixture(tmp_path, "gs_teb64", _GS_TEB_CODE, is64=True)
    r = emulate_for_flag(path)
    assert r.ok and r.flag == "flag{gs_teb_ok}"
    assert r.flag in r.memory_hits
    assert any("synthetic TLS base" in note for note in r.notes)
    assert any("TLS modeled" in line for line in r.trace_tail)


def test_emulate_tls_models_the_fs_canary_guard(tmp_path):
    from triage_web.autopwn.strat_emulate import HAS_UNICORN, emulate_for_flag

    if not HAS_UNICORN:
        pytest.skip("needs unicorn")

    path = _write_tls_fixture(tmp_path, "fs_canary64", _FS_CANARY_CODE, is64=True)
    r = emulate_for_flag(path, tls_model=True)
    # The je .fail guard only falls through when the seeded canary is nonzero,
    # so reaching the flag proves the canary page value was modeled in.
    assert r.ok and r.flag == "flag{fs_canary}"
    assert "synthetic" in " ".join(r.notes)


def test_setup_tls_seeds_teb_shaped_values_and_msr_segment_bases():
    import unicorn as uc

    from triage_web.autopwn.strat_emulate import (
        _MSR_IA32_FS_BASE,
        _MSR_IA32_GS_BASE,
        _STACK_BASE,
        _STACK_SIZE,
        _TLS_BASE,
        _TLS_CANARY,
        HAS_UNICORN,
        _setup_tls,
    )

    if not HAS_UNICORN:
        pytest.skip("needs unicorn")

    mu = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_64)
    assert _setup_tls(mu, True) is True
    page = bytes(mu.mem_read(_TLS_BASE, 0x40))
    qwords = {off: int.from_bytes(page[off : off + 8], "little") for off in (0x08, 0x10, 0x18, 0x28, 0x30)}
    assert qwords[0x18] == qwords[0x30] == _TLS_BASE  # TEB-style self pointers
    assert qwords[0x28] == _TLS_CANARY != 0  # canary-shaped, nonzero
    assert qwords[0x08] == _STACK_BASE and qwords[0x10] == _STACK_BASE - _STACK_SIZE
    assert mu.msr_read(_MSR_IA32_GS_BASE) == _TLS_BASE
    assert mu.msr_read(_MSR_IA32_FS_BASE) == _TLS_BASE
    mu32 = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_32)
    assert _setup_tls(mu32, False) is False  # 32-bit: honest no-model, no raise


def test_emulate_tls_modeling_on_32bit_degrades_honestly(tmp_path):
    from triage_web.autopwn.strat_emulate import HAS_UNICORN, emulate_for_flag

    if not HAS_UNICORN:
        pytest.skip("needs unicorn")

    path = _write_tls_fixture(tmp_path, "gs_teb32", _GS32_CODE, is64=False)
    r = emulate_for_flag(path, tls_model=True)
    assert not r.ok
    assert any("requires amd64" in note for note in r.notes)
    assert any("unmapped access @ 0x18" in line for line in r.trace_tail)


def test_emulate_auto_mode_leaves_non_tls_results_untouched(autopwn_samples):
    from triage_web.autopwn.strat_emulate import HAS_UNICORN, emulate_for_flag

    if not HAS_UNICORN:
        pytest.skip("needs unicorn")

    r = emulate_for_flag(str(autopwn_samples["memflag"]))
    assert r.ok and r.flag == "flag{MEMbuilt_42}"
    assert r.flag in r.memory_hits
    assert r.notes == ()


def test_secret_cmp_scores_for_secretleak_when_classified_directly():
    from triage_web.autopwn.registry import _score_secretleak, build_view
    from triage_web.loader import BinaryLoader

    ldr = BinaryLoader(str(_secret_cmp_path()))
    try:
        view = build_view(ldr)
        assert view.reads_input and "rand" in view.imports and "strcmp" in view.imports and not view.has_win
        score = _score_secretleak(view)
        assert score is not None and score[0] > 0
    finally:
        ldr.close()


def _real_libc_loadable_in_process() -> bool:
    import ctypes
    import ctypes.util

    for name in (ctypes.util.find_library("c"), "libc.so.6"):
        if not name:
            continue
        try:
            _ = ctypes.CDLL(name).rand
        except (OSError, AttributeError, ctypes.ArgumentError):
            continue
        return True
    return False


_CAN_RUN_SECRETLEAK_E2E = _real_libc_loadable_in_process()


def test_solve_secretleak_recovers_a_real_flag_end_to_end():
    from triage_web.autopwn.strat_emulate import HAS_UNICORN
    from triage_web.autopwn.strat_secretleak import solve_secretleak

    if not (_CAN_RUN_SECRETLEAK_E2E and HAS_UNICORN):
        pytest.skip("secretleak's real_libc rand() replay needs a real libc loadable in-process (Linux)")

    r = solve_secretleak(str(_secret_cmp_path()))
    assert r.ok
    assert r.secret is not None
    assert r.func == "make_code"
    assert r.flag == f"flag{{rand_{r.secret.decode()}}}"
