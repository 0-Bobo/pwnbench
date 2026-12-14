"""Lane B deepening: ret2csu PIE widening, leak-stage single retry, glibc bracket notes.

Every test here pins NEW behavior; existing pins stay in their original files,
unedited.
"""

from __future__ import annotations

import ast

from triage_web.autopwn import strat_heap, strat_ret2libc, strat_srop
from triage_web.autopwn.runner import ProcResult

# ------------------------------------------------------------- ret2csu / PIE


def test_csu_wide_variant_search_is_emitted_behind_a_pie_base_gate():
    script = strat_ret2libc._emit_script("/bin/true", 40, "puts", "127.0.0.1", None, wide_csu=True)
    assert "find_wide_csu" in script
    # mov rdx,r13; mov rsi,r14; mov rdi,r15 and mov rdi,r13: full 64-bit args
    assert 'b"\\x4c\\x89\\xea\\x4c\\x89\\xf6\\x4c\\x89\\xff"' in script
    assert 'b"\\x4c\\x89\\xea\\x4c\\x89\\xf6\\x4c\\x89\\xef"' in script
    # the search only arms once the leaked base rebased the PIE image
    assert "elf.pie and elf.address" in script
    ast.parse(script)


def test_csu_pie_declines_keep_their_pinned_texts_and_shape():
    script = strat_ret2libc._emit_script("/bin/true", 40, "puts", "127.0.0.1", None, wide_csu=True)
    assert script.count("die(") == 4  # def + exactly 3 call sites
    assert script.count("GADGET_ERROR") == 1
    assert "pop_addr is None or call_addr is None or elf.pie" in script
    assert "cannot express the 64-bit leak argument" in script
    assert "no wide-argument csu call variant found" in script


def test_csu_wide_strike_is_pie_only_and_labels_itself():
    script = strat_ret2libc._emit_script("/bin/true", 40, "puts", "127.0.0.1", None, wide_csu=True)
    assert "binary-csu-wide" in script
    assert "pop_rdi is None and not (elf.pie and elf.address)" in script
    assert '"csu-wide" if wide is not None else "csu"' in script


def test_csu_classic_emission_carries_no_wide_machinery():
    # the non-PIE path is byte-pinned elsewhere (sha256 in test_autopwn) and
    # must not drift a byte: the wide machinery renders nothing by default
    script = strat_ret2libc._emit_script("/bin/true", 40, "puts", "127.0.0.1", None)
    assert "find_wide_csu" not in script
    assert "CSU_CALL_WIDE" not in script
    assert "binary-csu-wide" not in script
    assert 'print("TECHNIQUE:", "csu")' in script
    assert script.count("die(") == 4
    ast.parse(script)


# ------------------------------------------------------- leak-stage retry (2)


def test_ret2libc_replays_the_staged_script_once_on_a_garbled_leak(monkeypatch, autopwn_samples):
    calls = []
    outs = [b"LEAK: not-hex\n", b"LEAK: deadbeef\n"]

    def fake(script, **kw):
        calls.append(script)
        return ProcResult(
            returncode=0, stdout=outs[len(calls) - 1], stderr=b"", timed_out=False, seconds=0.1, cmd="fake"
        )

    monkeypatch.setattr(strat_ret2libc, "run_script", fake)
    monkeypatch.setattr(strat_ret2libc, "identify", lambda leaks, allow_network=True: None)
    r = strat_ret2libc.solve_ret2libc(str(autopwn_samples["ret2libc"]))
    assert len(calls) == 2
    assert any("retry" in entry for entry in r.log)
    assert not r.ok


def test_ret2libc_does_not_retry_deterministic_declines(monkeypatch, autopwn_samples):
    calls = []

    def fake(script, **kw):
        calls.append(script)
        return ProcResult(
            returncode=0,
            stdout=b"GADGET_ERROR: no register-setting gadget and no ret2csu gadget pair in the binary\n",
            stderr=b"",
            timed_out=False,
            seconds=0.1,
            cmd="fake",
        )

    monkeypatch.setattr(strat_ret2libc, "run_script", fake)
    r = strat_ret2libc.solve_ret2libc(str(autopwn_samples["ret2libc"]))
    assert len(calls) == 1
    assert not any("retry" in entry for entry in r.log)
    assert r.reason == "no register-setting gadget and no ret2csu gadget pair in the binary"


def test_ret2libc_keeps_the_single_call_cap_when_a_flag_is_found(monkeypatch, autopwn_samples):
    calls = []

    def fake(script, **kw):
        calls.append(script)
        return ProcResult(returncode=0, stdout=b"flag{direct}\n", stderr=b"", timed_out=False, seconds=0.1, cmd="fake")

    monkeypatch.setattr(strat_ret2libc, "run_script", fake)
    r = strat_ret2libc.solve_ret2libc(str(autopwn_samples["ret2libc"]))
    assert len(calls) == 1
    assert r.ok and r.flag == "flag{direct}"


def test_srop_replays_the_sweep_once_when_it_prints_no_marker(monkeypatch, tmp_path):
    from test_srop import _elf, _write

    target = _write(tmp_path, _elf())
    calls = []
    outs = [b"", b"SROP-MISS\n"]

    def fake(src, **kw):
        calls.append(src)
        return ProcResult(
            returncode=0, stdout=outs[len(calls) - 1], stderr=b"", timed_out=False, seconds=1.0, cmd="fake"
        )

    monkeypatch.setattr("triage_web.autopwn.strat_srop.run_script", fake)
    r = strat_srop.solve_srop(str(target), timeout=90.0)
    assert len(calls) == 2
    assert any("retry" in entry for entry in r.log)
    assert not r.ok


def test_srop_miss_is_deterministic_and_never_retried(monkeypatch, tmp_path):
    from test_srop import _elf, _write

    target = _write(tmp_path, _elf())
    calls = []

    def fake(src, **kw):
        calls.append(src)
        return ProcResult(returncode=0, stdout=b"SROP-MISS\n", stderr=b"", timed_out=False, seconds=1.0, cmd="fake")

    monkeypatch.setattr("triage_web.autopwn.strat_srop.run_script", fake)
    r = strat_srop.solve_srop(str(target), timeout=90.0)
    assert len(calls) == 1
    assert not any("retry" in entry for entry in r.log)


def test_srop_remote_garbled_output_retries_once(monkeypatch, tmp_path):
    from test_srop import _elf, _write

    target = _write(tmp_path, _elf())
    calls = []
    outs = [b"", b"SROP-MISS\n"]

    def fake(src, **kw):
        calls.append(src)
        assert kw.get("net") == "full"
        return ProcResult(
            returncode=0, stdout=outs[len(calls) - 1], stderr=b"", timed_out=False, seconds=1.0, cmd="fake"
        )

    monkeypatch.setattr("triage_web.autopwn.strat_srop.run_script", fake)
    r = strat_srop.solve_srop(str(target), remote=("1.2.3.4", 9999), timeout=90.0)
    assert len(calls) == 2
    assert any("retry" in entry for entry in r.log)
    assert "exhausted offsets" in r.reason


# --------------------------------------------------- glibc bracket notes (3)


def test_heap_fd_note_assumes_modern_allocator_for_unknown_version():
    note = strat_heap._fd_note(None, None)
    assert "unknown" in note and "assume" in note.lower()
    assert strat_heap._fd_note(None, None) == (
        "bundled glibc version unknown; raw fd tried first, mangled fd derived in-script"
        " from the leak probe when the print primitive leaks one; planning assumes a"
        " modern tcache-capable allocator and the leak probe disambiguates"
    )


def test_heap_fd_note_unusually_new_glibc_plans_safe_linking_explicitly():
    note = strat_heap._fd_note((2, 41), True)
    assert "2.41" in note and "safe-linking assumed" in note


def test_heap_fd_note_known_versions_keep_their_pinned_texts():
    assert strat_heap._fd_note((2, 25), False) == "glibc below 2.32: tcache fd is stored raw"
    assert strat_heap._fd_note((2, 36), True) == (
        "glibc 2.32+ mangles tcache fd as (chunk >> 12) ^ fd; the plain fd cannot work,"
        " the mangled variant is derived in-script from the leak probe"
    )


def test_solve_heap_2_41_plans_the_safe_linking_path_with_a_note(tmp_path, monkeypatch):
    from test_heap import WIN, _build_dyn_elf, _patch_no_runtime

    fx = _build_dyn_elf(tmp_path / "heapbin", imports=("malloc", "free", "read"), funcs=(("reward", WIN),))
    libc = tmp_path / "libc.so.6"
    libc.write_bytes(b"GNU C Library (Ubuntu GLIBC 2.41) stable release version 2.41.")
    _patch_no_runtime(monkeypatch)
    r = strat_heap.solve_heap(str(fx), companions={"libc": str(libc)})
    assert r.script is not None
    assert "2.41" in r.script and "safe-linking assumed" in r.script
    assert r.fd_variants == 0


def test_solve_heap_unknown_version_keeps_planning_with_the_assumption_note(tmp_path, monkeypatch):
    from test_heap import WIN, _build_dyn_elf, _patch_no_runtime

    fx = _build_dyn_elf(tmp_path / "heapbin", imports=("malloc", "free", "read"), funcs=(("reward", WIN),))
    _patch_no_runtime(monkeypatch)
    r = strat_heap.solve_heap(str(fx))
    assert r.script is not None
    assert "assume" in r.script.lower()
    assert "raw fd tried first" in r.script
    assert r.fd_variants == 1  # raw target encoding kept as the first candidate
