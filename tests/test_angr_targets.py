from __future__ import annotations

import pathlib

import pytest

from triage_web.autopwn import strat_angr
from triage_web.loader import BinaryLoader

SAMPLES = pathlib.Path(__file__).resolve().parent.parent / "samples"


def _loader(path):
    ldr = BinaryLoader(str(path))
    try:
        yield ldr
    finally:
        ldr.close()


def test_read_cstr_pulls_a_printable_null_terminated_string() -> None:
    ldr = BinaryLoader(str(SAMPLES / "keycheck"))
    try:
        addr = None
        for sec in ldr.get_sections():
            if "rodata" not in sec["name"].lower() and "rdata" not in sec["name"].lower():
                continue
            data = ldr.read_vaddr(sec["vaddr"], sec["size"]) or b""
            off = data.find(b"Correct!")
            if off != -1:
                addr = sec["vaddr"] + off
                break
        assert addr is not None
        assert strat_angr._read_cstr(ldr, addr).startswith(b"Correct!")
        assert strat_angr._read_cstr(ldr, addr + 0x400000) == b""
    finally:
        ldr.close()


def test_resolve_branch_targets_finds_marker_call_sites(monkeypatch: pytest.MonkeyPatch) -> None:
    find, avoid, log = strat_angr.resolve_branch_targets(str(SAMPLES / "keycheck"))
    assert log
    assert find and avoid
    assert not (set(find) & set(avoid))


def test_resolve_branch_targets_survives_a_non_elf(tmp_path) -> None:
    p = tmp_path / "plain.txt"
    p.write_bytes(b"definitely not an elf image" * 4)
    find, avoid, log = strat_angr.resolve_branch_targets(str(p))
    assert find == () and avoid == () and log


@pytest.mark.parametrize("fixture", ["keycheck", "elf64_crackme"])
def test_resolve_branch_targets_runs_on_real_samples(fixture) -> None:
    find, _avoid, log = strat_angr.resolve_branch_targets(str(SAMPLES / fixture))
    assert isinstance(log, list) and log
    assert not (set(find) & set(_avoid))


def test_solve_with_angr_prefers_address_guided_explore() -> None:
    find, _avoid, _log = strat_angr.resolve_branch_targets(str(SAMPLES / "keycheck"))
    r = strat_angr.solve_with_angr(
        str(SAMPLES / "keycheck"),
        input_len=24,
        step_budget=12000,
        timeout=120.0,
    )
    assert r.ok
    assert any("address-guided" in line for line in r.log)
    if find:
        assert any("find=" in line for line in r.log)


def test_solve_with_angr_falls_back_to_markers_on_bogus_addresses() -> None:
    r = strat_angr.solve_with_angr(
        str(SAMPLES / "keycheck"),
        input_len=24,
        step_budget=12000,
        timeout=120.0,
        find_addrs=(0xDEADBEEF,),
        avoid_addrs=(0xFEEDFACE,),
    )
    assert r.ok
    assert any("marker fallback" in line for line in r.log)
