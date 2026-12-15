"""SMC detection and the self-modifying-code unwrap strategy."""

from __future__ import annotations

import os

import pytest


@pytest.mark.slow
def test_smc_solves_a_real_self_decoding_payload(autopwn_samples):
    from triage_web.autopwn.strat_smc import solve_smc

    r = solve_smc(str(autopwn_samples["smc"]), timeout=30)
    assert r.ok and r.flag == "flag{smc_unwrapped}"


def test_smc_transform_family_recovers_the_reference_decoder(autopwn_samples):
    from triage_web.autopwn import strat_smc as smc
    from triage_web.loader import BinaryLoader

    ldr = BinaryLoader(str(autopwn_samples["keygate"]))
    try:
        clear = bytes(ldr._get_text_section()[0])[:512]
    finally:
        ldr.close()
    encrypted = bytes(smc._ref_encode(b) for b in clear)
    name, tbl, score = smc._best_transform(encrypted, 64)
    assert name == "rol1;not;rol3"
    assert smc._apply(tbl, encrypted) == clear
    assert score > smc._score(encrypted, 64) + smc._MARGIN


def test_smc_repair_eident_is_idempotent():
    from triage_web.autopwn import strat_smc as smc

    raw = bytearray(b"\x7fELF" + b"\x02" * 12 + b"\x00" * 40)
    assert smc._repair_eident(raw) is True
    assert raw[4:16] == bytes([2, 1, 1, 0]) + b"\x00" * 8
    assert smc._repair_eident(raw) is False


def test_smc_on_a_plain_binary_reports_no_unwrap(vuln_samples):
    from triage_web.autopwn import strat_smc as smc

    res = smc.solve_smc(str(vuln_samples["vuln_rwx"]))
    assert res.region is not None
    assert not res.ok and res.transform == "identity"


def test_smc_discards_the_staged_tempfile_when_nothing_useful_resulted(vuln_samples):
    import glob

    from triage_web import tmpstore
    from triage_web.autopwn import strat_smc as smc

    before = set(glob.glob(os.path.join(tmpstore.root(), "triage_smc_*")))
    res = smc.solve_smc(str(vuln_samples["vuln_rwx"]))
    after = set(glob.glob(os.path.join(tmpstore.root(), "triage_smc_*")))

    assert res.decoded_path is None
    assert after == before


def test_smc_drops_an_overlapping_pt_load():
    import struct

    from triage_web.autopwn import strat_smc as smc

    raw = bytearray(0x100)
    raw[:4] = b"\x7fELF"
    raw[4] = 2
    struct.pack_into("<Q", raw, 0x20, 0x40)
    struct.pack_into("<H", raw, 0x36, 0x38)
    struct.pack_into("<H", raw, 0x38, 2)

    def ph(base, vaddr, memsz):
        struct.pack_into("<II", raw, base, 1, 5)
        struct.pack_into("<QQQQQQ", raw, base + 8, 0, vaddr, vaddr, memsz, memsz, 0x1000)

    ph(0x40, 0x400000, 0x2000)
    ph(0x78, 0x400500, 0x40)
    notes = smc._drop_contained_load(raw)
    assert notes and "0x400500" in notes[0]
    assert struct.unpack_from("<I", raw, 0x78)[0] == 0
    assert struct.unpack_from("<I", raw, 0x40)[0] == 1


def test_smc_neutralises_hand_rolled_fork_and_ptrace():
    from triage_web.autopwn import strat_smc as smc

    stub = bytes.fromhex("554889e5") + bytes.fromhex("48c7c039000000") + b"\x0f\x05"
    stub += bytes.fromhex("48c7c065000000") + b"\x0f\x05" + b"\xc3"
    raw = bytearray(b"\x00" * 0x100 + stub + b"\x00" * 16)
    notes = smc._neuter_antidebug(raw, 0x400000, (0x100, len(stub)))
    assert any("fork" in n for n in notes) and any("ptrace" in n for n in notes)
    assert raw.count(b"\x0f\x05") == 0
    assert raw[0x100 + 11 : 0x100 + 13] == b"\x31\xc0"


def test_smc_strategy_dispatch(monkeypatch, autopwn_samples):
    import triage_web.autopwn as ap
    from triage_web.autopwn import strat_smc

    dec = "decoded-image.elf"
    monkeypatch.setattr(
        strat_smc,
        "solve_smc",
        lambda *a, **k: strat_smc.SmcResult(True, flag="flag{smc}", transform="rol1;not;rol3", decoded_path=dec),
    )
    att = ap._run_strategy("smc", str(autopwn_samples["memflag"]), None, 30)
    assert att.ok and att.flag == "flag{smc}"
    assert dec in att.detail and att.script == dec

    monkeypatch.setattr(strat_smc, "solve_smc", lambda *a, **k: strat_smc.SmcResult(False, reason="not an SMC target"))
    miss = ap._run_strategy("smc", str(autopwn_samples["memflag"]), None, 30)
    assert not miss.ok and miss.detail == "not an SMC target"
