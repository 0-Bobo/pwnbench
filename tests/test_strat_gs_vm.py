"""strat_gs_vm tests: synthetic vault-shaped ELF + real pack integration.

The fixture mirrors the pack layout (movabs key at file 0x100, handler blob
at vaddr 0x4020, T/E state blobs at 0x4060/0x40e0, 256x40 operand table at
vaddr 0x6020) but carries a toy 2-qword VM whose license is known up front,
so the inversion logic is exercised in isolation the same way the reference
solver's own sanity block does. Integration tests skip unless the challenge
pack is present (override with VAULT_PACK_DIR).
"""

from __future__ import annotations

import os
import platform
import struct
from pathlib import Path

import pytest

from triage_web.autopwn import registry
from triage_web.autopwn.attempt import Attempt
from triage_web.autopwn.registry import RunCtx, StaticView
from triage_web.autopwn.strat_gs_vm import (
    _E_VADDR,
    _ENTRY,
    _HANDLER_BLOB_VADDR,
    _MOVABS,
    _T_VADDR,
    _forward_step,
    _inv_mod,
    _inverse_step,
    _rol,
    _ror,
    _selfcheck,
    menu_stdin,
    plan_score,
    read_vm_spec,
    run_gs_vm,
    solve_license,
    solve_vault,
)

_EXPECTED_LICENSE = "bcbc7597d202185a743d029457a0400a"
_EXPECTED_FLAG = "SMDCC{cr3ds_f0r_s4l3_4b2b31f2}"


def _lcg(seed: int):
    """Deterministic 64-bit LCG: varied fixture values, entropy buys nothing."""
    s = seed & 0xFFFFFFFFFFFFFFFF

    def nxt() -> int:
        nonlocal s
        s = (s * 6364136223846793005 + 1442695040888963407) & 0xFFFFFFFFFFFFFFFF
        return s

    return nxt


_PACK_DIR = Path(
    os.environ.get(
        "VAULT_PACK_DIR",
        r"C:\Users\root\Desktop\smd_cc_challenge_pack\smd-cc-pack\challenges\vault",
    )
)
_BIN = _PACK_DIR / "vault"
_BMX = _PACK_DIR / "credentials.csv.bmx"
_pack_ready = _BIN.is_file() and _BMX.is_file()


# --------------------------------------------------------------------------
# fixture builder: minimal vault-shaped ELF64 PIE with a toy 2-qword VM
# --------------------------------------------------------------------------
def _build_vault_elf(
    *,
    seed: int,
    license_bytes: list[int],
    n: int = 16,
    movabs: bytes = _MOVABS,
) -> bytes:
    """Build a minimal vault-shaped ELF64 PIE whose inversion is known.

    Toy VM: E = seeded random qwords; T = forward(E, license_bytes) using the
    strategy's own primitives (same table RNG), so ``solve_license`` must
    recover ``license_bytes`` exactly. Default n=16 matches the pack layout's
    derived width ((0x40e0-0x4060)//8).
    """
    rng = _lcg(seed)
    E = [rng() for _ in range(n)]
    tbl = [tuple(rng() for _ in range(4)) for _ in range(256)]
    T = list(E)
    assert len(license_bytes) == n
    for i, b in enumerate(license_bytes):
        _forward_step(T, b, i, tbl)

    total = 0x5020 + 256 * _ENTRY
    buf = bytearray(total)
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    struct.pack_into(
        "<16sHHIQQQIHHHHHH",
        buf,
        0,
        ident,
        3,
        62,
        1,
        0x100,
        64,
        0,
        0,
        64,
        56,
        2,
        0,
        0,
        0,
    )
    # PH1: RX image, file 0..0x4100 mapped at vaddr 0..0x4100
    struct.pack_into("<IIQQQQQQ", buf, 64, 1, 5, 0, 0, 0, 0x4100, 0x4100, 0x1000)
    # PH2: RW operand table, file 0x5020 mapped at vaddr 0x6020
    struct.pack_into(
        "<IIQQQQQQ",
        buf,
        64 + 56,
        1,
        6,
        0x5020,
        0x6020,
        0x6020,
        256 * _ENTRY,
        256 * _ENTRY,
        0x1000,
    )
    buf[0x100 : 0x100 + len(movabs)] = movabs
    seen: set[int] = set()
    while len(seen) < 7:
        seen.add(rng() or 1)
    for i, h in enumerate(sorted(seen)):
        struct.pack_into("<Q", buf, _HANDLER_BLOB_VADDR + i * 8, h)
    struct.pack_into(f"<{n}Q", buf, _T_VADDR, *T)
    struct.pack_into(f"<{n}Q", buf, _E_VADDR, *E)
    off = 0x5020
    for entry in tbl:
        struct.pack_into("<4Q", buf, off, *entry)
        off += _ENTRY  # 5th qword (runtime slot) stays zero
    return bytes(buf)


def _write_fixture(tmp_path: Path, *, seed: int, license_bytes: list[int]) -> Path:
    p = tmp_path / "vault_toy"
    p.write_bytes(_build_vault_elf(seed=seed, license_bytes=license_bytes))
    return p


def _view(path, *, fmt="ELF", arch="x86_64", bits=64) -> StaticView:
    return StaticView(
        path=str(path),
        fmt=fmt,
        arch=arch,
        bits=bits,
        imports=frozenset(),
        func_names=frozenset(),
        strings_lc="",
        wins=(),
        smc_reason=None,
    )


# --------------------------------------------------------------------------
# VM primitives (ported from the pack solver)
# --------------------------------------------------------------------------
def test_rol_ror_inverse_pair():
    x = 0x123456789ABCDEF0
    for n in (0, 1, 7, 63, 64, 65):
        assert _ror(_rol(x, n), n) == x


def test_inv_mod_newton():
    rng = _lcg(7)
    for _ in range(50):
        a = rng() | 1
        assert (_inv_mod(a) * a) % (1 << 64) == 1


def test_forward_inverse_roundtrip():
    rng = _lcg(11)
    tbl = [tuple(rng() for _ in range(4)) for _ in range(256)]
    assert _selfcheck(tbl)
    mem = [rng() for _ in range(16)]
    orig = list(mem)
    _forward_step(mem, 0xA5, 9, tbl)
    _inverse_step(mem, 0xA5, 9, tbl)
    assert mem == orig


# --------------------------------------------------------------------------
# fixture parse + toy inversion
# --------------------------------------------------------------------------
_TOY_LICENSE = [0x41 + i for i in range(16)]  # b"ABCDEFGHIJKLMNOP"


def test_fixture_parses(tmp_path: Path):
    p = _write_fixture(tmp_path, seed=0xC0FFEE, license_bytes=_TOY_LICENSE)
    spec, why = read_vm_spec(str(p))  # n derived from the layout gap
    assert spec is not None, why
    assert spec.n == 16
    rng = _lcg(0xC0FFEE)
    assert spec.E == [rng() for _ in range(16)]
    assert spec.E != spec.T
    assert len(spec.tbl) == 256 and len(spec.tbl[0]) == 4
    # explicit n override on a narrower fixture
    small = tmp_path / "vault_small"
    small.write_bytes(_build_vault_elf(seed=0xD1, license_bytes=[0x5A, 0x37], n=2))
    spec2, why2 = read_vm_spec(str(small), n=2)
    assert spec2 is not None, why2
    assert spec2.n == 2


def test_solve_license_recovers_toy_license(tmp_path: Path):
    lic = bytes(_TOY_LICENSE)
    p = _write_fixture(tmp_path, seed=0xC0FFEE, license_bytes=_TOY_LICENSE)
    spec, why = read_vm_spec(str(p))
    assert spec is not None, why
    got, why2, log = solve_license(spec)
    assert got == lic, why2
    assert why2 == ""
    assert len(log) == 16


def test_solve_license_rejects_corrupted_state(tmp_path: Path):
    p = _write_fixture(tmp_path, seed=0xD00D, license_bytes=_TOY_LICENSE)
    raw = bytearray(p.read_bytes())
    raw[_T_VADDR] ^= 0xFF  # corrupt T[0]
    p.write_bytes(bytes(raw))
    spec, why = read_vm_spec(str(p))
    assert spec is not None, why
    got, reason, _log = solve_license(spec)
    assert got is None
    assert reason


# --------------------------------------------------------------------------
# gate honesty
# --------------------------------------------------------------------------
def test_read_vm_spec_honest_failures(tmp_path: Path):
    lic = _TOY_LICENSE

    not_elf = tmp_path / "not_elf.bin"
    not_elf.write_bytes(b"MZ" + b"\x00" * 64)
    spec, why = read_vm_spec(str(not_elf))
    assert spec is None and "not an ELF image" in why

    no_key = tmp_path / "no_key.elf"
    no_key.write_bytes(_build_vault_elf(seed=0xB0B, license_bytes=lic, movabs=b"\x90" * 10))
    spec, why = read_vm_spec(str(no_key))
    assert spec is None and "xor key" in why

    truncated = tmp_path / "trunc.elf"
    truncated.write_bytes(_build_vault_elf(seed=0xB1B, license_bytes=lic)[: 0x5020 + 0x100])
    spec, why = read_vm_spec(str(truncated))
    assert spec is None and "not mapped" in why

    zero_handlers = bytearray(_build_vault_elf(seed=0xB2B, license_bytes=lic))
    zero_handlers[_HANDLER_BLOB_VADDR : _HANDLER_BLOB_VADDR + 56] = b"\x00" * 56
    zero_p = tmp_path / "zero_handlers.elf"
    zero_p.write_bytes(bytes(zero_handlers))
    spec, why = read_vm_spec(str(zero_p))
    assert spec is None and "handler blob" in why

    same_state = bytearray(_build_vault_elf(seed=0xB3B, license_bytes=lic))
    same_state[_T_VADDR : _T_VADDR + 128] = same_state[_E_VADDR : _E_VADDR + 128]
    same_p = tmp_path / "same_state.elf"
    same_p.write_bytes(bytes(same_state))
    spec, why = read_vm_spec(str(same_p))
    assert spec is None and "identical" in why


# --------------------------------------------------------------------------
# plan gate
# --------------------------------------------------------------------------
def test_plan_score_toy(tmp_path: Path):
    p = _write_fixture(tmp_path, seed=0xBEEF, license_bytes=_TOY_LICENSE)
    row = plan_score(_view(p))
    assert row is not None
    score, why = row
    assert score == 44
    assert "GS-segment VM" in why
    assert plan_score(_view(p, fmt="PE")) is None
    assert plan_score(_view(p, bits=32)) is None
    assert plan_score(_view(p, arch="arm64")) is None
    plain = tmp_path / "plain.bin"
    plain.write_bytes(b"\x7fELF" + b"\x00" * 200)
    assert plan_score(_view(plain)) is None


# --------------------------------------------------------------------------
# run glue (honest declines without exec)
# --------------------------------------------------------------------------
def test_menu_stdin_shape():
    data = menu_stdin("a" * 32, ["credentials.csv.bmx"])
    assert data == b"a" * 32 + b"\n2\ncredentials.csv.bmx\n3\n"
    assert menu_stdin("ff" * 16, []) == b"ff" * 16 + b"\n3\n"


def test_run_glue_remote_declined():
    ctx = RunCtx(path="whatever", flag_pattern="", remaining=60.0, remote=("1.2.3.4", 9999))
    att = run_gs_vm(ctx)
    assert isinstance(att, Attempt) and not att.ok
    assert "local" in att.detail


def test_run_glue_honest_gate(tmp_path: Path):
    p = tmp_path / "nope.bin"
    p.write_bytes(b"MZ not an elf")
    att = run_gs_vm(RunCtx(path=str(p), flag_pattern="", remaining=60.0))
    assert not att.ok and "not an ELF image" in att.detail


def test_run_glue_honest_no_companion(tmp_path: Path):
    p = _write_fixture(tmp_path, seed=0x5EED, license_bytes=_TOY_LICENSE)
    att = run_gs_vm(RunCtx(path=str(p), flag_pattern="", remaining=60.0))
    assert not att.ok
    assert "recovered license" in att.detail and ".bmx" in att.detail


@pytest.mark.skipif(platform.system() != "Linux", reason="needs native Linux exec")
def test_run_glue_honest_exec_failure(tmp_path: Path):
    p = _write_fixture(tmp_path, seed=0x6E6F, license_bytes=_TOY_LICENSE)
    bmx = tmp_path / "creds.bmx"
    bmx.write_bytes(b"junk payload")
    att = run_gs_vm(RunCtx(path=str(p), flag_pattern="", remaining=12.0, companions={"c": str(bmx)}))
    assert not att.ok
    # the toy ELF has no real main: the binary cannot confirm the license,
    # and the strategy must say so instead of inventing a flag
    assert "rejected the recovered license" in att.detail


# --------------------------------------------------------------------------
# registry wiring
# --------------------------------------------------------------------------
def test_registry_appends_gs_vm_last():
    names = [s.name for s in registry.STRATEGIES]
    assert names[-6] == "gs_vm"
    assert names[-7] == "ussd_channel"
    assert names[-8] == "triton_concolic"
    assert names[-4] == "medisplay" and names[-5] == "meda"  # Phase 56 trail it
    assert names[-3] == "fmt_write" and names[-2] == "one_gadget" and names[-1] == "partial_overwrite"
    assert len(names) == len(set(names))


def test_registry_shims_wire_module(tmp_path: Path):
    strat = registry._BY_NAME["gs_vm"]
    assert strat.score is registry._score_gs_vm
    assert strat.run is registry._run_gs_vm
    assert strat.remote_capable is False
    p = _write_fixture(tmp_path, seed=0xF00D, license_bytes=_TOY_LICENSE)
    row = strat.score(_view(p))
    assert row is not None and row[0] == 44
    att = strat.run(RunCtx(path=str(tmp_path / "absent.bin"), flag_pattern="", remaining=60.0))
    assert isinstance(att, Attempt) and not att.ok


# --------------------------------------------------------------------------
# real pack integration (skip when the pack is absent)
# --------------------------------------------------------------------------
@pytest.mark.skipif(not _pack_ready, reason=f"vault pack not found at {_PACK_DIR}")
def test_pack_license_recovered():
    spec, why = read_vm_spec(str(_BIN))
    assert spec is not None, why
    assert spec.n == 16
    lic, reason, _log = solve_license(spec)
    assert lic is not None, reason
    assert lic.hex() == _EXPECTED_LICENSE


@pytest.mark.skipif(not _pack_ready, reason=f"vault pack not found at {_PACK_DIR}")
def test_pack_plan_score():
    row = plan_score(_view(_BIN))
    assert row is not None
    score, why = row
    assert score == 44 and "GS-segment VM" in why


@pytest.mark.skipif(not _pack_ready, reason=f"vault pack not found at {_PACK_DIR}")
@pytest.mark.skipif(platform.system() != "Linux", reason="needs native Linux exec")
def test_pack_full_menu_flow():
    r = solve_vault(str(_BIN), [str(_BMX)], timeout=30.0)
    assert r.ok, r.reason
    assert r.accepted
    assert r.license_hex == _EXPECTED_LICENSE
    assert r.flag == _EXPECTED_FLAG


@pytest.mark.skipif(not _pack_ready, reason=f"vault pack not found at {_PACK_DIR}")
@pytest.mark.skipif(platform.system() != "Linux", reason="needs native Linux exec")
def test_pack_run_glue():
    att = run_gs_vm(RunCtx(path=str(_BIN), flag_pattern="", remaining=60.0, companions={"creds": str(_BMX)}))
    assert att.ok, att.detail
    assert att.flag == _EXPECTED_FLAG
    assert att.confidence == "solved"
    assert att.strategy == "gs_vm"
