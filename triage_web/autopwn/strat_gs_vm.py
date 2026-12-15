"""GS-segment VM license inversion, solved statically.

Provenance: challenge pack `smd-cc-pack/challenges/vault/vault` (ELF64 PIE,
OpenSSL, GS-segment VM license check) and the validated offline solver
`pack/scripts/vault/solve_license.py`. This module ports that solver's VM
model 1:1 and drives the binary through its own stdin menu, so the pack stays
untouched and no emulator is needed.

Mechanism (all offsets verified against the pack binary):
- main derives a per-run key: getrandom(8) -> GS[0xa0], k = rand ^ 0x3c6ef372fe94f82b
  (the movabs-immediate `48 b8 2b f8 94 fe 72 f3 6e 3c` sits at file 0x27aa).
- 7 qwords at vaddr 0x4020 XOR k fill the GS-page handler slots; each licensed
  byte selects slot = 0x6020 + 40*b and lands on the shared pivot trampoline
  at vaddr 0x2c70 (`jmp rax` stack-pivot dispatch).
- VM state: T (target) = 16 qwords at vaddr 0x4060, E (initial) = 16 qwords at
  vaddr 0x40e0, operand table = 256 entries x 40 bytes at vaddr 0x6020
  (file 0x5020; entry = 4 operand qwords + 1 runtime-filled slot qword).
- Invariant: license byte j (count=j) is the first op touching mem[j], so
  before byte j, mem[j] == E[j]. Inverting T backwards gives 16 independent
  256-way searches; each pins exactly one byte. Newton iteration inverts the
  odd multiplier mod 2^64 (6 rounds suffice).

Gate: ELF64 PIE x86-64 + the movabs key immediate + parseable blobs/table.
Fails honestly (why-text) when any anchor is absent or unmapped.

Scored 44: heavy custom inversion below the emulation family, same
neighborhood as ussd_channel (44). Appended last in STRATEGIES (heap/pivot
concurrent-merge discipline).
"""

from __future__ import annotations

import os
import re
import shutil
import struct
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from triage_web.autopwn.attempt import Attempt

if TYPE_CHECKING:
    from triage_web.autopwn.registry import RunCtx, StaticView

NAME = "gs_vm"
_SCORE = 44
_MAX_UNSEAL = 4

# Gate anchors (see module docstring for provenance).
_XOR_KEY = 0x3C6EF372FE94F82B
_MOVABS = b"\x48\xb8" + struct.pack("<Q", _XOR_KEY)  # movabs rax, <key>
_HANDLER_BLOB_VADDR = 0x4020
_T_VADDR = 0x4060
_E_VADDR = 0x40E0
_TBL_VADDR = 0x6020
_N_HANDLERS = 7
_ENTRY = 40  # 4 operand qwords + 1 runtime slot qword

_WRITTEN_RE = re.compile(r"written (\S+)")
_ACCEPT_MARK = "license accepted"


# --------------------------------------------------------------------------
# VM primitives (verbatim port of pack/scripts/vault/solve_license.py)
# --------------------------------------------------------------------------
_MASK = (1 << 64) - 1


def _rol(x: int, n: int) -> int:
    n &= 63
    return ((x << n) | (x >> (64 - n))) & _MASK if n else x


def _ror(x: int, n: int) -> int:
    n &= 63
    return ((x >> n) | (x << (64 - n))) & _MASK if n else x


def _inv_mod(a: int) -> int:
    x = 1
    for _ in range(6):  # newton iteration mod 2^64
        x = (x * (2 - a * x)) & _MASK
    return x


def _forward_step(mem: list[int], b: int, count: int, tbl) -> list[int]:
    """Apply license byte b as op #count (0-based) to the 16-qword state."""
    q0, q1, q2, q3 = tbl[b]
    mem[count] ^= q3
    mul = q2 | 1
    for i in range(count + 1):
        mem[i] = (mem[i] * mul + q1) & _MASK
    for i in range(1, count + 1):
        mem[i] = (mem[i] + _rol(mem[i - 1], q1)) & _MASK
    for i in range(count + 1):
        mem[i] = _rol(mem[i], q0 + i)
    for i in range(count - 1, -1, -1):
        mem[i] ^= (mem[i + 1] + q2) & _MASK
    n = count + 1
    a, bidx = q0 % n, q3 % n
    mem[a], mem[bidx] = mem[bidx], mem[a]
    return mem


def _inverse_step(mem: list[int], b: int, count: int, tbl) -> list[int]:
    """Undo license byte b as op #count (exact mirror of _forward_step)."""
    q0, q1, q2, q3 = tbl[b]
    n = count + 1
    a, bidx = q0 % n, q3 % n
    mem[a], mem[bidx] = mem[bidx], mem[a]
    for i in range(0, count):  # upward: mem[i+1] still post-op
        mem[i] ^= (mem[i + 1] + q2) & _MASK
    for i in range(count, -1, -1):
        mem[i] = _ror(mem[i], q0 + i)
    for i in range(count, 0, -1):
        mem[i] = (mem[i] - _rol(mem[i - 1], q1)) & _MASK
    mul = q2 | 1
    im = _inv_mod(mul)
    for i in range(count + 1):
        mem[i] = ((mem[i] - q1) & _MASK) * im & _MASK
    mem[count] ^= q3
    return mem


def _selfcheck(tbl, rounds: int = 200) -> bool:
    """Ported sanity: forward∘inverse is the identity for varied states."""
    # deterministic 64-bit LCG: varied inputs, entropy buys nothing here
    s = 0xC0FFEE

    def nxt() -> int:
        nonlocal s
        s = (s * 6364136223846793005 + 1442695040888963407) & 0xFFFFFFFFFFFFFFFF
        return s

    for _ in range(rounds):
        mem = [nxt() for _ in range(16)]
        orig = list(mem)
        c = nxt() % 16
        b = nxt() % 256
        _forward_step(mem, b, c, tbl)
        _inverse_step(mem, b, c, tbl)
        if mem != orig:
            return False
    return True


# --------------------------------------------------------------------------
# Embedded-VM parsing (the gate)
# --------------------------------------------------------------------------
@dataclass
class VaultSpec:
    """The VM embedded in a vault-shaped binary."""

    n: int
    E: list[int]  # initial state (per-byte stack-pivot VM starts here)
    T: list[int]  # target state the license must reach
    tbl: list[tuple[int, int, int, int]]  # 256 operand entries (4 qwords)


def read_vm_spec(path: str, *, n: int | None = None) -> tuple[VaultSpec | None, str]:
    """Parse the embedded VM out of an ELF64 PIE.

    Returns (spec, "") on success or (None, why) with a specific why-text.
    ``n`` overrides the state width (default: (0x40e0-0x4060)//8 = 16).
    """
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        return None, f"unreadable target: {exc}"
    if raw[:4] != b"\x7fELF":
        return None, "not an ELF image"
    ei_class, ei_data = raw[4], raw[5]
    e_type, e_machine = struct.unpack_from("<HH", raw, 16)
    if ei_class != 2 or ei_data != 1:
        return None, f"not a little-endian ELF64 (class={ei_class} data={ei_data})"
    if e_type != 3:
        return None, f"not a PIE image (e_type={e_type}, need ET_DYN)"
    if e_machine != 62:
        return None, f"not x86-64 (e_machine={e_machine})"
    if _MOVABS not in raw:
        return None, f"GS-VM xor key {_XOR_KEY:#x} (movabs rax, imm64) not present"

    from triage_web.loader import BinaryLoader

    ldr = BinaryLoader(str(path))
    try:
        blob = ldr.read_vaddr(_HANDLER_BLOB_VADDR, _N_HANDLERS * 8)
        if len(blob) != _N_HANDLERS * 8:
            return None, f"handler blob at vaddr {_HANDLER_BLOB_VADDR:#x} not mapped"
        handlers = struct.unpack(f"<{_N_HANDLERS}Q", blob)
        if any(h == 0 for h in handlers) or len(set(handlers)) != _N_HANDLERS:
            return None, "handler blob is not 7 distinct nonzero qwords"

        if n is None:
            n = (_E_VADDR - _T_VADDR) // 8
        t_raw = ldr.read_vaddr(_T_VADDR, n * 8)
        e_raw = ldr.read_vaddr(_E_VADDR, n * 8)
        if len(t_raw) != n * 8 or len(e_raw) != n * 8:
            return None, f"VM state blobs at vaddr {_T_VADDR:#x}/{_E_VADDR:#x} not mapped"
        tbl_raw = ldr.read_vaddr(_TBL_VADDR, 256 * _ENTRY)
        if len(tbl_raw) != 256 * _ENTRY:
            return None, (f"operand table at vaddr {_TBL_VADDR:#x} not mapped (need 256x{_ENTRY} bytes)")
    finally:
        ldr.close()

    T = list(struct.unpack_from(f"<{n}Q", t_raw))
    E = list(struct.unpack_from(f"<{n}Q", e_raw))
    if E == T:
        return None, "initial and target VM states are identical (nothing to invert)"
    tbl = [struct.unpack_from("<4Q", tbl_raw, b * _ENTRY) for b in range(256)]
    return VaultSpec(n=n, E=E, T=T, tbl=tbl), ""


# --------------------------------------------------------------------------
# License inversion (static; no emulator)
# --------------------------------------------------------------------------
def solve_license(spec: VaultSpec) -> tuple[bytes | None, str, list[str]]:
    """Invert the VM: recover the license bytes. Returns (bytes, reason, log)."""
    log: list[str] = []
    if not _selfcheck(spec.tbl):
        return None, "VM primitive self-check failed (forward/inverse roundtrip)", log

    state = list(spec.T)
    out = [0] * spec.n
    for j in range(spec.n - 1, -1, -1):
        found = []
        for b in range(256):
            s = list(state)
            _inverse_step(s, b, j, spec.tbl)
            if s[j] == spec.E[j]:
                found.append((b, s))
        if len(found) != 1:
            return (
                None,
                (
                    f"license byte {j}: {len(found)} candidate ops instead of 1 "
                    "(operand table does not pin a unique inversion here)"
                ),
                log,
            )
        b, state = found[0]
        out[j] = b
        log.append(f"byte {j:2d} -> {b:#04x}")

    lic = bytes(out)
    mem = list(spec.E)
    for i, b in enumerate(lic):
        _forward_step(mem, b, i, spec.tbl)
    if mem != spec.T:
        return None, "forward replay of the recovered license does not reach the embedded target state", log
    return lic, "", log


def menu_stdin(license_hex: str, bmx_names: list[str]) -> bytes:
    """Stdin script for the binary's own menu: license, then unseal, then exit."""
    parts = [license_hex + "\n"]
    for name in bmx_names:
        parts.append(f"2\n{name}\n")
    parts.append("3\n")
    return "".join(parts).encode()


# --------------------------------------------------------------------------
# End-to-end vault solve (license -> menu -> unseal -> flag)
# --------------------------------------------------------------------------
@dataclass
class VaultResult:
    ok: bool = False
    flag: str | None = None
    license_hex: str = ""
    reason: str = ""
    log: list[str] = field(default_factory=list)
    accepted: bool = False  # binary confirmed the license
    unsealed: list[str] = field(default_factory=list)


def solve_vault(
    path: str,
    bmx_paths: list[str],
    *,
    flag_pattern: str | None = None,
    timeout: float = 30.0,
    cancel=None,
) -> VaultResult:
    """Recover the license, feed it through the binary's menu, harvest flags.

    Copies the binary and each .bmx companion into a scratch workdir (the
    unseal output lands next to its input), so the challenge pack is never
    mutated.
    """
    res = VaultResult()
    spec, why = read_vm_spec(path)
    if spec is None:
        res.reason = why
        return res
    lic, why, log = solve_license(spec)
    res.log = log
    if lic is None:
        res.reason = why
        return res
    res.license_hex = lic.hex()
    if not bmx_paths:
        res.reason = f"recovered license {res.license_hex} (VM inverted) but no .bmx companion is available to unseal"
        return res

    from triage_web.autopwn.runner import run_target
    from triage_web.autopwn.strat_ussd_channel import pick_flag

    src = Path(path)
    for bmx in bmx_paths[:_MAX_UNSEAL]:
        name = Path(bmx).name
        with tempfile.TemporaryDirectory(prefix="gs_vm_") as td:
            work = Path(td)
            bin_copy = work / src.name
            bmx_copy = work / name
            try:
                shutil.copy2(src, bin_copy)
                shutil.copy2(bmx, bmx_copy)
            except OSError as exc:
                res.reason = f"scratch copy failed: {exc}"
                return res
            proc = run_target(
                str(bin_copy),
                stdin=menu_stdin(res.license_hex, [name]),
                cwd=str(work),
                timeout=timeout,
                cancel=cancel,
            )
            if proc.timed_out:
                res.reason = f"menu flow timed out unsealing {name}"
                return res
            text = (proc.stdout + proc.stderr).decode("utf-8", "replace")
            if _ACCEPT_MARK not in text:
                res.reason = (
                    f"binary rejected the recovered license (VM model mismatch); output tail: {text[-200:].strip()!r}"
                )
                return res
            res.accepted = True

            candidates: list[Path] = []
            for w in _WRITTEN_RE.findall(text):
                p = work / w
                if p.is_file() and p not in candidates:
                    candidates.append(p)
            for p in sorted(work.iterdir()):
                if p in (bin_copy, bmx_copy) or not p.is_file():
                    continue
                if p not in candidates:
                    candidates.append(p)
            res.unsealed.extend(p.name for p in candidates)

            texts = []
            for p in candidates:
                try:
                    texts.append(p.read_text(encoding="utf-8", errors="replace"))
                except OSError:
                    continue
            flag = pick_flag(texts, flag_pattern)
            if flag:
                res.flag = flag
                res.ok = True
                res.reason = f"license {res.license_hex} accepted; {name} unsealed"
                return res
    if res.accepted:
        res.reason = (
            f"license {res.license_hex} accepted and unseal ran, but no "
            "SMDCC{...} flag appeared in the decrypted output"
        )
    elif not res.reason:
        res.reason = "no .bmx companion could be staged for unseal"
    return res


def _bmx_paths(ctx: RunCtx) -> list[str]:
    """Companion .bmx files: declared attachments first, then the target's dir."""
    found: list[str] = []
    for p in (ctx.companions or {}).values():
        if p.lower().endswith(".bmx") and os.path.isfile(p) and p not in found:
            found.append(p)
    try:
        for p in sorted(Path(ctx.path).parent.glob("*.bmx")):
            sp = str(p)
            if sp not in found:
                found.append(sp)
    except OSError:
        pass
    return found


# --------------------------------------------------------------------------
# score/run glue
# --------------------------------------------------------------------------
def plan_score(view: StaticView) -> tuple[int, str] | None:
    """Plan row for vault-shaped ELF64 PIE targets; None when the gate fails."""
    if view.fmt != "ELF" or view.bits != 64 or not view.x86:
        return None
    spec, _why = read_vm_spec(view.path)
    if spec is None:
        return None
    return _SCORE, (
        "GS-segment VM license check: movabs xor key 0x3c6ef372fe94f82b, "
        "7-slot handler blob at vaddr 0x4020, state blobs at 0x4060/0x40e0 "
        "and the 256x40 operand table at vaddr 0x6020 all parse; static "
        "Newton-iteration inversion recovers the license without emulation"
    )


def run_gs_vm(ctx: RunCtx) -> Attempt:
    """Strategy entry: invert the VM, drive the menu, extract the flag."""
    started = time.monotonic()
    if ctx.remote is not None:
        return Attempt(NAME, False, 0.0, "gs_vm solver drives the local binary only")
    spec, why = read_vm_spec(ctx.path)
    if spec is None:
        return Attempt(NAME, False, round(time.monotonic() - started, 3), why)
    res = solve_vault(
        ctx.path,
        _bmx_paths(ctx),
        flag_pattern=ctx.flag_pattern,
        timeout=max(10.0, min(45.0, ctx.remaining)),
        cancel=ctx.cancel,
    )
    if res.ok:
        return Attempt(
            NAME,
            True,
            round(time.monotonic() - started, 3),
            res.reason,
            res.flag,
            confidence="solved",
        )
    return Attempt(NAME, False, round(time.monotonic() - started, 3), res.reason)
