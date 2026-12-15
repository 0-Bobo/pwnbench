from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from triage_web.autopwn.runner import extract_flags
from triage_web.loader import BinaryLoader

_BLOB_MIN_RUN = 24
_BLOB_PRINTABLE_MAX = 0.7
_BLOB_MIN_DISTINCT = 8
_STACK_CAP = 64
_OUT_CAP = 32
_MAX_OPS = 4096
_PROFILE = "tiny_stack_vm_7op"

_SHF_ALLOC, _SHF_EXECINSTR, _SHT_NOBITS = 0x2, 0x4, 8


@dataclass
class VmLiftResult:
    ok: bool
    flag: str | None = None
    profile: str | None = None
    blob_offset: int | None = None
    key: int | None = None
    ops: int = 0
    reason: str = ""
    log: list[str] = field(default_factory=list)


def _nul_free_runs(data: bytes, base: int, min_len: int = _BLOB_MIN_RUN) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    i, n = 0, len(data)
    while i < n:
        if data[i] == 0:
            i += 1
            continue
        j = i
        while j < n and data[j] != 0:
            j += 1
        if j - i >= min_len:
            out.append((base + i, j - i))
        i = j
    return out


def bytecode_blobs(path: str) -> list[tuple[int, int]]:
    """No-NUL mostly-non-printable runs in non-executable alloc sections.

    Structural gate for the score function and the solve sweep; never raises.
    """
    try:
        raw = Path(path).read_bytes()
        ldr = BinaryLoader(path)
        try:
            sections = ldr.get_sections()
        finally:
            ldr.close()
    except Exception:
        return []
    if raw[:4] != b"\x7fELF":
        return []

    out: list[tuple[int, int]] = []
    for sec in sections:
        fl = sec.get("flags")
        if not isinstance(fl, int) or sec.get("type") == _SHT_NOBITS:
            continue
        if sec["size"] <= 0 or not (fl & _SHF_ALLOC) or (fl & _SHF_EXECINSTR):
            continue
        if sec["offset"] + sec["size"] > len(raw):
            continue
        for off, length in _nul_free_runs(raw[sec["offset"] : sec["offset"] + sec["size"]], sec["offset"]):
            run = raw[off : off + length]
            printable = sum(0x20 <= b <= 0x7E for b in run)
            if printable < _BLOB_PRINTABLE_MAX * length and len(set(run)) >= _BLOB_MIN_DISTINCT:
                out.append((off, length))
    return out


def _interpret(prog: bytes) -> tuple[bool, bytes, int]:
    """Mirror the 7-op stack-VM interpreter: HALT/PUSHC/XOR/DUP/OUT/CMP/JNZ rel8."""
    st = bytearray(_STACK_CAP)
    sp = 0
    out = bytearray()
    pc = 0
    n = len(prog)
    ops = 0
    while pc < n:
        ops += 1
        if ops > _MAX_OPS:
            return False, bytes(out), ops
        op = prog[pc]
        pc += 1
        if op == 0x00:  # HALT
            return True, bytes(out), ops
        if op == 0x01:  # PUSHC imm8
            if sp >= _STACK_CAP or pc >= n:
                return False, bytes(out), ops
            st[sp] = prog[pc]
            sp += 1
            pc += 1
        elif op == 0x02:  # XOR
            if sp < 2:
                return False, bytes(out), ops
            st[sp - 2] ^= st[sp - 1]
            sp -= 1
        elif op == 0x03:  # DUP
            if sp == 0 or sp >= _STACK_CAP:
                return False, bytes(out), ops
            st[sp] = st[sp - 1]
            sp += 1
        elif op == 0x04:  # OUT
            if sp == 0 or len(out) >= _OUT_CAP:
                return False, bytes(out), ops
            sp -= 1
            out.append(st[sp])
        elif op == 0x05:  # CMP
            if sp < 2:
                return False, bytes(out), ops
            st[sp - 2] = 1 if st[sp - 2] == st[sp - 1] else 0
            sp -= 1
        elif op == 0x06:  # JNZ rel8 (pop always)
            if sp == 0 or pc >= n:
                return False, bytes(out), ops
            rel = prog[pc] - 256 if prog[pc] >= 128 else prog[pc]
            pc += 1
            popped = st[sp - 1]
            sp -= 1
            if popped != 0:
                pc += rel
                if pc < 0:
                    break
        else:  # unknown opcode aborts
            return False, bytes(out), ops
    return False, bytes(out), ops


def solve_vm_lift(path: str, flag_pattern: str | None = None) -> VmLiftResult:
    """Devirtualizer: decode embedded bytecode and lift the program.

    Sweeps candidate blobs (see bytecode_blobs) across single-byte XOR keys
    and program start offsets, interprets each decode with the known-profile
    stack VM, and accepts the first clean HALT whose OUT buffer carries a
    flag string. Purely static - no execution of the target.
    """
    log: list[str] = []
    blobs = bytecode_blobs(path)
    if not blobs:
        return VmLiftResult(False, reason="no bytecode-like data blob in the non-executable sections", log=log)
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        return VmLiftResult(False, reason=f"cannot read {path}: {exc}", log=log)

    log.append(f"bytecode blob candidates: {len(blobs)}")
    swept = 0
    halted = 0
    for off, length in blobs:
        blob = raw[off : off + length]
        for start in range(length):
            for k in range(256):
                if (blob[start] ^ k) > 0x06:
                    continue  # first decoded opcode must be a known one
                prog = bytes(b ^ k for b in blob[start:])
                swept += 1
                clean, out, ops = _interpret(prog)
                if not clean:
                    continue
                halted += 1
                flags = extract_flags(out, extra_pattern=flag_pattern)
                if flags:
                    pos = off + start
                    log.append(f"program at [0x{pos:x}] decodes with xor 0x{k:02x}; {ops} ops -> {flags[0]}")
                    return VmLiftResult(
                        True,
                        flag=flags[0],
                        profile=_PROFILE,
                        blob_offset=pos,
                        key=k,
                        ops=ops,
                        log=log,
                    )

    reason = (
        f"interpreted {halted} candidate program(s) to a clean HALT but none yielded a flag-shaped output"
        if halted
        else f"no candidate decode ({swept} swept) interprets as a {_PROFILE} program"
    )
    return VmLiftResult(False, reason=reason, log=log)
