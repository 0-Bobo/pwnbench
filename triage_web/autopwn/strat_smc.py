from __future__ import annotations

import importlib.util
import os
from dataclasses import dataclass, field
from pathlib import Path

from triage_web import tmpstore
from triage_web.autopwn.runner import extract_flags
from triage_web.loader import BinaryLoader

HAS_CAPSTONE = importlib.util.find_spec("capstone") is not None

_ELF_MAGIC = b"\x7fELF"
_DEFAULT_LOAD_BASE = 0x400000


@dataclass
class SmcResult:
    ok: bool
    flag: str | None = None
    transform: str | None = None
    region: tuple[int, int] | None = None
    decoded_path: str | None = None
    dump_path: str | None = None
    header_repaired: bool = False
    antidebug_patched: bool = False
    score: float = 0.0
    reason: str = ""
    log: list[str] = field(default_factory=list)


def _rol(x: int, n: int) -> int:
    n &= 7
    return ((x << n) | (x >> (8 - n))) & 0xFF if n else x & 0xFF


def _ref_decode(x: int) -> int:
    x = _rol(x, 1)
    x = (~x) & 0xFF
    return _rol(x, 3)


def _ref_encode(x: int) -> int:
    x = _rol(x, 5)
    x = (~x) & 0xFF
    return _rol(x, 7)


def _transforms() -> list[tuple[str, list[int]]]:
    out: list[tuple[str, list[int]]] = [("identity", list(range(256)))]
    out.append(("not", [(~x) & 0xFF for x in range(256)]))
    for k in range(1, 256):
        out.append((f"xor 0x{k:02x}", [x ^ k for x in range(256)]))
    for n in range(1, 8):
        out.append((f"rol {n}", [_rol(x, n) for x in range(256)]))
        out.append((f"ror {n}", [_rol(x, 8 - n) for x in range(256)]))
    for k in (1, 2, 3, 4, 5, 7, 0x10, 0x2A, 0x7F, 0x80, 0xAA):
        out.append((f"sub 0x{k:02x}", [(x - k) & 0xFF for x in range(256)]))
        out.append((f"add 0x{k:02x}", [(x + k) & 0xFF for x in range(256)]))
    out.append(("rol1;not;rol3", [_ref_decode(x) for x in range(256)]))
    return out


def _apply(table: list[int], data: bytes) -> bytes:
    return bytes(table[b] for b in data)


_START_SIGS = (
    b"\x48\x83\xe4\xf0",
    b"\x55\x48\x89\xe5",
    b"\xf3\x0f\x1e\xfa",
    b"\x0f\x1f\x44",
    b"\x48\x8d\x3d",
)
_JUNK_MNEMONICS = frozenset(
    """arpl bound das daa aaa aas salc les lds lcall ljmp retf insb insd outsb outsd
    verr verw sldt lldt ltr str lar lsl rsm ud0 ud1 femms getsec
    lods stos scas xlatb in out int1 into hlt iretd iret sysenter sysexit""".split()
)
_CF_MNEMONICS = frozenset(
    "call jmp ret je jne jz jnz jg jge jl jle ja jae jb jbe js jns jo jno jp loop test cmp".split()
)


def _disasm_rows(code: bytes, bits: int) -> list[dict]:
    try:
        from triage_web.engine import Disassembler

        return Disassembler("x86_64" if bits == 64 else "x86").disassemble(code, 0, skip_junk=True)
    except Exception:  # pragma: no cover - engine/capstone unavailable
        return []


def _code_score(code: bytes, bits: int = 64) -> float:
    if not HAS_CAPSTONE or len(code) < 16:
        return 0.0
    sigs = sum(1 for s in _START_SIGS if s in code)
    struct = min(1.0, 0.4 * sigs)

    rows = _disasm_rows(code, bits)
    n = len(rows)
    if n < 8:
        return 0.15 * struct
    junk = sum(1 for r in rows if r["mnemonic"] in _JUNK_MNEMONICS) / n
    cf = sum(1 for r in rows if r["mnemonic"] in _CF_MNEMONICS) / n
    sanity = max(0.0, 1.0 - 6.0 * junk)
    cf_ok = 1.0 if 0.04 <= cf <= 0.45 else 0.3
    return 0.5 * struct + 0.35 * sanity + 0.15 * cf_ok


def _score(decoded: bytes, bits: int) -> float:
    s = _code_score(decoded, bits)
    if extract_flags(decoded):
        s += 0.25
    return s


_MARGIN = 0.15


def _best_transform(region: bytes, bits: int) -> tuple[str, list[int], float]:
    identity_tbl = list(range(256))
    base = _score(region, bits)
    best_name, best_tbl, best_score = "identity", identity_tbl, base
    for name, tbl in _transforms():
        if name == "identity":
            continue
        s = _score(_apply(tbl, region), bits)
        if s > best_score:
            best_name, best_tbl, best_score = name, tbl, s
    if best_name != "identity" and best_score < base + _MARGIN:
        return "identity", identity_tbl, base
    return best_name, best_tbl, best_score


_KEYED_MIN_RUN = 24
_KEYED_PRINTABLE_MAX = 0.7
_KEYED_MIN_DISTINCT = 8


def _nul_free_runs(data: bytes, base: int, min_len: int = _KEYED_MIN_RUN) -> list[tuple[int, int]]:
    """Maximal NUL-free runs in ``data`` as (file offset, length)."""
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


def _run_like(run: bytes) -> bool:
    printable = sum(0x20 <= b <= 0x7E for b in run)
    return printable < _KEYED_PRINTABLE_MAX * len(run) and len(set(run)) >= _KEYED_MIN_DISTINCT


def _keyed_unwrap(
    work: str, raw: bytearray, bits: int, log: list[str]
) -> tuple[str, int, int, list[list[int]], float] | None:
    """Position-indexed transform family.

    The anti-static sample corpus stores its payload ``ror8(plain[i], i & 7) ^ 0x5D``:
    one constant XOR key with a rotation that depends on the byte's position.
    When the position-independent tables find nothing, sweep candidate runs
    (NUL-free, mostly non-printable) from the non-executable alloc sections
    and the RWE region across ``(start phase, key)`` decode maps
    ``rol8(x ^ k, (i + phase) & 7)`` and accept the first decode that reveals
    a flag string the stored bytes did not contain.
    """
    try:
        ldr = BinaryLoader(work)
        try:
            sections = ldr.get_sections()
            rwe = _rwe_region(ldr)
        finally:
            ldr.close()
    except Exception:
        return None

    shf_alloc, shf_execinstr, sht_nobits = 0x2, 0x4, 8
    windows: set[tuple[int, int]] = set()
    for sec in sections:
        fl = sec.get("flags")
        if not isinstance(fl, int) or sec.get("type") == sht_nobits:
            continue
        if sec["size"] <= 0 or not (fl & shf_alloc) or (fl & shf_execinstr):
            continue
        if sec["offset"] + sec["size"] > len(raw):
            continue
        windows.update(_nul_free_runs(raw[sec["offset"] : sec["offset"] + sec["size"]], sec["offset"]))
    if rwe and rwe[0] + rwe[1] <= len(raw):
        windows.update(_nul_free_runs(raw[rwe[0] : rwe[0] + rwe[1]], rwe[0]))

    rol_tabs = [bytes(_rol(x, s) for x in range(256)) for s in range(8)]
    xor_tabs = [bytes((x ^ k) & 0xFF for x in range(256)) for k in range(256)]

    swept = 0
    for off, length in sorted(windows):
        run = bytes(raw[off : off + length])
        if not _run_like(run) or extract_flags(run):
            continue
        swept += 1
        for phase in range(8):
            for k in range(256):
                dec = bytearray(length)
                for s in range(8):
                    dec[s::8] = run[s::8].translate(xor_tabs[k]).translate(rol_tabs[(s + phase) & 7])
                if extract_flags(bytes(dec)):
                    name = f"rol8(x^0x{k:02x}, i&7)" if phase == 0 else f"rol8(x^0x{k:02x}, (i+{phase})&7)"
                    tables = []
                    for s in range(8):
                        rt = rol_tabs[(s + phase) & 7]
                        xk = xor_tabs[k]
                        tables.append([rt[xk[x]] for x in range(256)])
                    log.append(f"keyed unwrap: run [0x{off:x}..0x{off + length:x}] decodes with {name!r}")
                    return name, off, length, tables, _score(bytes(dec), bits)

    log.append(f"keyed family: swept {swept} candidate run(s), no position-indexed decode reveals a flag")
    return None


def _repair_eident(raw: bytearray) -> bool:
    if raw[:4] != _ELF_MAGIC or len(raw) < 20:
        return False
    want = bytes([2, 1, 1, 0]) + b"\x00" * 8
    if raw[4:16] == want:
        return False
    raw[4:16] = want
    return True


def _rwe_region(ldr: BinaryLoader) -> tuple[int, int] | None:
    for seg in ldr.get_segments():
        if seg["type"] == "PT_LOAD" and set(seg["flags"]) >= {"W", "X"}:
            off = max(0, seg["vaddr"] - _DEFAULT_LOAD_BASE)
            length = min(seg["filesz"], 0x4000)
            if length >= 16:
                return off, length
    return None


def _phdrs(raw: bytes) -> list[dict]:
    import struct

    if len(raw) < 64 or raw[:4] != _ELF_MAGIC or raw[4] != 2:
        return []
    e_phoff = struct.unpack_from("<Q", raw, 0x20)[0]
    e_phentsize = struct.unpack_from("<H", raw, 0x36)[0]
    e_phnum = struct.unpack_from("<H", raw, 0x38)[0]
    out = []
    for i in range(min(e_phnum, 64)):
        b = e_phoff + i * e_phentsize
        if b + 56 > len(raw):
            break
        p_type, p_flags = struct.unpack_from("<II", raw, b)
        p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, _p_align = struct.unpack_from("<QQQQQQ", raw, b + 8)
        out.append(
            {
                "phoff": b,
                "type": p_type,
                "flags": p_flags,
                "offset": p_offset,
                "vaddr": p_vaddr,
                "filesz": p_filesz,
                "memsz": p_memsz,
            }
        )
    return out


def _drop_contained_load(raw: bytearray) -> list[str]:
    import struct

    loads = [p for p in _phdrs(bytes(raw)) if p["type"] == 1]
    if len(loads) < 2:
        return []
    notes: list[str] = []
    for p in loads:
        span = (p["vaddr"], p["vaddr"] + max(p["memsz"], p["filesz"]))
        for q in loads:
            if q is p:
                continue
            qend = q["vaddr"] + max(q["memsz"], q["filesz"])
            if q["vaddr"] <= span[0] and span[1] <= qend and (span[1] - span[0]) < (qend - q["vaddr"]):
                struct.pack_into("<I", raw, p["phoff"], 0)
                notes.append(f"dropped overlapping PT_LOAD @ vaddr {p['vaddr']:#x} (len {span[1] - span[0]:#x})")
                break
    return notes


def _decoder_region(raw: bytes) -> tuple[int, int] | None:
    import struct

    phdrs = _phdrs(raw)
    if not phdrs:
        return None
    e_entry = struct.unpack_from("<Q", raw, 0x18)[0]
    loads = [p for p in phdrs if p["type"] == 1]
    image_base = min((p["vaddr"] for p in loads), default=_DEFAULT_LOAD_BASE)
    stub = min(
        (p for p in phdrs if p["flags"] & 1 and p["vaddr"] <= e_entry < p["vaddr"] + p["filesz"]),
        key=lambda p: p["filesz"],
        default=None,
    )
    if stub is None:
        return None
    code = raw[stub["offset"] : stub["offset"] + min(stub["filesz"], 0x200)]
    try:
        from triage_web.engine import Disassembler

        insns = Disassembler("x86_64").disassemble(code, stub["vaddr"], skip_junk=True)
    except Exception:  # pragma: no cover - capstone/engine unavailable
        return None

    imms: list[int] = []
    for ins in insns:
        if ins["mnemonic"] in ("mov", "add", "sub", "lea") and "," in ins["op_str"]:
            tail = ins["op_str"].split(",")[-1].strip().lstrip("$")
            try:
                imms.append(int(tail, 16) if tail.startswith("0x") else int(tail))
            except ValueError:
                continue
    big_lo, big_hi = image_base, image_base + max((p["filesz"] for p in loads), default=0x4000)
    ends = [v for v in imms if big_lo <= v <= big_hi]
    counts = [v for v in imms if 0x10 <= v <= 0x8000]
    if not ends or not counts:
        return None
    end = max(ends)
    count = max(c for c in counts if c < end - big_lo) if any(c < end - big_lo for c in counts) else max(counts)
    start_off = (end - image_base) - count + 1
    if start_off < 0 or (end - image_base) >= len(raw):
        return None
    return start_off, count


_NEUTER_SYSCALLS = {
    56: "clone",
    57: "fork",
    58: "vfork",
    101: "ptrace",
}


def _neuter_antidebug(raw: bytearray, image_base: int, text: tuple[int, int]) -> list[str]:
    off, length = text
    try:
        from triage_web.engine import Disassembler

        rows = Disassembler("x86_64").disassemble(bytes(raw[off : off + length]), image_base + off, skip_junk=True)
    except Exception:  # pragma: no cover - engine/capstone unavailable
        return []
    notes: list[str] = []
    last_imm: int | None = None
    for ins in rows:
        m, ops = ins["mnemonic"], ins["op_str"].replace(" ", "")
        if m == "mov" and ops.startswith(("rax,", "eax,")):
            tail = ops.split(",", 1)[1]
            try:
                last_imm = int(tail, 16) if tail.startswith("0x") else int(tail)
            except ValueError:
                last_imm = None
        elif m == "syscall" and last_imm in _NEUTER_SYSCALLS:
            pos = ins["address"] - image_base
            if raw[pos : pos + 2] == b"\x0f\x05":
                raw[pos : pos + 2] = b"\x31\xc0"
                notes.append(f"neutralised hand-rolled {_NEUTER_SYSCALLS[last_imm]}() syscall @ {ins['address']:#x}")
            last_imm = None
    return notes


def _discard_unless_kept(work: str, result: SmcResult) -> SmcResult:
    if result.decoded_path != work:
        try:
            os.unlink(work)
        except OSError:
            pass
    return result


def solve_smc(
    path: str, *, chain: bool = True, neuter_antidebug: bool = True, timeout: float = 30.0, dynamic: bool = False
) -> SmcResult:
    if not HAS_CAPSTONE:
        return SmcResult(False, reason="capstone not installed")

    raw = bytearray(Path(path).read_bytes())
    if raw[:4] != _ELF_MAGIC:
        return SmcResult(False, reason="not an ELF")

    log: list[str] = []
    repaired = _repair_eident(raw)
    if repaired:
        log.append("repaired mangled e_ident[4..15]")

    tmp = tmpstore.new_tempfile(prefix="triage_smc_", suffix=".elf")
    tmp.write(raw)
    tmp.close()
    work = tmp.name
    try:
        return _decode_staged(work, raw, repaired, log, chain, neuter_antidebug, timeout, dynamic)
    except BaseException:
        tmpstore.discard(work)
        raise


def _decode_staged(
    work: str,
    raw: bytearray,
    repaired: bool,
    log: list[str],
    chain: bool,
    neuter_antidebug: bool,
    timeout: float,
    dynamic: bool,
) -> SmcResult:
    ldr = BinaryLoader(work)
    try:
        bits = ldr.get_info().get("bits", 64)
        rwe = _rwe_region(ldr)
    except Exception as exc:  # pragma: no cover - repaired header still unparseable
        return _discard_unless_kept(
            work, SmcResult(False, reason=f"cannot parse after repair: {exc}", header_repaired=repaired, log=log)
        )
    finally:
        ldr.close()

    stub_region = _decoder_region(bytes(raw))
    region = stub_region or rwe
    if stub_region:
        log.append(f"entry decoder stub rewrites [0x{stub_region[0]:x}..0x{stub_region[0] + stub_region[1]:x}]")
    if region is None and not repaired:
        return _discard_unless_kept(
            work, SmcResult(False, reason="not an SMC target: no RWE segment and header looks intact", log=log)
        )
    off, length = region or (0, min(len(raw), 0x4000))

    name, tbl, score = _best_transform(bytes(raw[off : off + length]), bits)
    log.append(f"region [0x{off:x}..0x{off + length:x}] best unwrap: {name!r} (x86-valid score {score:.2f})")

    keyed = _keyed_unwrap(work, raw, bits, log) if name == "identity" else None
    if name == "identity" and keyed is None:
        res = SmcResult(
            False,
            reason="no per-byte transform made the RWE region look like code",
            transform="identity",
            region=(off, length),
            header_repaired=repaired,
            decoded_path=work if repaired else None,
            log=log,
        )
        if dynamic:
            from triage_web.autopwn import smc_dump

            dyn = smc_dump.dump_dynamic(work, region=(_DEFAULT_LOAD_BASE + off, length), timeout=timeout, chain=chain)
            dyn.log = log + dyn.log
            if dyn.ok:
                tmpstore.discard(work)
                return dyn
            log.append(f"dynamic dump fallback failed: {dyn.reason}")
        return _discard_unless_kept(work, res)

    if keyed is not None:
        name, off, length, keyed_tables, score = keyed
        for s, ktbl in enumerate(keyed_tables):
            raw[off + s : off + length : 8] = bytes(ktbl[b] for b in raw[off + s : off + length : 8])
        log.append(f"applied keyed transform {name!r} over [0x{off:x}..0x{off + length:x}]")
    else:
        raw[off : off + length] = _apply(tbl, bytes(raw[off : off + length]))

    antidebug = False
    if neuter_antidebug:
        notes = _neuter_antidebug(raw, _DEFAULT_LOAD_BASE, (off, length))
        if notes:
            antidebug = True
            log.extend(notes)

    entry_patched = False
    if stub_region and region is stub_region:
        import struct

        new_entry = _DEFAULT_LOAD_BASE + off
        if struct.unpack_from("<Q", raw, 0x18)[0] != new_entry:
            struct.pack_into("<Q", raw, 0x18, new_entry)
            entry_patched = True
            log.append(f"repointed e_entry to {new_entry:#x} (skips the spent decoder stub)")
        for note in _drop_contained_load(raw):
            entry_patched = True
            log.append(note)
    Path(work).write_bytes(raw)

    res = SmcResult(
        ok=True,
        transform=name,
        region=(off, length),
        decoded_path=work,
        header_repaired=repaired or entry_patched,
        antidebug_patched=antidebug,
        score=score,
        log=log,
    )

    flags = extract_flags(bytes(raw))
    if flags:
        res.flag = flags[0]
        log.append(f"flag string in the decoded image: {flags[0]}")
        return res

    if chain:
        res.flag = _chain(work, timeout, log)

    if not res.flag:
        res.reason = "unwrapped the SMC layer; decoded image saved. Run emulate/keygen/angr on it"
    return res


def _chain(decoded_path: str, timeout: float, log: list[str]) -> str | None:
    try:
        from triage_web.autopwn.strat_emulate import emulate_for_flag

        r = emulate_for_flag(decoded_path)
        if r.ok and r.flag:
            log.append(f"emulate on decoded image → {r.flag}")
            return r.flag
    except Exception as exc:  # pragma: no cover - backend optional / unstable
        log.append(f"emulate chain failed: {exc}")
    try:
        from triage_web.autopwn.strat_keygen import solve_keygen

        r = solve_keygen(decoded_path, timeout=timeout)
        if r.flag:
            log.append(f"keygen on decoded image → {r.flag}")
            return r.flag
    except Exception as exc:  # pragma: no cover
        log.append(f"keygen chain failed: {exc}")
    return None
