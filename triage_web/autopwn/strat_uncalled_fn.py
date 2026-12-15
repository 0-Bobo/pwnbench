from __future__ import annotations

import re
from dataclasses import dataclass, field

from triage_web.autopwn.runner import extract_flags
from triage_web.autopwn.strat_emulate import (
    _FAKE_RET,
    _HEAP_BASE,
    _HEAP_SIZE,
    _STACK_BASE,
    _STACK_SIZE,
    _EmuState,
    _iter_load_segments,
    _plt_targets,
)
from triage_web.autopwn.trace_snapshots import FLAG_PATTERN, decode_flag_candidates
from triage_web.loader import BinaryLoader

try:
    import capstone as _cs

    HAS_CAPSTONE = True
except ImportError:  # pragma: no cover - capstone is a core dependency
    HAS_CAPSTONE = False

try:
    import unicorn as _uc
    import unicorn.x86_const as _x86

    HAS_UNICORN = True
except ImportError:  # pragma: no cover - unicorn is an install-time optional dep
    HAS_UNICORN = False

_CRT_NAMES = frozenset(
    {
        "_init",
        "_fini",
        "_start",
        "_dl_relocate_static_pie",
        "_dl_start",
        "deregister_tm_clones",
        "register_tm_clones",
        "__do_global_dtors_aux",
        "frame_dummy",
        "__libc_csu_init",
        "__libc_csu_fini",
    }
)
_MAX_CANDIDATES = 24
_MAX_INSNS = 50_000
_MAX_WRITES = 8192
_FUNC_DISASM_MAX = 0x4000
_REGION_SCAN_CAP = 0x400000
_REGION_READ_MAX = 0x200000
_STACK_WINDOW = 256


@dataclass
class UncalledFnResult:
    ok: bool
    flag: str | None = None
    candidates: list[str] = field(default_factory=list)
    reason: str = ""
    uncalled: list[str] = field(default_factory=list)


def _insn_target(mnemonic: str, op_str: str) -> int | None:
    m = mnemonic.lower()
    if m != "call" and not m.startswith("j"):
        return None
    try:
        return int(op_str.split(",")[0].strip(), 16)
    except ValueError:
        return None


def _call_graph(md, code: bytes, base: int, starts: list[int]) -> dict[int, set[int]]:
    in_text = [s for s in sorted(set(starts)) if base <= s < base + len(code)]
    edges = {s: set() for s in in_text}
    for i, start in enumerate(in_text):
        end = min(in_text[i + 1] if i + 1 < len(in_text) else base + len(code), start + _FUNC_DISASM_MAX)
        pos = start
        while pos < end:
            got = list(md.disasm(code[pos - base : end - base], pos))
            if not got:
                pos += 1
                continue
            for insn in got:
                target = _insn_target(insn.mnemonic, insn.op_str)
                if target is not None and target in edges and target != start:
                    edges[start].add(target)
            pos = got[-1].address + got[-1].size
    return edges


def _reachable(edges: dict[int, set[int]], roots: set[int]) -> set[int]:
    seen = {r for r in roots if r in edges}
    queue = list(seen)
    while queue:
        for nxt in edges[queue.pop()]:
            if nxt not in seen:
                seen.add(nxt)
                queue.append(nxt)
    return seen


def _plt_ranges(ldr) -> list[tuple[int, int]]:
    elf = getattr(ldr, "_elf", None)
    out = []
    if elf is not None:
        for sec in elf.iter_sections():
            if sec.name.startswith(".plt"):
                out.append((sec["sh_addr"], sec["sh_addr"] + sec["sh_size"]))
    return out


def _uncalled_candidates(ldr, edges: dict[int, set[int]], roots: set[int]) -> list[tuple[str, int]]:
    reached = _reachable(edges, roots)
    plt_ranges = _plt_ranges(ldr)
    out = []
    for name, addr in ldr.get_functions():
        if addr in reached or addr in roots or name in _CRT_NAMES:
            continue
        if any(lo <= addr < hi for lo, hi in plt_ranges):
            continue
        out.append((name, addr))
    return out[:_MAX_CANDIDATES]


def _accepts(hit: str, flag_pattern) -> bool:
    if flag_pattern:
        return re.search(flag_pattern, hit) is not None
    return FLAG_PATTERN.search(hit) is not None


def _collect_candidates(mu, r, is64: bool, writes: list[tuple[int, int]], stdout: bytes, flag_pattern) -> list[str]:
    cells: dict[int, int] = {}
    for addr, size in writes:
        try:
            blob = bytes(mu.mem_read(addr, size))
        except _uc.UcError:
            continue
        for i, ch in enumerate(blob):
            cells.setdefault(addr + i, ch)
    blobs = [stdout, bytes(cells[k] for k in sorted(cells))]
    for lo, hi, _perm in mu.mem_regions():
        if hi - lo > _REGION_SCAN_CAP:
            continue
        try:
            blobs.append(bytes(mu.mem_read(lo, min(hi - lo + 1, _REGION_READ_MAX))))
        except _uc.UcError:
            continue
    out: list[str] = []
    for blob in blobs:
        for hit in extract_flags(blob, flag_pattern):
            if hit not in out:
                out.append(hit)
    reg_consts = (
        (("rax", r.UC_X86_REG_RAX), ("rbx", r.UC_X86_REG_RBX), ("rcx", r.UC_X86_REG_RCX))
        if is64
        else (("rax", r.UC_X86_REG_EAX), ("rbx", r.UC_X86_REG_EBX), ("rcx", r.UC_X86_REG_ECX))
    )
    regs = {name: int(mu.reg_read(const)) for name, const in reg_consts}
    sp = int(mu.reg_read(r.UC_X86_REG_RSP if is64 else r.UC_X86_REG_ESP))
    try:
        window = bytes(mu.mem_read(sp, _STACK_WINDOW))
    except _uc.UcError:
        window = b""
    for hit in decode_flag_candidates({"regs": regs, "stack_mem_hex": window.hex()}):
        if hit not in out and _accepts(hit, flag_pattern):
            out.append(hit)
    return out


def _emulate_one(ldr, info: dict, name: str, addr: int, flag_pattern) -> tuple[list[str], int, str]:
    is64 = info["bits"] == 64
    mode = _uc.UC_MODE_64 if is64 else _uc.UC_MODE_32
    mu = _uc.Uc(_uc.UC_ARCH_X86, mode)
    r = _x86
    ptr = 8 if is64 else 4

    raw = bytes(ldr._raw)
    for seg in _iter_load_segments(ldr):
        v0 = seg["vaddr"] & ~0xFFF
        v1 = (seg["vaddr"] + seg["memsz"] + 0xFFF) & ~0xFFF
        try:
            mu.mem_map(v0, max(v1 - v0, 0x1000))
        except _uc.UcError:
            pass
        mu.mem_write(seg["vaddr"], raw[seg["offset"] : seg["offset"] + seg["filesz"]])

    mu.mem_map(_STACK_BASE - _STACK_SIZE, _STACK_SIZE)
    mu.mem_map(_HEAP_BASE, _HEAP_SIZE)
    mu.mem_map(_FAKE_RET & ~0xFFF, 0x1000)
    sp = _STACK_BASE - 0x1000 - ptr
    mu.mem_write(sp, _FAKE_RET.to_bytes(ptr, "little"))
    mu.reg_write(r.UC_X86_REG_RSP if is64 else r.UC_X86_REG_ESP, sp)

    state = _EmuState(mu, r, is64, ptr, bytearray(), _plt_targets(ldr))
    mu.hook_add(_uc.UC_HOOK_CODE, state.on_code)
    mu.hook_add(_uc.UC_HOOK_MEM_UNMAPPED, state.on_unmapped)

    writes: list[tuple[int, int]] = []

    def on_write(mu, _access, address, size, _value, _user):
        if len(writes) < _MAX_WRITES:
            writes.append((address, size))

    mu.hook_add(_uc.UC_HOOK_MEM_WRITE, on_write)

    note = ""
    try:
        mu.emu_start(addr, _FAKE_RET, count=_MAX_INSNS)
    except _uc.UcError as exc:
        note = f"{name}: emulation stopped early ({exc})"
    return _collect_candidates(mu, r, is64, writes, bytes(state.stdout), flag_pattern), len(writes), note


def solve_uncalled_fn(path: str, *, flag_pattern: str | None = None) -> UncalledFnResult:
    if not HAS_CAPSTONE:
        return UncalledFnResult(False, reason="capstone not installed")
    if not HAS_UNICORN:
        return UncalledFnResult(False, reason="unicorn not installed")
    try:
        ldr = BinaryLoader(path)
    except Exception as exc:  # pragma: no cover - loader raises only on unreadable paths
        return UncalledFnResult(False, reason=f"load failed: {exc}")
    try:
        info = ldr.get_info()
        if info["format"] != "ELF" or info["arch"] not in ("x86", "x86_64"):
            return UncalledFnResult(False, reason=f"x86 ELF only, got {info['arch']} {info['format']}")
        md = _cs.Cs(_cs.CS_ARCH_X86, _cs.CS_MODE_64 if info["bits"] == 64 else _cs.CS_MODE_32)
        code, base = ldr._get_text_section()
        if not code:
            return UncalledFnResult(False, reason="no .text to disassemble")
        funcs = ldr.get_functions()
        edges = _call_graph(md, code, base, [a for _n, a in funcs])
        main_addr = next((a for n, a in funcs if n == "main"), None)
        roots = {ldr.entry_point} | ({main_addr} if main_addr is not None else set())
        uncalled = _uncalled_candidates(ldr, edges, roots)
        names = [n for n, _a in uncalled]
        if not uncalled:
            return UncalledFnResult(False, uncalled=names, reason="every function is reachable from entry/main")
        candidates: list[str] = []
        notes: list[str] = []
        first_fn: str | None = None
        for name, addr in uncalled:
            found, n_writes, note = _emulate_one(ldr, info, name, addr, flag_pattern)
            notes.append(note or f"{name}: {n_writes} memory write(s)")
            for hit in found:
                if hit not in candidates:
                    candidates.append(hit)
            if found and first_fn is None:
                first_fn = name
        if candidates:
            return UncalledFnResult(
                True,
                candidates[0],
                candidates,
                reason=f"flag decoded from emulation of uncalled {first_fn!r} among {len(uncalled)} candidate(s)",
                uncalled=names,
            )
        return UncalledFnResult(False, uncalled=names, reason="; ".join(notes))
    finally:
        ldr.close()
