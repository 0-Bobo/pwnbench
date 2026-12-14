"""Learned custom-VM generalization.

strat_vm_lift hardcodes tiny_vm's 7-opcode map (opcodes 0..6, XOR key
sweep). This module learns the interpreter from the binary instead:

1. learn the dispatch construct of the interpreter loop - a gcc-style
   relative jump table, an absolute jump table, or a compare chain
   (all capstone-visible) - and extract the handler address of each
   opcode;
2. classify each handler's effect from a bounded unicorn trace over
   synthetic register/memory states (xor / cmp / output / conditional /
   halt), never emulating the whole program;
3. match the classified handlers against the 7-op byte-stack-VM family,
   enumerate the few ambiguous assignments, and interpret the decoded
   bytecode in Python at the lifted level. This is the watchdog-safe
   answer for long interpreters: fsvm/fsvm2 time out at ~190s when the
   whole program is emulated, while a lifted interpretation runs in
   milliseconds.

Honest degradation: unknown dispatch shapes decline with a reason, and
handler sets that stay ambiguous after classification (external calls,
inconclusive traces) skip the program. The legacy tiny_vm path in
strat_vm_lift keeps running its sweep first and is untouched; this
module only backs it up when the hardcoded map fails.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from itertools import permutations
from pathlib import Path

from triage_web.autopwn.runner import extract_flags
from triage_web.autopwn.strat_vm_lift import VmLiftResult, bytecode_blobs
from triage_web.loader import BinaryLoader

SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4
SHT_NOBITS = 8

PROFILE = "learned_stack_vm_7op"

# Mirror strat_vm_lift's family caps so learned interpretations accept the
# same programs the legacy interpreter accepts.
_STACK_CAP = 64
_OUT_CAP = 32
_MAX_OPS = 4096
_MAX_OPS_EXTERNAL = 65536

_MAX_DISPATCH_OPS = 64
_MAX_HANDLER_BYTES = 0x400
_MAX_TRACE_INSNS = 256

# Legacy tiny_vm opcode values, for tests and comparisons.
LEGACY_SLOTS = {"HALT": 0x00, "PUSHC": 0x01, "XOR": 0x02, "DUP": 0x03, "OUT": 0x04, "CMP": 0x05, "JNZ": 0x06}

_OUTPUT_IMPORTS = ("puts", "printf", "putchar", "fwrite", "write", "_IO_puts")
_COND_MNEMONICS = {"je", "jne", "jg", "jl", "ja", "jb", "jge", "jle", "jae", "jbe", "js", "jns", "jz", "jnz"}

try:  # unicorn is an optional analysis dependency
    import unicorn as _unicorn

    _HAS_UNICORN = True
except ImportError:  # pragma: no cover - exercised only without unicorn
    _unicorn = None
    _HAS_UNICORN = False


# ---------------------------------------------------------------------------
# Profiles


@dataclass
class OpInfo:
    """One recovered opcode: its handler address plus classification tags."""

    addr: int
    tags: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    rows: list[str] = field(default_factory=list)
    uncertain: bool = False
    # Last unconditional jmp target in the handler slice (-1 for ret, None
    # for no terminator found).
    terminal: int | None = None


@dataclass
class VmProfile:
    """A learned interpreter: dispatch shape plus per-opcode handlers."""

    path: str
    shape: str  # jump_table_rel32 | jump_table_abs64 | compare_chain
    ops: dict[int, OpInfo]
    loop_head: int | None = None
    default_target: int | None = None
    bias: int = 0
    table_addr: int | None = None
    # Aliased dispatch tables (openECSC 2024 r4 "matrix"): several table
    # opcodes share one handler body. Recorded as handler address -> the
    # sorted opcode values that map to it, only for addresses with more
    # than one opcode.
    alias_groups: dict[int, list[int]] = field(default_factory=dict)
    uncertain: list[str] = field(default_factory=list)
    log: list[str] = field(default_factory=list)

    @property
    def opcodes(self) -> list[int]:
        return sorted(self.ops)

    @property
    def aliased(self) -> bool:
        return bool(self.alias_groups)

    @property
    def alias_map(self) -> dict[int, int]:
        """Every aliased opcode -> the canonical (smallest) opcode of its group."""
        out: dict[int, int] = {}
        for members in self.alias_groups.values():
            canon = min(members)
            for member in members:
                out[member] = canon
        return out


# ---------------------------------------------------------------------------
# Static dispatch discovery (capstone only)

_MD = None


def _md():
    global _MD
    if _MD is None:
        import capstone as cs

        _MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        _MD.detail = True
    return _MD


try:  # capstone 4/5 both expose the x86 register enum here
    from capstone.x86_const import X86_REG_RIP as _X86_REG_RIP
except ImportError:  # pragma: no cover - capstone absent (learner declines)
    _X86_REG_RIP = 41


def _mn(insn) -> str:
    """Normalize the mnemonic: capstone 5 renders ``notrack jmp`` inline."""
    return insn.mnemonic.rsplit(" ", 1)[-1]


def _exec_sections(ldr: BinaryLoader) -> list[dict]:
    out = []
    for sec in ldr.get_sections():
        fl = sec.get("flags")
        if not isinstance(fl, int) or sec.get("type") == SHT_NOBITS:
            continue
        if sec["size"] > 0 and (fl & SHF_ALLOC) and (fl & SHF_EXECINSTR):
            out.append(sec)
    return out


def _disasm_section(code: bytes, base: int, limit: int = 400_000) -> list:
    """Linear sweep that resumes one byte past undecodable data."""
    md = _md()
    insns: list = []
    off = 0
    n = len(code)
    while off < n and len(insns) < limit:
        last_end = off
        for insn in md.disasm(code[off:], base + off):
            insns.append(insn)
            last_end = (insn.address - base) + insn.size
            if len(insns) >= limit:
                break
        off = last_end + 1 if last_end == off else last_end
    return insns


def _reg_op(insn, idx: int) -> bool:
    ops = insn.operands
    return len(ops) > idx and ops[idx].type == 1  # X86_OP_REG


def _imm_op(insn, idx: int) -> int | None:
    ops = insn.operands
    if len(ops) > idx and ops[idx].type == 2:  # X86_OP_IMM
        return int(ops[idx].imm)
    return None


def _mem_op(insn, idx: int):
    ops = insn.operands
    if len(ops) > idx and ops[idx].type == 3:  # X86_OP_MEM
        return ops[idx].mem
    return None


def _rip_target(insn, mem) -> int | None:
    if mem.base == _X86_REG_RIP:
        return insn.address + insn.size + mem.disp
    return None


def _read_at(ldr: BinaryLoader, raw: bytes, vaddr: int, size: int) -> bytes | None:
    try:
        off = ldr.vaddr_to_offset(vaddr)
    except Exception:
        return None
    if off is None or off < 0 or off + size > len(raw):
        return None
    return raw[off : off + size]


def _addr_in_exec(vaddr: int, secs: list[dict]) -> bool:
    for sec in secs:
        if sec["vaddr"] <= vaddr < sec["vaddr"] + sec["size"]:
            return True
    return False


def _learn_jump_table(ldr: BinaryLoader, raw: bytes, sec: dict, max_ops: int) -> VmProfile | None:
    """gcc rel32 table: mov e32,[r+r]; cdqe; lea anchor; add; jmp reg.

    Also catches the abs64 form (jmp qword [reg*8 + disp]) via the bounds
    check + scale-8 memory operand.
    """
    secs = _exec_sections(ldr)
    code = ldr.read_vaddr(sec["vaddr"], sec["size"])
    insns = _disasm_section(code, sec["vaddr"])
    best: VmProfile | None = None
    for i, insn in enumerate(insns):
        rel32 = _mn(insn) == "jmp" and _reg_op(insn, 0)
        abs64 = False
        mem = _mem_op(insn, 0) if _mn(insn) == "jmp" else None
        if mem is not None and mem.scale == 8 and insn.operands[0].size == 8:
            abs64 = True
        if not (rel32 or abs64):
            continue
        win = insns[max(0, i - 14) : i]
        prof = (
            _abs64_profile(ldr, raw, secs, insn, mem, win, max_ops)
            if abs64
            else _rel32_profile(ldr, raw, secs, insn, win, max_ops)
        )
        if prof is not None and (best is None or len(prof.ops) > len(best.ops)):
            best = prof
            if len(prof.ops) >= _MAX_DISPATCH_OPS:
                break
    return best


def _bounds_pair(win: list) -> tuple[int, int] | None:
    """cmp reg, imm followed by an unsigned-above jump to the default."""
    for j in range(len(win) - 1):
        a, b = win[j], win[j + 1]
        if _mn(a) != "cmp" or not (_reg_op(a, 0) and _imm_op(a, 1) is not None):
            continue
        imm = _imm_op(a, 1)
        if _mn(b) == "ja" and imm is not None and 0 <= imm <= 255:
            tgt = _imm_op(b, 0)
            if tgt is not None:
                return imm, tgt
    return None


def _bias_of(win: list) -> int:
    for insn in win:
        if _mn(insn) == "sub" and _reg_op(insn, 0):
            imm = _imm_op(insn, 1)
            if imm is not None and 0 < imm <= 255:
                return imm
    return 0


def _alias_groups_of(ops: dict[int, OpInfo]) -> dict[int, list[int]]:
    """Group opcodes that share one handler address (aliased dispatch tables)."""
    by_addr: dict[int, list[int]] = {}
    for op, info in ops.items():
        by_addr.setdefault(info.addr, []).append(op)
    return {addr: sorted(members) for addr, members in by_addr.items() if len(members) > 1}


def _rel32_profile(ldr, raw, secs, jmp_insn, win, max_ops) -> VmProfile | None:
    pair = _bounds_pair(win)
    if pair is None:
        return None
    bound, default = pair
    cdqe_at = None
    for j, insn in enumerate(win):
        if _mn(insn) == "cdqe":
            cdqe_at = j
    if cdqe_at is None:
        return None
    # table lea: last rip-relative lea before cdqe; anchor lea: first after.
    table_lea = None
    for insn in win[:cdqe_at]:
        m = _mem_op(insn, 1)
        if _mn(insn) == "lea" and m is not None:
            t = _rip_target(insn, m)
            if t is not None:
                table_lea = (insn, t)
    anchor_lea = None
    for insn in win[cdqe_at + 1 :]:
        m = _mem_op(insn, 1)
        if _mn(insn) == "lea" and m is not None:
            t = _rip_target(insn, m)
            if t is not None:
                anchor_lea = (insn, t)
                break
    if table_lea is None or anchor_lea is None:
        return None
    table_addr = table_lea[1]
    anchor = anchor_lea[1]
    entries = _read_at(ldr, raw, table_addr, 4 * (bound + 1))
    if entries is None:
        return None
    bias = _bias_of(win)
    ops: dict[int, OpInfo] = {}
    for idx in range(bound + 1):
        (rel,) = struct.unpack_from("<i", entries, 4 * idx)
        handler = anchor + rel
        if not _addr_in_exec(handler, secs) or handler == default:
            continue
        ops[bias + idx] = OpInfo(addr=handler)
    if len(ops) < 4 or len(ops) > max_ops:
        return None
    return VmProfile(
        path="",
        shape="jump_table_rel32",
        ops=ops,
        default_target=default,
        bias=bias,
        table_addr=table_addr,
        alias_groups=_alias_groups_of(ops),
    )


def _abs64_profile(ldr, raw, secs, jmp_insn, mem, win, max_ops) -> VmProfile | None:
    pair = _bounds_pair(win)
    if pair is None:
        return None
    bound, default = pair
    table_addr = mem.disp if mem.base != _X86_REG_RIP else jmp_insn.address + jmp_insn.size + mem.disp
    entries = _read_at(ldr, raw, table_addr, 8 * (bound + 1))
    if entries is None:
        return None
    ops: dict[int, OpInfo] = {}
    for idx in range(bound + 1):
        (handler,) = struct.unpack_from("<Q", entries, 8 * idx)
        if not _addr_in_exec(handler, secs) or handler == default:
            continue
        ops[idx] = OpInfo(addr=handler)
    if len(ops) < 4 or len(ops) > max_ops:
        return None
    return VmProfile(
        path="",
        shape="jump_table_abs64",
        ops=ops,
        default_target=default,
        table_addr=table_addr,
        alias_groups=_alias_groups_of(ops),
    )


def _learn_compare_chain(ldr: BinaryLoader, sec: dict, max_ops: int) -> VmProfile | None:
    """Runs of ``cmp reg, imm8; je target`` (gcc -O0 sparse switches)."""
    code = ldr.read_vaddr(sec["vaddr"], sec["size"])
    insns = _disasm_section(code, sec["vaddr"])
    best: list[tuple[int, int]] | None = None
    best_default = None
    cur: list[tuple[int, int]] = []
    cur_default = None
    gap = 0

    def accept(pairs, default):
        nonlocal best, best_default
        if len(pairs) < 3:
            return
        targets = {t for _, t in pairs}
        if len(targets) < 3:
            return
        if best is None or len(pairs) > len(best):
            best, best_default = list(pairs), default

    for i, insn in enumerate(insns):
        paired = False
        if insn.mnemonic == "cmp" and _reg_op(insn, 0):
            imm = _imm_op(insn, 1)
            nxt = insns[i + 1] if i + 1 < len(insns) else None
            if imm is not None and 0 <= imm <= 255 and nxt is not None and nxt.mnemonic == "je":
                tgt = _imm_op(nxt, 0)
                if tgt is not None:
                    if cur and gap > 4:
                        cur, cur_default = [], None
                    cur.append((imm, tgt))
                    gap = 0
                    paired = True
        if not paired:
            gap += 1
            if insn.mnemonic == "jmp":
                imm = _imm_op(insn, 0)
                if imm is not None and cur and cur_default is None:
                    cur_default = imm
                accept(cur, cur_default)
            if gap > 4 and cur:
                accept(cur, cur_default)
                cur, cur_default = [], None
    accept(cur, cur_default)
    if best is None:
        return None
    secs = _exec_sections(ldr)
    ops = {op: OpInfo(addr=handler) for op, handler in best if _addr_in_exec(handler, secs)}
    if len(ops) < 3 or len(ops) > max_ops:
        return None
    return VmProfile(
        path="",
        shape="compare_chain",
        ops=ops,
        default_target=best_default,
    )


def learn_vm_profile(path: str, max_ops: int = _MAX_DISPATCH_OPS) -> VmProfile | None:
    """Learn the dispatch structure of an interpreter loop, or None."""
    try:
        raw = Path(path).read_bytes()
        ldr = BinaryLoader(path)
        try:
            secs = _exec_sections(ldr)
        finally:
            ldr.close()
    except Exception:
        return None
    if raw[:4] != b"\x7fELF" or not secs:
        return None
    ldr = BinaryLoader(path)
    try:
        for sec in secs:
            try:
                prof = _learn_jump_table(ldr, raw, sec, max_ops)
            except Exception:
                prof = None
            if prof is None:
                try:
                    prof = _learn_compare_chain(ldr, sec, max_ops)
                except Exception:
                    prof = None
            if prof is not None:
                prof.path = path
                prof.log.append(
                    f"learned dispatch: {prof.shape} with {len(prof.ops)} opcode handlers "
                    f"(bias {prof.bias:#04x}, default {prof.default_target:#x})"
                )
                if prof.alias_groups:
                    desc = "; ".join(
                        f"0x{addr:x} <- ops " + ",".join(f"0x{o:02x}" for o in members)
                        for addr, members in sorted(prof.alias_groups.items())
                    )
                    unique = len({i.addr for i in prof.ops.values()})
                    prof.log.append(f"alias groups: {desc} ({len(prof.ops)} opcodes share {unique} handler bodies)")
                _scan_handler_terminals(ldr, prof, secs)
                return prof
    finally:
        ldr.close()
    return None


def _scan_handler_terminals(ldr: BinaryLoader, prof: VmProfile, secs: list[dict]) -> None:
    """Terminal of each handler = last unconditional jmp/ret in its slice.

    gcc -O0 case bodies interleave out-of-line error tails (ending in a
    jmp to a shared exit) between the guard and the case terminal, so a
    first-jmp scan picks the wrong target; the LAST one is the case
    terminal. The loop head is then the majority terminal target.
    """
    ends: dict[int, int | None] = {}
    for op, info in prof.ops.items():
        nxt = min((i.addr for i in prof.ops.values() if i.addr > info.addr), default=None)
        size = _MAX_HANDLER_BYTES if nxt is None else min(_MAX_HANDLER_BYTES, nxt - info.addr)
        code = None
        for sec in secs:
            if sec["vaddr"] <= info.addr < sec["vaddr"] + sec["size"]:
                start = info.addr - sec["vaddr"]
                code = ldr.read_vaddr(info.addr, min(size, sec["size"] - start))
                break
        if code is None:
            ends[op] = None
            continue
        term = None
        for insn in _disasm_section(code, info.addr):
            if insn.mnemonic == "jmp":
                imm = _imm_op(insn, 0)
                term = imm if imm is not None else -1
            elif insn.mnemonic == "ret":
                term = -1
        ends[op] = term
        info.terminal = term
    counted = [t for t in ends.values() if t is not None and t >= 0]
    if not counted:
        return
    votes: dict[int, int] = {}
    for t in counted:
        votes[t] = votes.get(t, 0) + 1
    head, n = max(votes.items(), key=lambda kv: kv[1])
    if n >= 2:
        prof.loop_head = head


# ---------------------------------------------------------------------------
# Handler classification (bounded unicorn traces)


def _import_map(ldr: BinaryLoader) -> tuple[dict[int, str], list[tuple[int, int]]]:
    """PLT slot addresses -> imported symbol name, plus PLT section ranges."""
    name_at: dict[int, str] = {}
    ranges: list[tuple[int, int]] = []
    try:
        for name, addr in ldr._elf_plt_addresses().items():
            name_at[addr] = name
        for sec in ldr.get_sections():
            if sec.get("name") in (".plt", ".plt.sec", ".plt.got") and sec["size"] > 0:
                ranges.append((sec["vaddr"], sec["vaddr"] + sec["size"]))
    except Exception:
        return name_at, ranges  # best-effort recon; keep whatever was recovered
    return name_at, ranges


# ---------------------------------------------------------------------------
# Modeled libc++/libc ABI for the trace sandbox
#
# Handlers built on the C++ runtime (openECSC 2024 r1 fsvm/fsvm2: a
# file-register VM on std::string registers) used to collapse the whole
# classification: every handler calls a libstdc++ import, the sandbox
# cannot follow it into the shared library, and the profile refuses.
# Instead, imports with well-defined semantics are intercepted at their
# PLT targets and implemented on the synthetic state, so handlers
# classify by what they do (string building, stream input/output, file
# and process effects) instead of by the fact that they call imports.
# Only what can be modeled honestly is modeled; anything else stays an
# honest external mark (see _trace_handler).


class _ModelExit(Exception):
    """Raised by terminal models (exit, abort-like) to end the trace."""


class _LibcAbi:
    """Synthetic libc++/libc state for one bounded handler trace.

    Implements the libstdc++ short-string-optimized basic_string layout:
    data pointer at this+0, length at this+8, inline SSO buffer at
    this+16; once a value outgrows the inline buffer it moves to a
    bump-allocated buffer on a zeroed synthetic heap. iostream and stdio
    output is captured as row strings, system()/remove()/mkdir() are
    recorded as rows, stream objects keep a neutral success state, and
    operator new/malloc hand out zeroed heap blocks. Best effort by
    design: a model call that hits an unmapped or nonsensical operand
    stays neutral instead of killing the trace.
    """

    HEAP = 0x50000000
    HEAP_SIZE = 0x40000
    SSO_BUF = 16  # inline buffer offset within the string object
    ROW_CAP = 8
    ROW_LEN = 64

    def __init__(self, mu):
        self.mu = mu
        self.heap = self.HEAP + 0x100
        self.rows: list[str] = []
        self.kinds: set[str] = set()

    # -- guest memory helpers ------------------------------------------------

    def rd(self, addr: int, n: int) -> bytes:
        return bytes(self.mu.mem_read(addr, n))

    def wr(self, addr: int, data: bytes) -> None:
        self.mu.mem_write(addr, bytes(data))

    def cstr(self, addr: int, cap: int = 256) -> bytes:
        if addr == 0:
            return b""
        out = b""
        while len(out) < cap:
            chunk = self.rd(addr + len(out), 64)
            if b"\x00" in chunk:
                return out + chunk[: chunk.index(b"\x00")]
            out += chunk
        return out

    def alloc(self, n: int) -> int:
        if n <= 0 or n > self.HEAP_SIZE:
            return 0
        addr = self.heap
        self.heap += (n + 15) & ~15
        if self.heap > self.HEAP + self.HEAP_SIZE:
            return 0
        return addr  # the heap region is mapped zeroed; blocks read as zeros

    # -- std::string (libstdc++ SSO layout) ----------------------------------

    def _s_ptr(self, this: int) -> int:
        return int.from_bytes(self.rd(this, 8), "little")

    def _s_size(self, this: int) -> int:
        return int.from_bytes(self.rd(this + 8, 8), "little")

    def _s_bytes(self, this: int) -> bytes:
        n = self._s_size(this)
        if n == 0 or n > 0x1000:
            return b""
        return self.rd(self._s_ptr(this), n)

    def _s_set(self, this: int, data: bytes) -> None:
        if len(data) < 16:
            self.wr(this, struct.pack("<Q", this + self.SSO_BUF))
            self.wr(this + 8, struct.pack("<Q", len(data)))
            self.wr(this + self.SSO_BUF, data + b"\x00" * (self.SSO_BUF - len(data)))
        else:
            buf = self.alloc(len(data) + 1)
            self.wr(buf, data + b"\x00")
            self.wr(this, struct.pack("<Q", buf))
            self.wr(this + 8, struct.pack("<Q", len(data)))

    def _s_append(self, this: int, tail: bytes) -> None:
        if tail:
            self._s_set(this, self._s_bytes(this) + tail)

    def _operand(self, name: str, a: list[int]) -> bytes:
        """The char* / const string& / char operand of an append- or assign-style call."""
        if "PKc" in name:
            return self.cstr(a[1])
        if name.endswith("c"):  # pLEc / 6appendEc / aSEc: a plain char operand
            return bytes([a[1] & 0xFF])
        return self._s_bytes(a[1])

    # -- row capture ----------------------------------------------------------

    def _row(self, data: bytes) -> None:
        text = bytes(data).decode("latin1", "replace").strip("\x00")
        if not text:
            return
        if len(text) > self.ROW_LEN:
            text = text[: self.ROW_LEN] + "..."
        if text not in self.rows and len(self.rows) < self.ROW_CAP:
            self.rows.append(text)

    # -- model dispatch -------------------------------------------------------

    def apply(self, kind: str, name: str, a: list[int]) -> int:
        self.kinds.add(kind)
        try:
            return self._apply(kind, name, a)
        except _ModelExit:
            raise
        except Exception:
            return 0  # best-effort: a faulting model call stays neutral

    def _apply(self, kind: str, name: str, a: list[int]) -> int:
        if kind == "str_ctor":
            if "PKc" in name:
                data = self.cstr(a[1])
            elif "RKS" in name:
                data = self._s_bytes(a[1])
            else:
                data = b""
            self._s_set(a[0], data)
            return a[0]
        if kind == "str_dtor":
            return 0
        if kind == "str_size":
            return self._s_size(a[0])
        if kind == "str_cstr":
            return self._s_ptr(a[0])
        if kind == "str_append":
            self._s_append(a[0], self._operand(name, a))
            return a[0]
        if kind == "str_assign":
            self._s_set(a[0], self._operand(name, a))
            return a[0]
        if kind == "str_push":
            self._s_append(a[0], bytes([a[1] & 0xFF]))
            return a[0]
        if kind == "str_pop":
            self._s_set(a[0], self._s_bytes(a[0])[:-1])
            return a[0]
        if kind == "str_erase":
            data = self._s_bytes(a[0])
            pos = min(a[1], len(data))
            return_len = min(a[2], len(data) - pos)
            self._s_set(a[0], data[:pos] + data[pos + return_len :])
            return a[0]
        if kind == "str_at":
            return self._s_ptr(a[0]) + a[1]
        if kind == "str_substr":  # sret: hidden return pointer in arg0
            data = self._s_bytes(a[1])
            pos = min(a[2], len(data))
            self._s_set(a[0], data[pos : pos + min(a[3], len(data) - pos)])
            return a[0]
        if kind == "str_compare":
            return 0
        if kind == "in_string":
            self._s_set(a[1], b"0")  # deterministic synthetic input token
            return a[0]
        if kind == "in_num":
            self.wr(a[1], struct.pack("<Q", 0))
            return a[0]
        if kind in ("in_get", "in_getline"):
            self.wr(a[1], b"\x00")
            return a[0]
        if kind == "tellg":
            return 0
        if kind in ("seekg", "stream_self", "ios_state", "fstream_open"):
            return a[0]
        if kind == "fstream_ctor":
            return a[0]
        if kind == "stream_dtor":
            return 0
        if kind == "out_cstr":
            self._row(self.cstr(a[1]))
            return a[0]
        if kind == "out_string":
            self._row(self._s_bytes(a[1]))
            return a[0]
        if kind == "out_char":
            self._row(bytes([a[1] & 0xFF]))
            return a[0]
        if kind == "out_num":
            value = a[1] & 0xFFFFFFFFFFFFFFFF
            if name[-1:] in ("i", "l", "x") and value >= 1 << 63:  # signed overloads
                value -= 1 << 64
            self._row(str(value).encode())
            return a[0]
        if kind == "out_manip":  # ostream << endl/flush applied as a manipulator
            self._row(b"\n")
            return a[0]
        if kind == "libc_out":
            if name == "putchar":
                self._row(bytes([a[0] & 0xFF]))
                return a[0] & 0xFF
            if name in ("fwrite", "write"):
                self._row(self.rd(a[1], min(a[2], 4 * self.ROW_LEN)))
                return a[2]
            self._row(self.cstr(a[0]))  # puts/printf/fputs/_IO_puts
            return 1
        if kind == "system":
            self._row(b"system(" + self.cstr(a[0]) + b")")
            return 0
        if kind == "remove":
            self._row(b"remove(" + self.cstr(a[0]) + b")")
            return 0
        if kind == "mkdir":
            self._row(b"mkdir(" + self.cstr(a[0]) + b")")
            return 0
        if kind == "memcmp":
            x = self.rd(a[0], min(a[2], 256))
            y = self.rd(a[1], min(a[2], 256))
            return 0 if x == y else 1
        if kind == "alloc":
            return self.alloc(a[0])
        if kind == "dealloc":
            return 0
        if kind in ("memcpy", "memmove"):
            n = min(a[2], 4096)
            self.wr(a[0], self.rd(a[1], n))
            return a[0]
        if kind == "memset":
            self.wr(a[0], bytes([a[1] & 0xFF]) * min(a[2], 4096))
            return a[0]
        if kind == "strlen":
            return len(self.cstr(a[0]))
        if kind in ("exit", "stop"):  # exit()/abort-like: the handler ends here
            raise _ModelExit
        return 0  # neutral shims (allocator ctors, ios init, cxa_atexit, ...)


_RE_CTOR = re.compile(r"C[12]E")
_RE_DTOR = re.compile(r"D[012]E")


def _model_kind(name: str) -> str | None:
    """Map an imported symbol to its modeled sandbox semantics, or None.

    Matches on mangled-name fragments so the libstdc++ CXX11 ABI, the
    legacy ABI, and libc++ spellings all resolve; ``B5cxx11`` ABI tags
    are stripped first.
    """
    n = name.replace("B5cxx11", "")
    has_string = "basic_string" in n or n.startswith("_ZNSs")
    # Free operators that take both a stream and a string.
    if has_string and ("basic_istream" in n or n.startswith("_ZStrs")):
        return "in_string"
    if has_string and ("basic_ostream" in n or n.startswith("_ZNSo")) and ("ls" in n or "3put" in n):
        return "out_string"
    if "basic_ifstream" in n or "basic_ofstream" in n or "basic_fstream" in n:
        if _RE_CTOR.search(n):
            return "fstream_ctor"
        if _RE_DTOR.search(n):
            return "stream_dtor"
        return "fstream_open"
    if "basic_istream" in n or n.startswith("_ZNSi"):  # std::istream members
        if "3getE" in n or "5getlineE" in n:
            return "in_get"
        if "rsER" in n:  # operator>>(int&/long&/long long&...)
            return "in_num"
        if "5seekgE" in n:
            return "seekg"
        if "5tellgE" in n:
            return "tellg"
        return "stream_self"
    if "basic_ostream" in n or n.startswith("_ZNSo"):  # std::ostream members
        if "3putEc" in n:
            return "out_char"
        if "lsEPF" in n:
            return "out_manip"
        if "lsE" in n:  # operator<<(int/long/long long/unsigned...)
            return "out_num"
        if "5flushE" in n:
            return "stream_self"
        if n.endswith("PKc"):
            return "out_cstr"
        if n.endswith("_c"):
            return "out_char"
        return "stream_self"
    if "basic_ios" in n:  # fail/eof/good: model the good state
        return "ios_state"
    if has_string:
        if "5c_strEv" in n or "4dataEv" in n:
            return "str_cstr"
        if "4sizeEv" in n or "6lengthEv" in n:
            return "str_size"
        if "8pop_backEv" in n:
            return "str_pop"
        if "9push_backE" in n:
            return "str_push"
        if "5eraseE" in n:
            return "str_erase"
        if "6substrE" in n:
            return "str_substr"
        if "7compareE" in n:
            return "str_compare"
        if "6appendE" in n or "6insertE" in n or "pLE" in n:
            return "str_append"
        if "6assignE" in n or "7replaceE" in n or "aSE" in n:
            return "str_assign"
        if "ixE" in n or "4frontEv" in n or "4backEv" in n or "5beginEv" in n or "4endEv" in n:
            return "str_at"
        if _RE_CTOR.search(n):
            return "str_ctor"
        if _RE_DTOR.search(n):
            return "str_dtor"
        return None
    if n == "system":
        return "system"
    if n in ("remove", "unlink"):
        return "remove"
    if n == "mkdir":
        return "mkdir"
    if n in ("memcmp", "bcmp"):
        return "memcmp"
    if n in ("malloc", "calloc", "_Znwm", "_Znam", "_Znwj"):
        return "alloc"
    if n in ("free", "_ZdlPv", "_ZdaPv", "_ZdlPvm", "_ZdaPvm"):
        return "dealloc"
    if n in ("memcpy", "memmove", "memset", "strlen"):
        return n
    if n in ("puts", "printf", "putchar", "fwrite", "write", "fputs", "_IO_puts"):
        return "libc_out"
    if n in ("exit", "_exit"):
        return "exit"
    if n in ("__stack_chk_fail", "_Unwind_Resume", "_ZSt9terminatev", "abort"):
        return "stop"
    if (
        n == "__cxa_atexit"
        or n.startswith("_ZNSa")
        or n
        in (
            "_ZNSt8ios_base4InitC1Ev",
            "_ZNSt8ios_base4InitD1Ev",
        )
    ):
        # allocator objects, ios_base::Init, atexit: neutral success, no effect
        return "shim"
    return None  # unmodeled import: stays an honest external mark


def _kind_tag(kind: str) -> str | None:
    """The handler label a modeled call kind contributes, if any."""
    if kind.startswith("out_") or kind == "libc_out":
        return "output"
    if kind.startswith("in_"):
        return "input"
    if kind.startswith("str_"):
        return "string"
    if kind in ("fstream_ctor", "fstream_open", "remove", "mkdir"):
        return "file"
    if kind == "system":
        return "system"
    return None


def classify_handlers(profile: VmProfile, max_insns: int = _MAX_TRACE_INSNS) -> VmProfile:
    """Trace each handler on synthetic state; tag effects; flag uncertainty.

    Synthetic state: image segments mapped at their vaddrs, a zeroed stack,
    a zeroed scratch page, and every general register pointed into the
    scratch so state-pointer dereferences stay mapped. Handlers are traced
    for at most max_insns instructions; the program itself is never
    emulated.

    Imported libc++/libc routines with modeled semantics (see _LibcAbi)
    are intercepted in the sandbox, so handlers keep tracing to their
    terminal and pick up string/output/input/file/system labels. Aliased
    dispatch tables share one trace per distinct handler body.
    """
    if not _HAS_UNICORN:
        profile.uncertain.append("unicorn unavailable: handler effects were not classified")
        for info in profile.ops.values():
            info.uncertain = True
        return profile
    try:
        ldr = BinaryLoader(profile.path)
        try:
            name_at, plt_ranges = _import_map(ldr)
            segs = []
            for seg in ldr.get_segments():
                if seg["filesz"] <= 0:
                    continue
                data = ldr.read_vaddr(seg["vaddr"], seg["filesz"])
                if data:
                    segs.append((seg["vaddr"], data, seg.get("flags", "RWX")))
        finally:
            ldr.close()
    except Exception as exc:
        profile.uncertain.append(f"image mapping failed: {exc}")
        for info in profile.ops.values():
            info.uncertain = True
        return profile
    modeled = {}
    for addr, name in name_at.items():
        kind = _model_kind(name)
        if kind is not None:
            modeled[addr] = (name, kind)
    by_addr: dict[int, list[OpInfo]] = {}
    for _op, info in sorted(profile.ops.items()):
        by_addr.setdefault(info.addr, []).append(info)
    for _addr, members in sorted(by_addr.items()):
        rep = members[0]
        _trace_handler(profile, rep, segs, name_at, plt_ranges, max_insns, modeled)
        for other in members[1:]:
            other.tags = list(rep.tags)
            other.notes = list(rep.notes)
            other.rows = list(rep.rows)
            other.uncertain = rep.uncertain
    return profile


def _trace_handler(profile, info, segs, name_at, plt_ranges, max_insns, modeled) -> None:
    from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_HOOK_MEM_UNMAPPED, UC_MODE_64, Uc
    from unicorn.x86_const import (
        UC_X86_REG_R8,
        UC_X86_REG_R9,
        UC_X86_REG_R10,
        UC_X86_REG_R11,
        UC_X86_REG_R12,
        UC_X86_REG_R13,
        UC_X86_REG_R14,
        UC_X86_REG_R15,
        UC_X86_REG_RAX,
        UC_X86_REG_RBP,
        UC_X86_REG_RBX,
        UC_X86_REG_RCX,
        UC_X86_REG_RDI,
        UC_X86_REG_RDX,
        UC_X86_REG_RIP,
        UC_X86_REG_RSI,
        UC_X86_REG_RSP,
    )

    STACK = 0x7F000000
    STACK_SIZE = 0x20000
    RBP = 0x7F008000
    RSP = 0x7F01E000
    SCRATCH = 0x30000000
    SCRATCH_SIZE = 0x10000
    SENTINEL = 0x9F000000
    PAGE = 0x1000
    ARG_REGS = (
        UC_X86_REG_RDI,
        UC_X86_REG_RSI,
        UC_X86_REG_RDX,
        UC_X86_REG_RCX,
        UC_X86_REG_R8,
        UC_X86_REG_R9,
    )

    regs = [
        UC_X86_REG_RAX,
        UC_X86_REG_RCX,
        UC_X86_REG_RDX,
        UC_X86_REG_RBX,
        UC_X86_REG_RSI,
        UC_X86_REG_RDI,
        UC_X86_REG_R8,
        UC_X86_REG_R9,
        UC_X86_REG_R10,
        UC_X86_REG_R11,
        UC_X86_REG_R12,
        UC_X86_REG_R13,
        UC_X86_REG_R14,
        UC_X86_REG_R15,
    ]

    def page_down(a):
        return a - (a % PAGE)

    def page_up(a):
        return page_down(a + PAGE - 1)

    md = _md()

    def _stack_fill(fill: str) -> bytes:
        words = []
        for off in range(0, STACK_SIZE, 8):
            a = STACK + off
            below = RBP - a
            if below > 0:  # interpreter state slots (sp/pc/bases/lengths)
                k = below // 8
                if fill == "ptrs":
                    words.append(SCRATCH + (off % 0x1000))
                elif fill == "alt_ps":
                    words.append(SCRATCH + (off % 0x1000) if k % 2 == 0 else k & 0xFF)
                elif fill == "alt_sp":
                    words.append(k & 0xFF if k % 2 == 0 else SCRATCH + (off % 0x1000))
                elif fill == "step":
                    words.append(k & 0xFF)
                elif fill == "step4":
                    words.append((k * 4) & 0xFF)
                else:
                    words.append(0)
            elif a < RBP + 0x100:  # saved rbp / incoming args above the frame
                words.append(SCRATCH + (off % 0x1000))
            else:
                words.append(0)
        return b"".join(struct.pack("<Q", w) for w in words)

    fills = ("zeros", "ptrs", "step", "step4", "alt_ps", "alt_sp")
    runs = []
    for fill in fills:
        reached_loop = False
        hit_ret = False
        unmapped_at = None
        called: list[str] = []
        count = 0
        mnems: list[str] = []
        uc = Uc(UC_ARCH_X86, UC_MODE_64)
        model = _LibcAbi(uc)
        try:
            # Map the merged union of page ranges first, then write every
            # segment's content: segment file ranges nest inside each other
            # (ELF headers, etc.), so every segment's pages must exist before
            # any write, or the big containing segment faults on its tail.
            ranges = sorted((page_down(va), page_up(va + len(data))) for va, data, _flags in segs)
            merged: list[list[int]] = []
            for base, end in ranges:
                if merged and base <= merged[-1][1]:
                    merged[-1][1] = max(merged[-1][1], end)
                else:
                    merged.append([base, end])
            for base, end in merged:
                uc.mem_map(base, end - base, 0b111)
            for va, data, _flags in segs:
                uc.mem_write(va, data)
            uc.mem_map(STACK, STACK_SIZE, 0b011)
            uc.mem_map(SCRATCH, SCRATCH_SIZE, 0b011)
            uc.mem_map(_LibcAbi.HEAP, _LibcAbi.HEAP_SIZE, 0b011)
            uc.mem_map(SENTINEL, PAGE, 0b101)
            uc.mem_write(SENTINEL, b"\xeb\xfe" * (PAGE // 2))
            uc.mem_write(STACK, _stack_fill(fill))

            def _code(uc2, address, size, _ud, _mnems=mnems, _called=called, _model=model):
                nonlocal count, reached_loop, hit_ret
                count += 1
                entry = modeled.get(address)  # arrival at a modeled PLT slot
                if entry is not None:
                    # Intercepted import: run its model on the synthetic
                    # state and return to the caller. The call has already
                    # pushed the return address at this point, so [rsp] is
                    # the address to resume at (the strat_emulate pattern).
                    name, kind = entry
                    _called.append(name)
                    args = [uc2.reg_read(r) for r in ARG_REGS]
                    try:
                        ret = _model.apply(kind, name, args)
                    except _ModelExit:
                        uc2.emu_stop()
                        return
                    sp = uc2.reg_read(UC_X86_REG_RSP)
                    retaddr = int.from_bytes(uc2.mem_read(sp, 8), "little")
                    uc2.reg_write(UC_X86_REG_RSP, sp + 8)
                    uc2.reg_write(UC_X86_REG_RAX, ret & 0xFFFFFFFFFFFFFFFF)
                    uc2.reg_write(UC_X86_REG_RIP, retaddr)
                    return
                if profile.loop_head is not None and address == profile.loop_head:
                    reached_loop = True
                    uc2.emu_stop()
                    return
                if SENTINEL <= address < SENTINEL + PAGE:
                    hit_ret = True
                    uc2.emu_stop()
                    return
                try:
                    code = uc2.mem_read(address, size)
                    insn = next(md.disasm(bytes(code), address), None)
                except Exception:
                    insn = None
                if insn is None:
                    if count > max_insns:
                        uc2.emu_stop()
                    return
                _mnems.append(_mn(insn))
                if _mn(insn) == "call":
                    imm = _imm_op(insn, 0)
                    if imm is not None:
                        name = name_at.get(imm)
                        if name is None and any(s <= imm < e for s, e in plt_ranges):
                            name = f"plt_{imm:x}"
                        if name is not None:
                            _called.append(name)
                if count >= max_insns:
                    uc2.emu_stop()

            def _unmapped(uc2, _access, _address, _size, _value, _ud):
                nonlocal unmapped_at
                unmapped_at = uc2.reg_read(UC_X86_REG_RIP)
                uc2.emu_stop()
                return False

            uc.hook_add(UC_HOOK_CODE, _code)
            uc.hook_add(UC_HOOK_MEM_UNMAPPED, _unmapped)
            for i, r in enumerate(regs):
                uc.reg_write(r, SCRATCH + 0x100 + i * 0x40)
            uc.reg_write(UC_X86_REG_RBP, RBP)
            uc.reg_write(UC_X86_REG_RSP, RSP)
            uc.emu_start(info.addr, 0, 0, 0)
        except Exception:
            pass  # synthetic-state faults are expected; keep whatever ran
        runs.append((reached_loop, hit_ret, unmapped_at, called, count, mnems, model))

    clean = [r for r in runs if r[0]]  # runs that reached the interpreter loop
    observed = clean or runs
    reached_loop = any(r[0] for r in runs)
    hit_ret = any(r[1] for r in runs)
    called = sorted({n for r in observed for n in r[3]})
    count = max(r[4] for r in runs)
    mnems = [m for r in observed for m in r[5]]
    model_names = {name for name, _kind in modeled.values()}
    kinds = sorted({k for r in observed for k in r[6].kinds})
    rows: list[str] = []
    for r in observed:
        for text in r[6].rows:
            if text not in rows:
                rows.append(text)
        if len(rows) >= _LibcAbi.ROW_CAP:
            break
    if reached_loop:
        info.tags.append("loop")
    elif hit_ret:
        info.tags.append("halt")
    for name in called:
        if name in model_names:
            continue  # modeled semantics; labeled via kinds below
        is_output = name in _OUTPUT_IMPORTS
        if is_output:
            info.tags.append("output")
        else:
            info.tags.append("external")
    for kind in kinds:
        tag = _kind_tag(kind)
        if tag is not None:
            info.tags.append(tag)
    if not reached_loop and not hit_ret:
        for r in runs:
            if r[2] is not None:
                info.notes.append(f"trace stopped on unmapped access at 0x{r[2]:x}")
                break
        if count >= max_insns and not info.notes:
            info.notes.append(f"trace hit the {max_insns}-instruction cap")
        info.tags.append("halt")
    seen = set(mnems)
    if "xor" in seen:
        info.tags.append("alu:xor")
    if seen & {"add", "sub"}:
        info.tags.append("alu:add")
    if seen & {"rol", "ror", "shl", "shr"}:
        info.tags.append("alu:rol")
    if "cmp" in seen and seen & {"sete", "setz", "setne", "setg", "setl"}:
        info.tags.append("alu:cmp")
    if seen & _COND_MNEMONICS:
        info.tags.append("cond")
    if "call" in seen:
        info.tags.append("call")
    if seen & {"inc", "dec"}:
        info.tags.append("counter")
    info.rows = rows
    if "external" in info.tags:
        # Unmodeled imports only: modeled effects are the classification.
        info.uncertain = True
        info.notes.append("handler calls unmodeled imported routines; synthetic-state semantics not trustworthy")
    info.tags = sorted(set(info.tags))


# ---------------------------------------------------------------------------
# Family matching

# Aliased tables leave the push/dup/out/jnz roles unpinned, so the
# enumeration space grows well past the strict pin's 96-candidate cap;
# the interpretation sweep stays the decider and this bound keeps the
# extra sweep cost (~linear in candidates) acceptable.
_RELAXED_LIMIT = 256


def family_candidates(profile: VmProfile, limit: int = 96) -> tuple[list[dict[str, int]], str]:
    """Match classified handlers against the 7-op byte-stack-VM family.

    Tag-unique roles (xor, cmp) are pinned; the remaining handlers are
    permuted over the halt/push/dup/out/jnz roles and the interpretation
    sweep decides by actually producing a flag. Returns candidate slot
    maps (slot name -> opcode value) and, when empty, the honest reason
    the interpreter does not fit the family.

    Aliased dispatch tables (several opcodes sharing one handler body)
    break tag uniqueness, so aliased profiles fall back to the relaxed
    pin instead of the strict refusals below.
    """
    ops = profile.ops
    if profile.loop_head is None:
        return [], "no interpreter loop head identified; handler terminals inconclusive"
    clean = {o: i for o, i in ops.items() if not i.uncertain}
    uncertain_n = len(ops) - len(clean)
    if uncertain_n * 2 >= len(ops) and len(ops) > 4:
        return [], (
            f"handler classification collapsed: {uncertain_n}/{len(ops)} handlers "
            "call imported routines or leave the synthetic state; handler "
            "semantics not trustworthy"
        )
    xor_ops = [o for o, i in clean.items() if "alu:xor" in i.tags]
    cmp_ops = [o for o, i in clean.items() if "alu:cmp" in i.tags]
    others = [o for o in clean if o not in xor_ops + cmp_ops]
    if len(xor_ops) != 1 or len(cmp_ops) != 1 or len(others) < 5:
        if profile.aliased:
            return _family_candidates_relaxed(profile, clean, max(limit, _RELAXED_LIMIT))
        if len(xor_ops) != 1:
            return [], f"expected exactly one xor-class handler, found {len(xor_ops)} ({len(ops)} classified opcodes)"
        if len(cmp_ops) != 1:
            return [], f"expected exactly one cmp-class handler, found {len(cmp_ops)} ({len(ops)} classified opcodes)"
        return [], f"expected at least five remaining handlers for halt/push/dup/out/jnz roles, found {len(others)}"
    out: list[dict[str, int]] = []
    # HALT candidates: handlers whose trace never reached the interpreter
    # loop (they jump to the exit path instead), shortest bodies first.
    halt_order = (
        sorted(
            (o for o in others if "halt" in clean[o].tags),
            key=lambda o: ("loop" in clean[o].tags, len(clean[o].notes)),
        )
        or others
    )
    for h in halt_order:
        rest = [o for o in others if o != h]
        for j in rest:
            body = [o for o in rest if o != j]
            for push, dup, out_op in permutations(body, 3):
                out.append(
                    {
                        "HALT": h,
                        "XOR": xor_ops[0],
                        "CMP": cmp_ops[0],
                        "JNZ": j,
                        "PUSHC": push,
                        "DUP": dup,
                        "OUT": out_op,
                    }
                )
                if len(out) >= limit:
                    return out, ""
    return out, ""


def _family_candidates_relaxed(
    profile: VmProfile, clean: dict[int, OpInfo], limit: int
) -> tuple[list[dict[str, int]], str]:
    """Alias-tolerant family candidates.

    An aliased table legitimately maps several opcodes to one handler
    body, so handler classes are no longer tag-unique: relax the pin to
    "at least one xor-classified handler", let any clean opcode fill the
    remaining roles (alias siblings included), and keep the real sanity -
    the interpretation sweep only accepts a candidate whose op-map
    actually interprets the program bytes to a flag-shaped output.
    """
    loop = profile.loop_head
    by_addr: dict[int, list[int]] = {}
    for o in sorted(clean):
        by_addr.setdefault(clean[o].addr, []).append(o)
    xor_bodies = [a for a, members in by_addr.items() if "alu:xor" in clean[members[0]].tags]
    if not xor_bodies:
        return [], (
            f"aliased dispatch table has no xor-classified handler body "
            f"({len(clean)} opcodes over {len(by_addr)} bodies); family attempt refused"
        )

    def reached_loop(op: int) -> bool:
        return loop is not None and clean[op].terminal == loop

    def hinted(prefer: list[int]) -> list[int]:
        rest = [o for o in sorted(clean) if o not in set(prefer)]
        return prefer + rest

    cond = [o for o in sorted(clean) if "cond" in clean[o].tags]
    xor_pool = [o for a in sorted(xor_bodies) for o in by_addr[a]]
    pools: dict[str, list[int]] = {
        # JNZ: handlers whose trace jumped back into the interpreter loop.
        "JNZ": hinted([o for o in cond if reached_loop(o)] + [o for o in cond if not reached_loop(o)]),
        # OUT: handlers that emit bytes (modeled output calls).
        "OUT": hinted([o for o in sorted(clean) if "output" in clean[o].tags or "call" in clean[o].tags]),
        # HALT: handlers that never jumped back into the loop.
        "HALT": hinted([o for o in sorted(clean) if not reached_loop(o)]),
        "CMP": hinted([o for o in sorted(clean) if "alu:cmp" in clean[o].tags]),
        "PUSHC": sorted(clean),
        "DUP": sorted(clean),
    }
    profile.log.append(
        f"relaxed family pin: {len(xor_bodies)} xor-classified handler body(ies) "
        f"({len(clean)} opcodes over {len(by_addr)} bodies, "
        f"{sum(len(m) - 1 for m in by_addr.values())} aliased opcode(s)); "
        "the interpretation sweep decides"
    )
    roles = ("HALT", "CMP", "JNZ", "PUSHC", "DUP", "OUT")
    order = ("HALT", "XOR", "CMP", "JNZ", "PUSHC", "DUP", "OUT")
    out: list[dict[str, int]] = []
    seen: set[tuple[int, ...]] = set()

    def fill(chosen: dict[str, int], used: set[int], depth: int) -> None:
        if len(out) >= limit:
            return
        if depth == len(roles):
            key = tuple(chosen[r] for r in order)
            if key not in seen:
                seen.add(key)
                out.append(dict(chosen))
            return
        role = roles[depth]
        for op in pools[role]:
            if op in used:
                continue
            chosen[role] = op
            used.add(op)
            fill(chosen, used, depth + 1)
            used.discard(op)
            del chosen[role]
            if len(out) >= limit:
                return

    for x in xor_pool:
        fill({"XOR": x}, {x}, 0)
        if len(out) >= limit:
            break
    return out, ""


# ---------------------------------------------------------------------------
# Python-level interpretation (the lifted program)


def interpret_mapped(prog: bytes, slots: dict[str, int], max_ops: int = _MAX_OPS) -> tuple[bool, bytes, int]:
    """Interpret a decoded program on the family op-map.

    Semantics mirror strat_vm_lift._interpret exactly, with the opcode
    values taken from ``slots`` instead of the hardcoded map.
    """
    st = bytearray(_STACK_CAP)
    sp = 0
    out = bytearray()
    pc = 0
    n = len(prog)
    ops = 0
    halt, push = slots["HALT"], slots["PUSHC"]
    xor, dup = slots["XOR"], slots["DUP"]
    out_op, cmp_op, jnz = slots["OUT"], slots["CMP"], slots["JNZ"]
    while pc < n:
        ops += 1
        if ops > max_ops:
            return False, bytes(out), ops
        op = prog[pc]
        pc += 1
        if op == halt:
            return True, bytes(out), ops
        if op == push:
            if sp >= _STACK_CAP or pc >= n:
                return False, bytes(out), ops
            st[sp] = prog[pc]
            sp += 1
            pc += 1
        elif op == xor:
            if sp < 2:
                return False, bytes(out), ops
            st[sp - 2] ^= st[sp - 1]
            sp -= 1
        elif op == dup:
            if sp == 0 or sp >= _STACK_CAP:
                return False, bytes(out), ops
            st[sp] = st[sp - 1]
            sp += 1
        elif op == out_op:
            if sp == 0 or len(out) >= _OUT_CAP:
                return False, bytes(out), ops
            sp -= 1
            out.append(st[sp])
        elif op == cmp_op:
            if sp < 2:
                return False, bytes(out), ops
            st[sp - 2] = 1 if st[sp - 2] == st[sp - 1] else 0
            sp -= 1
        elif op == jnz:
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
        else:
            return False, bytes(out), ops
    return False, bytes(out), ops


def _interpret_sweep(
    prog_source: bytes,
    candidates: list[dict[str, int]],
    learned_ops: set[int],
    flag_pattern: str | None,
    max_ops: int,
    starts: range | None = None,
) -> tuple[dict[str, int], int, int, int, str] | None:
    """Sweep XOR keys (and optional start offsets) x candidate maps."""
    if starts is None:
        starts = range(1)
    for start in starts:
        for k in range(256):
            if (prog_source[start] ^ k) not in learned_ops:
                continue
            prog = bytes(b ^ k for b in prog_source[start:])
            for slots in candidates:
                clean, out, ops = interpret_mapped(prog, slots, max_ops=max_ops)
                if not clean:
                    continue
                flags = extract_flags(out, extra_pattern=flag_pattern)
                if flags:
                    return slots, k, start, ops, flags[0]
    return None


# ---------------------------------------------------------------------------
# Solvers


def solve_vm_lift_learned(path: str, flag_pattern: str | None = None) -> VmLiftResult:
    """Learned fallback behind solve_vm_lift: embedded bytecode, learned map."""
    log: list[str] = []
    profile = learn_vm_profile(path)
    if profile is None:
        return VmLiftResult(
            False,
            profile=PROFILE,
            reason="no dispatch construct learned from the interpreter loop",
            log=log,
        )
    log.extend(profile.log)
    classify_handlers(profile)
    candidates, why = family_candidates(profile)
    log.extend(profile.log)
    log.extend(f"uncertain: {u}" for u in profile.uncertain)
    log.extend(f"op 0x{op:02x} @ 0x{info.addr:x}: tags={info.tags}" for op, info in sorted(profile.ops.items()))
    if not candidates:
        return VmLiftResult(False, profile=PROFILE, reason=why, log=log)
    learned_ops = set(profile.opcodes)
    blobs = bytecode_blobs(path)
    if not blobs:
        return VmLiftResult(
            False,
            profile=PROFILE,
            reason="no bytecode-like data blob in the non-executable sections",
            log=log,
        )
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        return VmLiftResult(False, profile=PROFILE, reason=f"cannot read {path}: {exc}", log=log)
    for off, length in blobs:
        blob = raw[off : off + length]
        hit = _interpret_sweep(blob, candidates, learned_ops, flag_pattern, _MAX_OPS, starts=range(length))
        if hit is None:
            continue
        _slots, k, start, ops, flag = hit
        pos = off + start
        log.append(f"learned op-map interprets program at [0x{pos:x}] with xor 0x{k:02x}; {ops} ops -> {flag}")
        return VmLiftResult(
            True,
            flag=flag,
            profile=PROFILE,
            blob_offset=pos,
            key=k,
            ops=ops,
            log=log,
        )
    reason = (
        f"learned op-map ({len(candidates)} candidate assignment(s)) does not interpret "
        "any bytecode candidate to a flag-shaped output"
    )
    if any(line.startswith("relaxed family pin") for line in profile.log):
        reason += "; relaxed family pin on an aliased dispatch table"
    return VmLiftResult(False, profile=PROFILE, reason=reason, log=log)


def solve_external_bytecode(
    path: str,
    bytecode_path: str,
    flag_pattern: str | None = None,
) -> VmLiftResult:
    """Learn the interpreter in ``path`` and interpret the companion bytes."""
    log: list[str] = []
    profile = learn_vm_profile(path)
    if profile is None:
        return VmLiftResult(
            False,
            profile=PROFILE,
            reason="no dispatch construct learned from the interpreter loop",
            log=log,
        )
    classify_handlers(profile)
    uncertain_n = sum(1 for i in profile.ops.values() if i.uncertain)
    candidates, why = family_candidates(profile)
    log.extend(profile.log)
    log.extend(f"uncertain: {u}" for u in profile.uncertain)
    if not candidates:
        if uncertain_n and "classification collapsed" not in why:
            why = f"{why}; {uncertain_n}/{len(profile.ops)} handlers uncertain on synthetic state"
        return VmLiftResult(False, profile=PROFILE, reason=why, log=log)
    try:
        bytecode = Path(bytecode_path).read_bytes()
    except OSError as exc:
        return VmLiftResult(False, profile=PROFILE, reason=f"cannot read bytecode companion: {exc}", log=log)
    learned_ops = set(profile.opcodes)
    hit = _interpret_sweep(bytecode, candidates, learned_ops, flag_pattern, _MAX_OPS_EXTERNAL)
    if hit is not None:
        _slots, k, _start, ops, flag = hit
        log.append(f"companion bytecode interprets on the learned op-map (xor 0x{k:02x}); {ops} ops -> {flag}")
        return VmLiftResult(True, flag=flag, profile=PROFILE, key=k, ops=ops, log=log)
    reason = (
        f"learned op-map ({len(candidates)} candidate assignment(s)) does not interpret "
        "the companion bytecode to a flag-shaped output"
    )
    if any(line.startswith("relaxed family pin") for line in profile.log):
        reason += "; relaxed family pin on an aliased dispatch table"
    return VmLiftResult(False, profile=PROFILE, reason=reason, log=log)
