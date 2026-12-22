from __future__ import annotations

import ctypes
import re
import time
from dataclasses import dataclass, field, replace
from pathlib import Path

from triage_web.autopwn.evidence import EvidenceCollector
from triage_web.autopwn.runner import _FLAG_PATTERNS, extract_flags, stage_dummy_flag
from triage_web.autopwn.trace_snapshots import (
    DATA_SCAN_BYTES,
    MAX_SNAPSHOTS,
    PUMP_N_DEFAULT,
    STACK_SCAN_WORDS,
    DanglingTracker,
    build_unicorn_snapshot,
)
from triage_web.loader import BinaryLoader, reloc_symtab

try:
    import unicorn as _uc
    import unicorn.x86_const as _x86

    HAS_UNICORN = True
except ImportError:  # pragma: no cover - unicorn is an install-time optional dep
    HAS_UNICORN = False


@dataclass
class EmulateResult:
    ok: bool
    flag: str | None = None
    stdout: bytes = b""
    reason: str = ""
    memory_hits: list[str] = field(default_factory=list)
    trace_tail: list[str] = field(default_factory=list)
    retval_cstr: bytes | None = None
    # Dynamic evidence ("triage-evidence/1" rows, evidence.py): empty
    # unless capture produced rows; absence changes nothing downstream.
    evidence: tuple[dict, ...] = ()
    # Differential emulation: honest-labeling notes (e.g. a divergence
    # where the synthetic-TLS run won, or the vanilla run was kept unchanged).
    notes: tuple[str, ...] = ()


_STACK_BASE = 0x7F000000
_STACK_SIZE = 0x200000
_HEAP_BASE = 0x11000000
_HEAP_SIZE = 0x400000
_FAKE_RET = 0x9F000000
_DLSYM_STUB_BASE = 0x8E000000
# GOT-slot routing shares the dlsym stub page but starts at +0x800 so
# runtime dlsym allocations never collide with a slot-routed import.
_GOT_STUB_BASE = _DLSYM_STUB_BASE + 0x800
# Page of slack mapped below the synthetic TLS base so negative
# fs:/gs: offsets (obfuscator probes like `mov fs:[-8], 0x123`) stay inside
# mapped memory; page-granular because mem_map rejects unaligned extents.
_TLS_SLACK = 0x1000
# Syscall surface constants (x86_64 only; 32-bit x86 uses int 0x80
# and keeps vanilla behavior).
_SYSCALL_NUM_MASK = 0xFFFFFFFFFFFFFFFF
_SYSCALL_ENOSYS = 0xFFFFFFFFFFFFFFDA  # -38, the documented arch_prctl error
_SYSCALL_EBADF = 0xFFFFFFFFFFFFFFF7  # -9
_SYSCALL_ENOMEM = 0xFFFFFFFFFFFFFFEC  # -12
_SYSCALL_EINVAL = 0xFFFFFFFFFFFFFFEA  # -22
_SYSCALL_ENOSYS_TRACE_CAP = 32  # bounded honesty: keep traces finite
_MMAP_BASE = 0x7D000000  # below the stack (0x7EE00000), no collision
_MMAP_SIZE = 0x1000000
_MAP_ANONYMOUS = 0x20
_MAP_FIXED = 0x10


def _sys_write(state, mu):
    # stdout/stderr -> captured stdout, bounded like every read the sandbox
    # models; other descriptors answer EBADF (9) rather than pretending.
    fd = mu.reg_read(state.r.UC_X86_REG_RDI)
    buf = mu.reg_read(state.r.UC_X86_REG_RSI)
    count = mu.reg_read(state.r.UC_X86_REG_RDX)
    if fd not in (1, 2):
        mu.reg_write(state.r.UC_X86_REG_RAX, _SYSCALL_EBADF)
        return
    count = min(count, _SWEEP_READ_CAP)
    data = bytes(mu.mem_read(buf, count))
    state.stdout += data
    mu.reg_write(state.r.UC_X86_REG_RAX, count)


def _sys_brk(state, mu):
    # Program break over the sandbox heap: sbrk(0) reports, growth inside the
    # heap region succeeds, anything else keeps the break (glibc treats that
    # as allocation failure and takes its documented error path).
    addr = mu.reg_read(state.r.UC_X86_REG_RDI)
    if addr and _HEAP_BASE <= addr < _HEAP_BASE + _HEAP_SIZE:
        state._brk = addr
    mu.reg_write(state.r.UC_X86_REG_RAX, state._brk & _SYSCALL_NUM_MASK)


def _sys_mmap(state, mu):
    # Anonymous mmap from a bump area; file-backed and fixed maps answer
    # ENOSYS so callers take their failure path instead of getting fake pages.
    flags = mu.reg_read(state.r.UC_X86_REG_R10)
    fd = mu.reg_read(state.r.UC_X86_REG_R8)
    length = mu.reg_read(state.r.UC_X86_REG_RSI)
    if (
        not (flags & _MAP_ANONYMOUS)
        or (flags & _MAP_FIXED)
        or fd
        not in (
            0xFFFFFFFFFFFFFFFF,
            0xFFFFFFFF,
        )
    ):
        mu.reg_write(state.r.UC_X86_REG_RAX, _SYSCALL_ENOSYS)
        return
    length = max((length + 0xFFF) & ~0xFFF, 0x1000)
    if state._mmap_next + length > _MMAP_BASE + _MMAP_SIZE:
        mu.reg_write(state.r.UC_X86_REG_RAX, _SYSCALL_ENOMEM)
        return
    addr = state._mmap_next
    state._mmap_next += length
    try:
        mu.mem_map(addr, length)
    except _uc.UcError:
        pass
    mu.reg_write(state.r.UC_X86_REG_RAX, addr)


def _sys_set_tid_address(state, mu):
    mu.reg_write(state.r.UC_X86_REG_RAX, 42)


def _sys_exit(state, mu):
    code = mu.reg_read(state.r.UC_X86_REG_RDI)
    state.trace.append(f"exit({code}) modeled: stopping emulation")
    mu.emu_stop()


_SYSCALLS = {
    1: _sys_write,  # write
    9: _sys_mmap,  # mmap
    12: _sys_brk,  # brk
    60: _sys_exit,  # exit
    158: None,  # arch_prctl, dispatched inline below
    218: _sys_set_tid_address,  # set_tid_address
    231: _sys_exit,  # exit_group
}


def _sys_arch_prctl(state, mu):
    code = mu.reg_read(state.r.UC_X86_REG_RDI)
    addr = mu.reg_read(state.r.UC_X86_REG_RSI)
    if code == 0x1002:  # ARCH_SET_FS
        mu.msr_write(_MSR_IA32_FS_BASE, addr & _SYSCALL_NUM_MASK)
        state.trace.append(f"arch_prctl(ARCH_SET_FS, {addr:#x}) modeled")
        mu.reg_write(state.r.UC_X86_REG_RAX, 0)
        return
    if code == 0x1001:  # ARCH_SET_GS
        mu.msr_write(_MSR_IA32_GS_BASE, addr & _SYSCALL_NUM_MASK)
        state.trace.append(f"arch_prctl(ARCH_SET_GS, {addr:#x}) modeled")
        mu.reg_write(state.r.UC_X86_REG_RAX, 0)
        return
    mu.reg_write(state.r.UC_X86_REG_RAX, _SYSCALL_EINVAL)


_SYSCALLS[158] = _sys_arch_prctl

# Post-run sweep caps: a swept region larger than _SWEEP_REGION_CAP is
# skipped with an honest note, and each included region reads at most
# _SWEEP_READ_CAP bytes. Same bounded-sandbox discipline as the compare hooks.
_SWEEP_REGION_CAP = 0x400000
_SWEEP_READ_CAP = 0x200000

# Synthetic TLS: a TEB-shaped page so GS/FS-relative reads resolve
# deterministically instead of aborting on an unmapped low-address access.
# Everything on it is synthetic; every consumer note says so.
_TLS_BASE = 0x7FFDE000  # above the stack (0x7EE00000-0x7F000000), no collision
_TLS_SIZE = 0x1000
# Linux-style stack guard shape: nonzero with a zero top byte (defeats naive
# string-leak-based canary recovery, like the real thing).
_TLS_CANARY = 0x00B16B00B5CAFED0
_MSR_IA32_FS_BASE = 0xC0000100
_MSR_IA32_GS_BASE = 0xC0000101

# Static sniff for segment-relative accesses: fs/gs segment override (0x64/0x65),
# optional operand/address-size prefixes, optional REX, then a data-moving or
# compare opcode. Data bytes can false-positive; a false positive only costs one
# extra bounded rerun, so the net stays deliberately loose.
_TLS_ACCESS_RE = re.compile(
    rb"[\x64\x65][\x66\x67]{0,2}[\x40-\x4f]?[\x88\x89\x8a\x8b\x8d\xa1\xa3\x03\x2b\x31\x33\x39\x3b\x83\x85\xc6\xc7]"
)

# Scanf-family consumption: width-optional conversion specs the
# sandbox models. Anything outside this set (or a literal "%%") leaves the
# format unsupported and consumes nothing.
_SCAN_SPEC_RE = re.compile(rb"%(?:([0-9]+))?([xdius])")
_SCAN_VALUE_CHARS = 256

_TLS_DIVERGENCE_NOTE = "GS/FS-relative read resolved via synthetic TLS base; vanilla run aborted or returned junk"
_TLS_UNRESOLVED_NOTE = "GS/FS-relative accesses present; synthetic TLS modeling did not resolve them"
_TLS_32BIT_NOTE = "TLS modeling requires amd64; ran vanilla emulation"
# Kept when neither run solved but the modeled run captured strictly
# more evidence rows (vanilla died in glibc startup before main).
_TLS_EVIDENCE_NOTE = "vanilla run aborted before capture; TLS-modeled run's evidence rows kept"


# Guest file paths the ifstream model recognizes as the flag-file
# convention (relative, cwd-slashed, and the sandbox's canonical absolute
# forms). Anything else the guest opens stays closed: that is the honest
# sandbox answer for an unmodeled path.
_IFSTREAM_FLAG_PATHS = frozenset(
    {
        b"flag",
        b"flag.txt",
        b"./flag",
        b"./flag.txt",
        b"/home/user/flag",
        b"/flag",
        b"/flag.txt",
    }
)
# Static byte markers a binary must contain before any flag file is staged at
# all: this keeps emulate_for_flag side-effect free for every target that
# never references a flag file.
_FLAG_FILE_MARKERS = (b"/home/user/flag", b"flag.txt", b"\x00flag\x00", b'"flag"', b"'flag'")


def _stage_flag_value(path: str) -> bytes | None:
    """Stage a dummy flag file (solver convention) for targets that
    reference a flag-file path, and return its synthesized value.

    The value feeds the modeled ifstream handlers so an open+compare path can
    execute in the sandbox. It is excluded from flag extraction and evidence
    rows in _emulate (the solver's value-exclusion convention): a
    staged dummy must never surface as a discovered flag. Returns None (no
    staging, zero drift) for every other target.
    """
    try:
        raw = Path(path).read_bytes()
    except OSError:
        return None
    if raw[:4] != b"\x7fELF" or not any(m in raw for m in _FLAG_FILE_MARKERS):
        return None
    try:
        staged = stage_dummy_flag(path, force=True)
    except Exception:
        return None
    if staged is None:
        return None
    try:
        return (staged / "flag").read_bytes().strip()
    except OSError:
        return None


def emulate_for_flag(
    path: str,
    *,
    func: str | int | None = None,
    stdin: bytes = b"",
    max_insns: int = 200_000,
    flag_pattern: str | None = None,
    real_libc: str | None = None,
    capture_retval_cstr: bool = False,
    tls_model: bool | None = None,
) -> EmulateResult:
    if not HAS_UNICORN:
        return EmulateResult(False, reason="unicorn not installed")

    ldr = BinaryLoader(path)
    try:
        if tls_model is False:
            return _emulate(
                ldr,
                func,
                stdin,
                max_insns,
                flag_pattern,
                real_libc,
                capture_retval_cstr,
                staged_flag=_stage_flag_value(path),
            )
        if tls_model is True:
            r = _emulate(
                ldr,
                func,
                stdin,
                max_insns,
                flag_pattern,
                real_libc,
                capture_retval_cstr,
                tls_setup=True,
                staged_flag=_stage_flag_value(path),
            )
            info = ldr.get_info()
            if info["format"] == "ELF" and info["arch"] == "x86_64":
                return _with_notes(r, f"synthetic TLS page at {_TLS_BASE:#x}; GS/FS-relative values are modeled")
            return _with_notes(r, _TLS_32BIT_NOTE)
        # Differential mode (tls_model=None, the default): run vanilla
        # first, then rerun with a synthetic TLS page when the binary statically
        # shows gs:/fs:-relative accesses or vanilla aborted on a low-address
        # (segment-relative) miss. The modeled run wins only on divergence, so
        # ordinary binaries keep byte-identical results (zero plan drift).
        staged = _stage_flag_value(path)
        vanilla = _emulate(
            ldr, func, stdin, max_insns, flag_pattern, real_libc, capture_retval_cstr, staged_flag=staged
        )
        info = ldr.get_info()
        is_amd64 = info["format"] == "ELF" and info["arch"] == "x86_64"
        low_miss = _low_addr_miss(vanilla)
        if not (is_amd64 and (_scan_segment_tls(ldr) or low_miss)):
            return vanilla
        modeled = _emulate(
            ldr,
            func,
            stdin,
            max_insns,
            flag_pattern,
            real_libc,
            capture_retval_cstr,
            tls_setup=True,
            staged_flag=staged,
        )
        if modeled.ok and (not vanilla.ok or modeled.flag != vanilla.flag):
            return _with_notes(modeled, _TLS_DIVERGENCE_NOTE)
        if not vanilla.ok and len(modeled.evidence) > len(vanilla.evidence):
            # A modeled run that still does not solve may still be the
            # only run whose capture hooks fired (vanilla died in glibc startup
            # before main). Its rows carry real program data, so they are kept.
            return _with_notes(modeled, _TLS_EVIDENCE_NOTE)
        if not vanilla.ok and low_miss:
            return _with_notes(vanilla, _TLS_UNRESOLVED_NOTE)
        return vanilla
    finally:
        ldr.close()


def _with_notes(res: EmulateResult, *notes: str) -> EmulateResult:
    # Append, never replace: _emulate may already carry sweep-cap honesty notes
    # and they must survive differential-mode re-labeling.
    return replace(res, notes=res.notes + notes)


def _low_addr_miss(res: EmulateResult) -> bool:
    # A vanilla abort on a segment-relative miss is the TLS signature. Base 0
    # makes positive offsets fault low ("gs:0x30" at 0x30), while negative
    # offsets wrap to the top of the address space; unicorn masks to 48 bits,
    # so "fs:[-8]" faults at 0xffffffffffff8 (2**48 - 8).
    for line in res.trace_tail:
        m = re.search(r"unmapped access @ 0x([0-9a-fA-F]+)", line)
        if not m:
            continue
        addr = int(m.group(1), 16)
        if addr < 0x10000 or addr >= 0xFFFFF0000000:
            return True
    return False


def _scan_segment_tls(ldr) -> bool:
    raw = bytes(getattr(ldr, "_raw", b"") or b"")
    return bool(raw) and _TLS_ACCESS_RE.search(raw) is not None


def _setup_tls(mu, is64: bool) -> bool:
    # Map a synthetic TEB-shaped page and point FS/GS at it via the
    # x86 MSR API (IA32_FS_BASE/GS_BASE). Segment-register base writes are
    # deprecated no-ops in unicorn, so MSR writes are the supported path; 32-bit
    # x86 has no translating MSR bases, so modeling there is refused (vanilla).
    if not is64:
        return False
    lo0 = _TLS_BASE - _TLS_SLACK
    for lo, hi, _perm in mu.mem_regions():
        if lo <= _TLS_BASE + _TLS_SIZE - 1 and lo0 <= hi:
            return False
    try:
        # _TLS_SLACK below the base keeps negative fs:/gs: offsets (obfuscator
        # probes like `mov fs:[-8], 0x123`) inside mapped memory.
        mu.mem_map(lo0, _TLS_SLACK + _TLS_SIZE)
        page = bytearray(_TLS_SLACK + _TLS_SIZE)

        def _q(off: int, val: int):
            page[off : off + 8] = int(val).to_bytes(8, "little")

        _q(_TLS_SLACK + 0x08, _STACK_BASE)  # Win TEB StackBase
        _q(_TLS_SLACK + 0x10, _STACK_BASE - _STACK_SIZE)  # Win TEB StackLimit
        _q(_TLS_SLACK + 0x18, _TLS_BASE)  # TEB-style self pointer (fs:0x18)
        _q(_TLS_SLACK + 0x28, _TLS_CANARY)  # stack-guard-shaped canary (fs:0x28)
        _q(_TLS_SLACK + 0x30, _TLS_BASE)  # TEB-style self pointer (gs:0x30)
        mu.mem_write(lo0, bytes(page))
        mu.msr_write(_MSR_IA32_GS_BASE, _TLS_BASE)
        mu.msr_write(_MSR_IA32_FS_BASE, _TLS_BASE)
    except _uc.UcError:
        return False
    return True


def _emulate(
    ldr,
    func,
    stdin,
    max_insns,
    flag_pattern,
    real_libc=None,
    capture_retval_cstr=False,
    tls_setup=False,
    staged_flag=None,
) -> EmulateResult:
    info = ldr.get_info()
    if info["format"] != "ELF" or info["arch"] not in ("x86", "x86_64"):
        return EmulateResult(False, reason=f"emulator supports x86 ELF only, got {info['arch']} {info['format']}")

    is64 = info["bits"] == 64
    mode = _uc.UC_MODE_64 if is64 else _uc.UC_MODE_32
    mu = _uc.Uc(_uc.UC_ARCH_X86, mode)
    r = _x86
    sp_reg = r.UC_X86_REG_RSP if is64 else r.UC_X86_REG_ESP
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
    # Dlsym stub page: mapped so a hash-resolved callee address is
    # fetchable until the code hook redirects RIP into the built-in handler;
    # filled with `ret` as insurance if execution ever lands here unhooked.
    mu.mem_map(_DLSYM_STUB_BASE & ~0xFFF, 0x1000)
    mu.mem_write(_DLSYM_STUB_BASE & ~0xFFF, b"\xc3" * 0x1000)
    sp = _STACK_BASE - 0x1000
    mu.reg_write(sp_reg, sp)

    plt = _plt_targets(ldr)
    # Point every GOT-bound import's slot at a dispatch stub in the
    # dlsym page. Calls through the GOT (no PLT stub) then land in on_code and
    # route by symbol name; names without a built-in handler return 0 instead
    # of executing unrelocated file bytes.
    for i, (slot, name) in enumerate(sorted(_got_targets(ldr).items())):
        stub = _GOT_STUB_BASE + 0x10 * i
        plt[stub] = name
        try:
            mu.mem_write(slot, stub.to_bytes(ptr, "little"))
        except _uc.UcError:
            pass
    # Static targets route direct libc calls through their symbols.
    for addr, name in _symbol_hook_targets(ldr).items():
        plt.setdefault(addr, name)
    state = _EmuState(mu, r, is64, ptr, bytearray(stdin), plt, real_libc=real_libc, staged_flag=staged_flag)
    mu.hook_add(_uc.UC_HOOK_CODE, state.on_code)
    mu.hook_add(_uc.UC_HOOK_MEM_UNMAPPED, state.on_unmapped)
    mu.hook_add(_uc.UC_HOOK_INTR, state.on_intr)
    if is64:
        # Raw syscall modeling (arch_prctl for static TLS setup).
        mu.hook_add(_uc.UC_HOOK_INSN, state.on_syscall, aux1=_x86.UC_X86_INS_SYSCALL)
    if tls_setup:
        # Synthetic TLS: honest labeling lives in the trace so a
        # modeled run is always identifiable in evidence (vanilla runs are
        # untouched and keep their exact traces).
        if _setup_tls(mu, is64):
            state.trace.append(f"TLS modeled: GS/FS base {_TLS_BASE:#x} (synthetic)")
        else:
            state.trace.append("TLS modeling unavailable for this binary; ran vanilla")

    start = _resolve_func(ldr, func)
    if start is None:
        return EmulateResult(False, reason=f"could not resolve start function {func!r}")

    sp -= ptr
    mu.mem_write(sp, _FAKE_RET.to_bytes(ptr, "little"))
    mu.reg_write(sp_reg, sp)

    # Fault loop: #UD probes (ud2) surface as UC_ERR_INSN_INVALID
    # rather than through the interrupt hook, interrupt-shaped faults park a
    # pending (sig, insn) pair via emu_stop, and SEGV faults propagate as
    # UcError with the faulting address parked by on_unmapped. With a handler
    # registered for the fault's signal, DELIVER it (the handler runs
    # on a synthesized kernel frame and its redirected context wins); when
    # delivery fails or no handler exists, the fault-loop modeling (ud2 skip,
    # mmap-and-reexecute) or an honest stop applies.
    rip_reg = r.UC_X86_REG_RIP if is64 else r.UC_X86_REG_EIP
    cur = start
    remaining = max_insns
    for _ in range(_SIG_DELIVERY_CAP + 16):
        exc = None
        try:
            mu.emu_start(cur, _FAKE_RET, count=remaining)
        except _uc.UcError as e:
            exc = e
        if state._sig_pending is None and exc is None:
            break  # clean stop: exit syscall, return to FAKE_RET, or budget
        rip = mu.reg_read(rip_reg)
        sig = None
        fault_addr = 0
        if state._sig_pending is not None:
            sig, fault_addr = state._sig_pending
            state._sig_pending = None
        elif exc is not None and state.sig_handlers.get(_SIGILL) and bytes(mu.mem_read(rip, 2)) == b"\x0f\x0b":
            sig = _SIGILL
        elif exc is not None and state.sig_handlers.get(_SIGSEGV) and state._sig_fault_addr is not None:
            sig = _SIGSEGV
            fault_addr = state._sig_fault_addr
        state._sig_fault_addr = None
        remaining = max(0, max_insns - state._trace_i)
        resumed = False
        if sig is not None:
            new_rip = state.deliver_signal(sig, fault_addr, remaining)
            if new_rip is not None:
                cur = new_rip
                resumed = True
        if resumed:
            if not remaining:
                state.trace.append("instruction budget exhausted at signal resume")
                break
            continue
        if sig == _SIGSEGV and exc is not None:
            # Fallback: map the faulting page and re-execute the insn.
            page = fault_addr & ~0xFFF
            try:
                mu.mem_map(page, 0x1000)
                state.trace.append(f"SIGSEGV modeled: mapped page {page:#x}")
                cur = rip
                if not remaining:
                    state.trace.append("instruction budget exhausted at SIGSEGV resume")
                    break
                continue
            except _uc.UcError:
                pass
        # Unchanged behavior: resume past a ud2 with a SIGILL handler
        # registered, otherwise stop honestly.
        if not state.sig_handlers.get(_SIGILL):
            state.trace.append(f"unicorn stop: {exc}")
            break
        if bytes(mu.mem_read(rip, 2)) != b"\x0f\x0b":
            state.trace.append(f"unicorn stop: {exc}")
            break
        state.trace.append(f"SIGILL modeled: skipped ud2 @ {rip:#x}")
        cur = rip + 2
        remaining = max(0, max_insns - state._trace_i)
        if not remaining:
            state.trace.append("instruction budget exhausted at SIGILL resume")
            break
    else:
        state.trace.append("unicorn stop: too many fault resumes")

    retval_cstr = None
    if capture_retval_cstr:
        rax = mu.reg_read(r.UC_X86_REG_RAX if is64 else r.UC_X86_REG_EAX)
        try:
            retval_cstr = state._cstr(rax)
        except _uc.UcError:
            retval_cstr = None

    hits: list[str] = []
    # The sweep widens from stack+heap to every writable PT_LOAD
    # segment (data/bss) of the binary, under the same size caps. Read-only
    # segments stay excluded: a flag sitting in .rodata is static_strings'
    # finding, not dynamic evidence. Ranges are page-expanded so a segment
    # whose vaddr shares a mapped page is not missed.
    page = 0x1000
    writable = [
        (s["vaddr"] & ~(page - 1), (s["vaddr"] + s["memsz"] + page - 1) & ~(page - 1))
        for s in _iter_load_segments(ldr)
        if s["flags"] & 0x2 and s["memsz"]
    ]
    # Evidence patterns: caller-supplied first, then the repo defaults:
    # the same union extract_flags scans with, compiled once for all regions.
    ev_patterns = [re.compile(p) for p in ([flag_pattern] if flag_pattern else []) + list(_FLAG_PATTERNS)]
    # Value-exclusion guard (solver convention): the staged
    # dummy flag value is comparison fodder for the modeled ifstream, never a
    # discovered flag. It is filtered from post-run extraction here, and a
    # decrypted_buffer row carrying it verbatim is skipped.
    staged_str = None
    if state.staged_flag:
        staged_str = state.staged_flag.decode("utf-8", "ignore") or None
    excluded = 0
    sweep_notes: list[str] = []
    for lo, hi, _perm in mu.mem_regions():
        in_heap = _HEAP_BASE <= lo < _HEAP_BASE + _HEAP_SIZE
        in_stack = _STACK_BASE - _STACK_SIZE <= lo < _STACK_BASE
        in_seg = any(a <= lo < b for a, b in writable)
        if not (in_heap or in_stack or in_seg) or hi - lo > _SWEEP_REGION_CAP:
            if (in_heap or in_stack or in_seg) and hi - lo > _SWEEP_REGION_CAP:
                sweep_notes.append(
                    f"post-run sweep skipped writable region {lo:#x}+{hi - lo:#x} over the {_SWEEP_REGION_CAP:#x} cap"
                )
            continue
        try:
            blob = bytes(mu.mem_read(lo, min(hi - lo + 1, _SWEEP_READ_CAP)))
        except _uc.UcError:
            continue
        got = extract_flags(blob, flag_pattern)
        if staged_str is not None:
            kept = [h for h in got if h != staged_str]
            excluded += len(got) - len(kept)
            got = kept
        hits += got
        # decrypted_buffer evidence rows ride the same bounded post-run
        # scan: one row per flag-shaped match, anchored at its exact address.
        # latin-1 keeps regex offsets 1:1 with blob bytes; stub/bp-gated, never
        # per-inspection, and the collector caps total rows.
        if not state.evidence.capped:
            text = blob.decode("latin-1")
            seen: set[int] = set()
            for pat in ev_patterns:
                for m in pat.finditer(text):
                    if m.start() in seen or (staged_str is not None and m.group(0) == staged_str):
                        if staged_str is not None and m.group(0) == staged_str:
                            excluded += 1
                        continue
                    seen.add(m.start())
                    state.evidence.add(
                        {
                            "kind": "decrypted_buffer",
                            "addr": lo + m.start(),
                            "value": m.group(0),
                            "size": len(m.group(0)),
                            "note": "post-run memory scan",
                            "ts": time.time(),
                        }
                    )
                    if state.evidence.capped:
                        break
                if state.evidence.capped:
                    break

    out_flags = extract_flags(bytes(state.stdout), flag_pattern)
    if staged_str is not None:
        kept_flags = [f for f in out_flags if f != staged_str]
        excluded += len(out_flags) - len(kept_flags)
        out_flags = kept_flags
    if excluded:
        state.trace.append(f"staged flag value excluded from {excluded} flag extraction hit(s)")
    flag = (out_flags + hits + [None])[0]
    return EmulateResult(
        ok=flag is not None,
        flag=flag,
        stdout=bytes(state.stdout),
        reason="" if flag else "no flag in output or memory after emulation",
        memory_hits=list(dict.fromkeys(hits)),
        trace_tail=state.trace[-12:],
        retval_cstr=retval_cstr,
        evidence=state.evidence.as_tuple(),
        notes=tuple(sweep_notes),
    )


def _bytecmp(a: bytes, b: bytes) -> int:
    for x, y in zip(a, b, strict=False):
        if x != y:
            return x - y
    return len(a) - len(b)


def _iter_load_segments(ldr):
    segs = []
    elf = getattr(ldr, "_elf", None)
    if elf is not None:
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD":
                segs.append(
                    {
                        "vaddr": seg["p_vaddr"],
                        "offset": seg["p_offset"],
                        "filesz": seg["p_filesz"],
                        "memsz": seg["p_memsz"],
                        "flags": int(seg["p_flags"]),
                    }
                )
    return segs


def _plt_targets(ldr) -> dict[int, str]:
    out: dict[int, str] = {}
    for imp in ldr.get_imports():
        addr = imp.get("address") or 0
        if addr:
            out[addr] = imp["name"].split("@")[0]
    return out


# GLOB_DAT (6) / JMP_SLOT (7): x86_64 and i386 share the numeric values.
_RELOC_FUNC_TYPES = {6, 7}
# SIGFPE signal number for the sigaction/signal -> divide-error modeling.
_SIGFPE = 8
# SIGSEGV signal number for the fault->mmap->reexecute modeling.
_SIGSEGV = 11
# SIGTRAP for int3 probes (vector 3).
_SIGTRAP = 5
# SIGILL for invalid-instruction (UD2-style, vector 6) probes.
_SIGILL = 4
# CPU exception vector -> signal number whose registered handler resumes past
# the faulting instruction, and the honest trace label for each. Vector 8 is
# unicorn reporting a nested-exception #DE as #DF after hook-mediated retries;
# on real hardware the same div-by-zero delivers SIGFPE.
_INTR_SIGNALS = {0: _SIGFPE, 3: _SIGTRAP, 6: _SIGILL, 8: _SIGFPE}
_INTR_NAMES = {0: "SIGFPE", 3: "SIGTRAP", 6: "SIGILL", 8: "SIGFPE"}
# Signal number -> label for delivery traces (covers every registrable sig).
_SIG_NAMES = {4: "SIGILL", 5: "SIGTRAP", 8: "SIGFPE", 11: "SIGSEGV"}

# Signal-delivery modeling: obfuscator handlers do not just skip the
# faulting instruction, they REDIRECT execution (sigaction's SA_SIGINFO handler
# edits gregs[REG_RIP] inside its ucontext, and the kernel resumes there). When
# a handler is registered, a fault therefore delivers a synthesized kernel frame
# (siginfo_t + ucontext_t on the guest stack), the handler itself runs under a
# bounded instruction budget, and the context is restored from the frame on
# return (the sigreturn effect) so handler-redirected RIP wins. Delivery
# failure of any kind falls back to the linear-skip / mmap modeling.
_UCONTEXT_GREGS_OFF = 40  # uc_flags(8)+uc_link(8)+uc_stack(24), then gregs[23]
_GREG_CR2 = 22  # glibc gregs index of CR2 (faulting address), REG_RIP is 16
_UCONTEXT_SIZE = _UCONTEXT_GREGS_OFF + 23 * 8 + 8 + 128  # gregs + fpregs ptr + sigmask
_SIGINFO_SIZE = 128


def _sig_frame_gregs():
    # gregs order per glibc ucontext_t: R8..R15, RDI, RSI, RBP, RBX, RDX, RAX,
    # RCX, RSP, RIP, EFL. Called at delivery time: unicorn constants are only
    # importable when unicorn installed.
    x = _x86
    return (
        (x.UC_X86_REG_R8, x.UC_X86_REG_R9),
        (x.UC_X86_REG_R10, x.UC_X86_REG_R11),
        (x.UC_X86_REG_R12, x.UC_X86_REG_R13),
        (x.UC_X86_REG_R14, x.UC_X86_REG_R15),
        (x.UC_X86_REG_RDI, x.UC_X86_REG_RSI),
        (x.UC_X86_REG_RBP, x.UC_X86_REG_RBX),
        (x.UC_X86_REG_RDX, x.UC_X86_REG_RAX),
        (x.UC_X86_REG_RCX, x.UC_X86_REG_RSP),
        (x.UC_X86_REG_RIP, x.UC_X86_REG_EFLAGS),
    )


# SI_USER-style si_code; modeled handlers in the corpus never branch on it.
_SIGINFO_CODE = 1
_SIG_DELIVERY_CAP = 64  # max signal deliveries per emulation run (all signals)
_SIG_HANDLER_INSNS = 20_000  # per-delivery instruction budget for the handler


def _got_targets(ldr) -> dict[int, str]:
    # Imports bound through the GOT (GLOB_DAT/JMP_SLOT relocations)
    # often have no PLT stub, so _plt_targets sees no address and _start's
    # `call [rip+GOT]` executes unrelocated file bytes. Return {GOT slot:
    # symbol name} so the emulator can point each slot at a dispatch stub.
    elf = getattr(ldr, "_elf", None)
    out: dict[int, str] = {}
    if elf is None:
        return out
    for sec in elf.iter_sections():
        if sec["sh_type"] not in ("SHT_RELA", "SHT_REL"):
            continue
        symtab = reloc_symtab(elf, sec)
        if symtab is None:
            continue
        for rel in sec.iter_relocations():
            if rel["r_info_type"] not in _RELOC_FUNC_TYPES:
                continue
            sym_idx = rel["r_info_sym"]
            if not sym_idx:
                continue
            name = symtab.get_symbol(sym_idx).name
            if name:
                out[rel["r_offset"]] = name.split("@")[0]
    return out


def _symbol_hook_targets(ldr) -> dict[int, str]:
    # Static binaries call their libc compares directly (no PLT, no
    # GOT), so import-based dispatch never fires. Map defined function symbols
    # whose exact name has a built-in handler, so on_code intercepts those call
    # sites too. Dynamic targets are naturally immune: their handler-named
    # symbols are UNDEF (st_value 0) and are skipped here.
    elf = getattr(ldr, "_elf", None)
    out: dict[int, str] = {}
    if elf is None:
        return out
    for sec in elf.iter_sections():
        if sec["sh_type"] not in ("SHT_SYMTAB", "SHT_DYNSYM"):
            continue
        for sym in sec.iter_symbols():
            name = sym.name.split("@")[0]
            if not name or sym["st_info"]["type"] != "STT_FUNC" or not sym["st_value"] or not sym["st_size"]:
                continue
            if hasattr(_EmuState, f"_lib_{name}"):
                out[sym["st_value"]] = name
    return out


def _resolve_func(ldr, func) -> int | None:
    if isinstance(func, int):
        return func
    funcs = dict(ldr.get_functions())
    if func:
        return funcs.get(func)
    return funcs.get("main") or ldr.entry_point or None


class _EmuState:
    def __init__(
        self,
        mu,
        r,
        is64,
        ptr,
        stdin: bytearray,
        plt: dict[int, str],
        real_libc: str | None = None,
        staged_flag: bytes | None = None,
    ):
        self.mu = mu
        self.r = r
        self.is64 = is64
        self.ptr = ptr
        self.stdin = stdin
        self.plt = plt
        self.heap = _HEAP_BASE
        self.stdout = bytearray()
        self.trace: list[str] = []
        self._real_libc = None
        # Trace wiring: emit "triage-trace/1" snapshots through the covered
        # trace_snapshots module: the strategy itself is coverage-omit-listed, so all
        # schema/join logic must live there. Solving behavior is untouched.
        self.trace_tracker = DanglingTracker()
        self.trace_snapshots: list[dict] = []
        self._trace_i = 0
        # Dynamic evidence: always-on, near-free capture (stub/bp-gated
        # rows + the post-run memory scan); empty rows change nothing downstream.
        self.evidence = EvidenceCollector()
        self._plt_addr = 0
        # API-hash resolution: dlsym returns fake addresses that route
        # back into the matching built-in libc handler (see _lib_dlsym).
        self.dlsym_stubs: dict[int, str] = {}
        # sigaction/signal registrations (signum -> handler pointer)
        # plus the last code-hook instruction, so an interrupt hook can model
        # a SIGFPE handler's only sane action: skipping the faulting insn.
        self.sig_handlers: dict[int, int] = {}
        self._last_insn: tuple[int, int] | None = None
        # Signal-delivery state: a fault caught by the interrupt hook
        # parks (sig, fault insn addr) here before emu_stop, on_unmapped stashes
        # the faulting address for SEGV deliveries, and _sig_deliveries bounds
        # the whole run (see _SIG_DELIVERY_CAP).
        self._sig_pending: tuple[int, int] | None = None
        self._sig_fault_addr: int | None = None
        self._sig_deliveries = 0
        # Syscall surface state (brk bump over the sandbox heap,
        # anonymous-mmap bump area, bounded ENOSYS tracing).
        self._brk = _HEAP_BASE
        self._mmap_next = _MMAP_BASE
        self._enosys_seen = 0
        # Ifstream modeling: the staged dummy flag value (None unless
        # the target statically references a flag file, see _stage_flag_value)
        # plus per-object stream state, obj -> served content and read offset.
        self.staged_flag = staged_flag
        self._ifstream: dict[int, bytes] = {}
        self._ifstream_off: dict[int, int] = {}
        if real_libc:
            try:
                candidate = ctypes.CDLL(real_libc)
                candidate.rand.restype = ctypes.c_int
                self._real_libc = candidate
            except (OSError, AttributeError):
                self._real_libc = None

    def _sp(self):
        return self.mu.reg_read(self.r.UC_X86_REG_RSP if self.is64 else self.r.UC_X86_REG_ESP)

    def _arg(self, i: int) -> int:
        if self.is64:
            regs = [
                self.r.UC_X86_REG_RDI,
                self.r.UC_X86_REG_RSI,
                self.r.UC_X86_REG_RDX,
                self.r.UC_X86_REG_RCX,
                self.r.UC_X86_REG_R8,
                self.r.UC_X86_REG_R9,
            ]
            return self.mu.reg_read(regs[i])
        return int.from_bytes(self.mu.mem_read(self._sp() + self.ptr * (i + 1), self.ptr), "little")

    def _ret(self, value: int):
        sp = self._sp()
        retaddr = int.from_bytes(self.mu.mem_read(sp, self.ptr), "little")
        self.mu.reg_write(self.r.UC_X86_REG_RSP if self.is64 else self.r.UC_X86_REG_ESP, sp + self.ptr)
        self.mu.reg_write(self.r.UC_X86_REG_RAX if self.is64 else self.r.UC_X86_REG_EAX, value & (2**64 - 1))
        self.mu.reg_write(self.r.UC_X86_REG_RIP if self.is64 else self.r.UC_X86_REG_EIP, retaddr)

    def _cstr(self, addr: int, cap: int = 4096) -> bytes:
        out = b""
        while len(out) < cap:
            ch = bytes(self.mu.mem_read(addr + len(out), 1))
            if ch == b"\x00":
                break
            out += ch
        return out

    def deliver_signal(self, sig: int, fault_addr: int, budget: int) -> int | None:
        """Emulate kernel signal delivery for a registered handler.

        Builds a siginfo_t + ucontext_t frame on the guest stack, runs the
        SA_SIGINFO-shaped handler (args: signum, siginfo, ucontext) under a
        bounded budget, then restores the full gregs set FROM the frame (the
        sigreturn effect), so a handler that edits gregs[REG_RIP] redirects
        execution instead of merely skipping an instruction. Returns the RIP to
        resume at, or None on any failure so callers fall back to the
        linear-skip / mmap modeling.
        """
        handler = self.sig_handlers.get(sig)
        if not handler or not self.is64 or self._sig_deliveries >= _SIG_DELIVERY_CAP or budget <= 0:
            return None
        mu, r = self.mu, self.r
        regs = [reg for _pair in _sig_frame_gregs() for reg in _pair]
        gregs = [int(mu.reg_read(reg)) for reg in regs]  # glibc gregs[0..17]
        gregs += [0, 0, 0, 0]  # CSGSFS, ERR, TRAPNO, OLDMASK
        gregs.append(fault_addr & 0xFFFFFFFFFFFFFFFF)  # gregs[REG_CR2]
        sp = int(mu.reg_read(r.UC_X86_REG_RSP))
        uctx = (sp - 0x200) & ~0xF  # below rsp, clear of the 128-byte red zone
        sinfo = (uctx - _SIGINFO_SIZE) & ~0xF
        frame = bytearray(_UCONTEXT_SIZE)
        for i, val in enumerate(gregs):
            off = _UCONTEXT_GREGS_OFF + i * 8
            frame[off : off + 8] = int(val).to_bytes(8, "little")
        sib = bytearray(_SIGINFO_SIZE)
        sib[0:4] = int(sig).to_bytes(4, "little")  # si_signo
        sib[8:12] = _SIGINFO_CODE.to_bytes(4, "little")  # si_code
        sib[16:24] = (fault_addr & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little")  # si_addr
        try:
            mu.mem_write(uctx, bytes(frame))
            mu.mem_write(sinfo, bytes(sib))
            hsp = (sinfo - 0x80) & ~0xF
            mu.mem_write(hsp, _FAKE_RET.to_bytes(8, "little"))
        except _uc.UcError:
            return None
        mu.reg_write(r.UC_X86_REG_RSP, hsp)
        mu.reg_write(r.UC_X86_REG_RDI, sig)
        mu.reg_write(r.UC_X86_REG_RSI, sinfo)
        mu.reg_write(r.UC_X86_REG_RDX, uctx)
        name = _SIG_NAMES.get(sig, f"SIG{sig}")
        try:
            mu.emu_start(handler, _FAKE_RET, count=min(budget, _SIG_HANDLER_INSNS))
        except _uc.UcError as exc:
            self.trace.append(f"{name} delivery: handler {handler:#x} aborted ({exc}); falling back")
            for reg, val in zip(regs, gregs[: len(regs)], strict=False):
                mu.reg_write(reg, val)
            return None
        if int(mu.reg_read(r.UC_X86_REG_RIP)) != _FAKE_RET:
            # Handler did not return (per-delivery budget exhausted): restore
            # the pre-handler state and let the caller fall back honestly.
            self.trace.append(f"{name} delivery: handler {handler:#x} overran its budget; falling back")
            for reg, val in zip(regs, gregs[: len(regs)], strict=False):
                mu.reg_write(reg, val)
            return None
        # sigreturn effect: the full context comes back from the frame, so a
        # handler-redirected gregs[REG_RIP] wins over any live register junk.
        try:
            out = [int.from_bytes(mu.mem_read(uctx + _UCONTEXT_GREGS_OFF + i * 8, 8), "little") for i in range(23)]
        except _uc.UcError:
            return None
        for reg, val in zip(regs, out[: len(regs)], strict=False):
            mu.reg_write(reg, val)
        self._sig_deliveries += 1
        new_rip = out[16]
        self.trace.append(f"{name} delivered: handler {handler:#x}, resume RIP {new_rip:#x}")
        return new_rip

    def on_unmapped(self, mu, access, addr, size, value, user):
        self.trace.append(f"unmapped access @ {addr:#x}")
        if self.sig_handlers.get(_SIGSEGV):
            # With a registered SIGSEGV handler a fault is a potential
            # encoded operation: park the faulting address and let the fault
            # propagate so _emulate can DELIVER the signal (the handler may
            # redirect RIP). Delivery failure falls back to the
            # mmap-the-page-and-reexecute modeling in the delivery loop.
            self._sig_fault_addr = addr
        return False

    def on_intr(self, mu, intno, user):
        # With a handler registered, interrupt-shaped faults (#DE
        # divide error, int3, ...) are DELIVERED: the pending (sig, fault insn)
        # pair stops emulation and the delivery loop in _emulate runs the
        # handler on a synthesized kernel frame, resuming wherever its modified
        # context sends execution. Without a handler the behavior is
        # kept byte-identical (linear skip when a handler was registered,
        # honest stop otherwise).
        sig = _INTR_SIGNALS.get(intno)
        if sig is not None and self._last_insn and self.sig_handlers.get(sig):
            self._sig_pending = (sig, int(self._last_insn[0]))
            mu.emu_stop()
            return
        rip = mu.reg_read(self.r.UC_X86_REG_RIP if self.is64 else self.r.UC_X86_REG_EIP)
        self.trace.append(f"unhandled interrupt {intno} @ {rip:#x}")
        mu.emu_stop()

    def on_syscall(self, mu, user_data):
        # Static binaries set their segment bases through raw
        # syscalls (glibc TLS init: arch_prctl(ARCH_SET_FS, ptr)), and the TLS
        # self-probe that follows (`mov fs:[-8], X; cmp [base-8], X`) only
        # passes when the base really moved. Only what the sandbox can model
        # honestly is modeled; everything else answers ENOSYS so callers take
        # their documented error path instead of silently continuing.
        n = mu.reg_read(self.r.UC_X86_REG_RAX) & _SYSCALL_NUM_MASK
        handler = _SYSCALLS.get(n)
        if handler is None:
            self._enosys_seen += 1
            if self._enosys_seen <= _SYSCALL_ENOSYS_TRACE_CAP:
                self.trace.append(f"syscall {n} not modeled -> ENOSYS")
            mu.reg_write(self.r.UC_X86_REG_RAX, _SYSCALL_ENOSYS)
            return
        handler(self, mu)

    def _div_zero_fault(self, mu, addr: int) -> bool:
        """True when the instruction at addr is a DIV/IDIV whose register
        divisor is currently zero (the #DE trap idiom). Conservative: only
        register-direct divisors are checked; memory operands and IDIV
        overflow are left to unicorn's normal interrupt delivery."""
        try:
            code = bytes(mu.mem_read(addr, 3))
        except _uc.UcError:
            return False
        rex_b = 0
        i = 0
        while i < len(code):
            b = code[i]
            if 0x40 <= b <= 0x4F:
                rex_b = b & 1  # REX.B
                i += 1
            elif b in (0x66, 0x67, 0xF2, 0xF3, 0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65):
                i += 1
            else:
                break
        if i + 1 >= len(code) or code[i] not in (0xF6, 0xF7):
            return False
        modrm = code[i + 1]
        if (modrm >> 6) != 3 or ((modrm >> 3) & 7) not in (6, 7):
            return False  # DIV/IDIV with a register divisor only
        if self.is64:
            regs = [
                self.r.UC_X86_REG_RAX,
                self.r.UC_X86_REG_RCX,
                self.r.UC_X86_REG_RDX,
                self.r.UC_X86_REG_RBX,
                self.r.UC_X86_REG_RSP,
                self.r.UC_X86_REG_RBP,
                self.r.UC_X86_REG_RSI,
                self.r.UC_X86_REG_RDI,
                self.r.UC_X86_REG_R8,
                self.r.UC_X86_REG_R9,
                self.r.UC_X86_REG_R10,
                self.r.UC_X86_REG_R11,
                self.r.UC_X86_REG_R12,
                self.r.UC_X86_REG_R13,
                self.r.UC_X86_REG_R14,
                self.r.UC_X86_REG_R15,
            ]
        else:
            regs = [
                self.r.UC_X86_REG_EAX,
                self.r.UC_X86_REG_ECX,
                self.r.UC_X86_REG_EDX,
                self.r.UC_X86_REG_EBX,
                self.r.UC_X86_REG_ESP,
                self.r.UC_X86_REG_EBP,
                self.r.UC_X86_REG_ESI,
                self.r.UC_X86_REG_EDI,
            ]
        try:
            divisor = int(mu.reg_read(regs[(modrm & 7) | (rex_b << 3)]))
        except (AttributeError, _uc.UcError):
            return False
        return divisor == 0

    def on_code(self, mu, addr, size, user):
        self._last_insn = (addr, size)
        self._trace_i += 1
        if self._div_zero_fault(mu, addr):
            # #DE (divide error): unicorn normally raises UC_HOOK_INTR(0) for
            # this, but under self-modifying code it can stop silently instead,
            # so the check runs here before the div executes. Kernel: #DE is
            # delivered as SIGFPE when a handler is registered.
            if self.sig_handlers.get(_SIGFPE):
                self._sig_pending = (_SIGFPE, int(addr))
                mu.emu_stop()
            else:
                self.trace.append(f"unicorn stop: divide by zero @ {addr:#x}")
                mu.emu_stop()
            return
        if size > 15:
            # Unicorn quirk under self-modifying code: the code hook can fire
            # with a garbage size and the run then stops silently instead of
            # raising UC_ERR_INSN_INVALID for the now-invalid instruction.
            # Model exactly what the hardware would deliver for an invalid
            # opcode: #UD, i.e. SIGILL when a handler is registered.
            if self.sig_handlers.get(_SIGILL):
                self._sig_pending = (_SIGILL, int(addr))
                mu.emu_stop()
            else:
                self.trace.append(f"unicorn stop: invalid instruction @ {addr:#x}")
                mu.emu_stop()
            return
        if self._trace_i % max(PUMP_N_DEFAULT, 1) == 0 and len(self.trace_snapshots) < MAX_SNAPSHOTS:
            if self.is64:
                trace_regs = (
                    ("rax", self.r.UC_X86_REG_RAX),
                    ("rbx", self.r.UC_X86_REG_RBX),
                    ("rcx", self.r.UC_X86_REG_RCX),
                    ("rdx", self.r.UC_X86_REG_RDX),
                    ("rsi", self.r.UC_X86_REG_RSI),
                    ("rdi", self.r.UC_X86_REG_RDI),
                    ("rbp", self.r.UC_X86_REG_RBP),
                    ("rsp", self.r.UC_X86_REG_RSP),
                    ("r8", self.r.UC_X86_REG_R8),
                    ("r9", self.r.UC_X86_REG_R9),
                    ("r10", self.r.UC_X86_REG_R10),
                    ("r11", self.r.UC_X86_REG_R11),
                    ("r12", self.r.UC_X86_REG_R12),
                    ("r13", self.r.UC_X86_REG_R13),
                    ("r14", self.r.UC_X86_REG_R14),
                    ("r15", self.r.UC_X86_REG_R15),
                    ("rip", self.r.UC_X86_REG_RIP),
                )
            else:
                trace_regs = (
                    ("eax", self.r.UC_X86_REG_EAX),
                    ("ebx", self.r.UC_X86_REG_EBX),
                    ("ecx", self.r.UC_X86_REG_ECX),
                    ("edx", self.r.UC_X86_REG_EDX),
                    ("esi", self.r.UC_X86_REG_ESI),
                    ("edi", self.r.UC_X86_REG_EDI),
                    ("ebp", self.r.UC_X86_REG_EBP),
                    ("esp", self.r.UC_X86_REG_ESP),
                    ("eip", self.r.UC_X86_REG_EIP),
                )
            regs = {name: int(mu.reg_read(const)) for name, const in trace_regs}
            sp = int(self._sp())
            try:
                stack_blob = bytes(mu.mem_read(sp, STACK_SCAN_WORDS * self.ptr))
                stack_words = [
                    int.from_bytes(stack_blob[i : i + self.ptr], "little")
                    for i in range(0, len(stack_blob) - self.ptr + 1, self.ptr)
                    if int.from_bytes(stack_blob[i : i + self.ptr], "little")
                ]
            except _uc.UcError:
                stack_words = []
            heap_used = max(self.heap - _HEAP_BASE, 0)
            try:
                n_data = min(heap_used, DATA_SCAN_BYTES)
                data_blob = bytes(mu.mem_read(_HEAP_BASE, n_data)) if n_data else b""
                data_words = [
                    int.from_bytes(data_blob[i : i + self.ptr], "little")
                    for i in range(0, len(data_blob) - self.ptr + 1, self.ptr)
                    if int.from_bytes(data_blob[i : i + self.ptr], "little")
                ]
            except _uc.UcError:
                data_words = []
            dangling = self.trace_tracker.scan(regs, stack_words, data_words)
            self.trace_snapshots.append(
                build_unicorn_snapshot(
                    ts=time.time(),
                    regs=regs,
                    sp=sp,
                    stack_top=_STACK_BASE,
                    entry_name="entry",
                    heap_rows=self.trace_tracker.heap(),
                    regions=[
                        {"lo": hex(_STACK_BASE - _STACK_SIZE), "hi": hex(_STACK_BASE), "path": "[stack]"},
                        {"lo": hex(_HEAP_BASE), "hi": hex(_HEAP_BASE + _HEAP_SIZE), "path": "[heap]"},
                    ],
                    dangling=dangling,
                )
            )
        name = self.plt.get(addr)
        via_dlsym = False
        if name is None:
            name = self.dlsym_stubs.get(addr)
            via_dlsym = name is not None
        if name is None:
            return
        self._plt_addr = addr
        handler = getattr(self, f"_lib_{name}", None)
        if via_dlsym:
            # The callee was recovered at runtime through dlsym and
            # never appears in the static import surface.
            self.trace.append(f"call {name}() [dlsym]")
            handler()
        else:
            self.trace.append(f"call {name}()" if handler else f"call {name}() [stubbed 0]")
            if handler:
                handler()
            else:
                self._ret(0)

    def _alloc(self, n: int) -> int:
        a = self.heap
        rounded = (n + 15) & ~15
        self.heap += rounded
        self.trace_tracker.on_alloc(a, a + rounded, f"malloc:{n}")
        return a

    def _lib_malloc(self):
        self._ret(self._alloc(self._arg(0)))

    def _lib_calloc(self):
        n = self._arg(0) * self._arg(1)
        a = self._alloc(n)
        self.mu.mem_write(a, b"\x00" * n)
        self._ret(a)

    def _lib_realloc(self):
        self._ret(self._arg(0) or self._alloc(self._arg(1)))

    def _lib_free(self):
        self.trace_tracker.on_free(self._arg(0))
        self._ret(0)

    def _lib_memset(self):
        s, c, n = self._arg(0), self._arg(1), self._arg(2)
        self.mu.mem_write(s, bytes([c & 0xFF]) * n)
        self._ret(s)

    def _lib_memcpy(self):
        d, s, n = self._arg(0), self._arg(1), self._arg(2)
        self.mu.mem_write(d, bytes(self.mu.mem_read(s, n)))
        self._ret(d)

    _lib_memmove = _lib_memcpy

    def _lib_strcpy(self):
        d, s = self._arg(0), self._arg(1)
        self.mu.mem_write(d, self._cstr(s) + b"\x00")
        self._ret(d)

    def _lib_strncpy(self):
        d, s, n = self._arg(0), self._arg(1), self._arg(2)
        self.mu.mem_write(d, (self._cstr(s) + b"\x00" * n)[:n])
        self._ret(d)

    def _lib_strcat(self):
        d, s = self._arg(0), self._arg(1)
        self.mu.mem_write(d + len(self._cstr(d)), self._cstr(s) + b"\x00")
        self._ret(d)

    def _lib_strlen(self):
        self._ret(len(self._cstr(self._arg(0))))

    def _lib_strcspn(self):
        s, reject = self._cstr(self._arg(0)), set(self._cstr(self._arg(1)))
        n = 0
        for byte in s:
            if byte in reject:
                break
            n += 1
        self._ret(n)

    def _ev_cmp(self, fn: str, a: bytes, b: bytes, result: int) -> None:
        """Record one cmp_value row (stub-gated; add() never raises)."""
        self.evidence.add(
            {
                "kind": "cmp_value",
                "addr": self._plt_addr,
                "value": {
                    "a": a.decode("utf-8", "replace"),
                    "b": b.decode("utf-8", "replace"),
                    "result": result,
                },
                "note": fn,
                "ts": time.time(),
            }
        )

    def _lib_strcmp(self):
        a, b = self._cstr(self._arg(0)), self._cstr(self._arg(1))
        result = _bytecmp(a, b)
        self._ev_cmp("strcmp", a, b, result)
        self._ret(result)

    def _lib_strncmp(self):
        n = self._arg(2)
        a, b = self._cstr(self._arg(0))[:n], self._cstr(self._arg(1))[:n]
        result = _bytecmp(a, b)
        self._ev_cmp("strncmp", a, b, result)
        self._ret(result)

    def _lib_memcmp(self):
        n = self._arg(2)
        a = bytes(self.mu.mem_read(self._arg(0), n))
        b = bytes(self.mu.mem_read(self._arg(1), n))
        result = _bytecmp(a, b)
        self._ev_cmp("memcmp", a, b, result)
        self._ret(result)

    def _lib_strdup(self):
        # strdup materializes its source string in fresh heap storage,
        # so a flag-shaped buffer that only ever existed as a strdup source is
        # captured by the post-run sweep instead of crashing the run.
        s = self._cstr(self._arg(0))
        addr = self._alloc(len(s) + 1)
        self.mu.mem_write(addr, s + b"\x00")
        self._ret(addr)

    def _lib_memchr(self):
        # memchr scans bounded like memcmp's reads; a hit returns a
        # pointer into the scanned buffer so byte-loop callers keep running.
        s, c, n = self._arg(0), self._arg(1) & 0xFF, min(self._arg(2), _SWEEP_READ_CAP)
        if not s or not n:
            self._ret(0)
            return
        blob = bytes(self.mu.mem_read(s, n))
        idx = blob.find(bytes([c]))
        self._ret(s + idx if idx >= 0 else 0)

    def _lib_puts(self):
        self.stdout += self._cstr(self._arg(0)) + b"\n"
        self._ret(1)

    def _lib_dlsym(self):
        # API-hash resolution: hand back a per-name fake address whose
        # on_code hook dispatches to the matching built-in libc handler, so a
        # flag path through a hash-resolved pointer is named and executed.
        # Only names with a built-in handler resolve; everything else stays NULL.
        name = self._cstr(self._arg(1)).decode("latin-1", "replace")
        if name and getattr(self, f"_lib_{name}", None) is not None:
            addr = _DLSYM_STUB_BASE + 0x10 * len(self.dlsym_stubs)
            self.dlsym_stubs[addr] = name
            self.trace.append(f'dlsym("{name}") -> resolved')
            self._ret(addr)
        else:
            self.trace.append(f'dlsym("{name}") -> NULL')
            self._ret(0)

    def _lib_fputs(self):
        self.stdout += self._cstr(self._arg(0))
        self._ret(1)

    def _lib___libc_start_main(self):
        # glibc startup calls main and never returns. __libc_start_main
        # is imported through a GLOB_DAT reloc (no .rela.plt slot), so the loader
        # reports no PLT address for it and _start's call jumped into unrelocated
        # GOT bytes, killing emulation inside the ELF header before any capture
        # hook could fire. Route execution to main; main's own ret lands on the
        # FAKE_RET sentinel so emu_start stops exactly like a direct-main run.
        main_ptr, argc, argv = self._arg(0), self._arg(1), self._arg(2)
        if not main_ptr:
            self._ret(0)
            return
        sp = self._sp() + self.ptr  # drop the pushed return address
        self.mu.mem_write(sp, _FAKE_RET.to_bytes(self.ptr, "little"))
        self.mu.reg_write(self.r.UC_X86_REG_RSP if self.is64 else self.r.UC_X86_REG_ESP, sp)
        if self.is64:
            # SysV: main(argc, argv, envp) receives __libc_start_main's own
            # rsi/rdx. envp is not modeled (getenv-style handlers return 0) and
            # argv is passed through unsynthesized, matching direct-main runs.
            self.mu.reg_write(self.r.UC_X86_REG_RDI, argc)
            self.mu.reg_write(self.r.UC_X86_REG_RSI, argv)
            self.mu.reg_write(self.r.UC_X86_REG_RDX, 0)
        self.mu.reg_write(self.r.UC_X86_REG_RIP if self.is64 else self.r.UC_X86_REG_EIP, main_ptr)
        self.trace.append(f"__libc_start_main -> main @ {main_ptr:#x}")

    def _lib_printf(self):
        fmt = self._cstr(self._arg(0))
        if b"%s" in fmt:
            fmt = fmt.replace(b"%s", self._cstr(self._arg(1)), 1)
        self.stdout += fmt
        self._ret(len(fmt))

    def _lib_write(self):
        _fd, buf, n = self._arg(0), self._arg(1), self._arg(2)
        self.stdout += bytes(self.mu.mem_read(buf, n))
        self._ret(n)

    def _lib_read(self):
        _fd, buf, n = self._arg(0), self._arg(1), self._arg(2)
        take, self.stdin = self.stdin[:n], self.stdin[n:]
        self.mu.mem_write(buf, bytes(take))
        self._ret(len(take))

    def _lib_fgets(self):
        buf, n = self._arg(0), self._arg(1)
        nl = self.stdin.find(b"\n")
        cut = (nl + 1) if 0 <= nl < n - 1 else n - 1
        take, self.stdin = self.stdin[:cut], self.stdin[cut:]
        self.mu.mem_write(buf, bytes(take) + b"\x00")
        self._ret(buf)

    def _lib_getchar(self):
        # Byte-loop primitives (getchar/fgetc/getc/_IO_getc). One byte
        # per call so an inline-compare loop consumes stdin exactly like the
        # real run; EOF is -1, which _ret masks into the full register.
        if not self.stdin:
            self._ret(-1)
            return
        ch = self.stdin[0]
        del self.stdin[0:1]
        self._ret(ch)

    _lib_fgetc = _lib_getchar
    _lib_getc = _lib_getchar
    _lib__IO_getc = _lib_getchar

    def _lib_getline(self):
        # POSIX getline(&lineptr, &n, stream) grows the caller's
        # buffer through the caller's own pointers, so repeated calls reuse the
        # same storage shape as the real libc. EOF with nothing consumed -> -1.
        lineptr_p, n_p = self._arg(0), self._arg(1)
        nl = self.stdin.find(b"\n")
        cut = nl + 1 if nl >= 0 else len(self.stdin)
        take = bytes(self.stdin[:cut])
        if not take:
            self._ret(-1)
            return
        del self.stdin[:cut]
        try:
            buf = int.from_bytes(self.mu.mem_read(lineptr_p, self.ptr), "little")
            cap = int.from_bytes(self.mu.mem_read(n_p, self.ptr), "little")
        except _uc.UcError:
            self._ret(-1)
            return
        need = len(take) + 1
        if not buf or cap < need:
            buf = self._alloc(need)
            self.mu.mem_write(lineptr_p, buf.to_bytes(self.ptr, "little"))
            self.mu.mem_write(n_p, need.to_bytes(self.ptr, "little"))
        self.mu.mem_write(buf, take + b"\x00")
        self._ret(len(take))

    _lib___getdelim = _lib_getline

    def _lib_fread(self):
        # ReadFile-style block consumption; bounded like every read
        # the sandbox models.
        buf, size, nmemb = self._arg(0), self._arg(1), self._arg(2)
        n = size * nmemb
        if not buf or n <= 0:
            self._ret(0)
            return
        n = min(n, _SWEEP_READ_CAP)
        take, self.stdin = self.stdin[:n], self.stdin[n:]
        self.mu.mem_write(buf, bytes(take))
        self._ret(len(take) // size if size else 0)

    def _lib__ZStrsIcSt11char_traitsIcESaIcEERSt13basic_istreamIT_T0_ES7_RNSt7__cxx1112basic_stringIS4_S5_T1_EE(self):
        # libstdc++ operator>>(istream&, std::string&): extract one
        # whitespace-delimited token from stdin into the string's SSO buffer
        # (obj+0 data ptr, obj+8 length, obj+16 local buf) so C++ targets reach
        # their real compare with the input in place. Tokens are capped at the
        # 15-byte SSO capacity: longer inputs would need heap allocation through
        # the string's allocator, which the sandbox does not model.
        sobj = self._arg(1)
        if not sobj:
            self._ret(self._arg(0))
            return
        m = re.match(rb"\S+", bytes(self.stdin))
        if not m:
            self._ret(self._arg(0))
            return
        take = m.group(0)[:15]
        del self.stdin[: len(m.group(0))]
        self.mu.mem_write(sobj, (sobj + 16).to_bytes(self.ptr, "little"))
        self.mu.mem_write(sobj + 8, len(take).to_bytes(self.ptr, "little"))
        self.mu.mem_write(sobj + 16, take + b"\x00")
        self._ret(self._arg(0))

    def _string_store(self, sobj: int, data: bytes):
        # libstdc++ std::string layout {char* _M_p; size_t _M_length;
        # union { char _M_local_buf[16]; size_t _M_allocated_capacity; }}.
        # Short values stay in the SSO buffer (operator>> precedent); longer
        # ones materialize on the sandbox heap via the same bump allocator the
        # strdup model uses.
        if len(data) <= 15:
            self.mu.mem_write(sobj, (sobj + 16).to_bytes(self.ptr, "little"))
            self.mu.mem_write(sobj + 8, len(data).to_bytes(self.ptr, "little"))
            self.mu.mem_write(sobj + 16, data + b"\x00")
            return
        buf = self._alloc(len(data) + 1)
        self.mu.mem_write(buf, data + b"\x00")
        self.mu.mem_write(sobj, buf.to_bytes(self.ptr, "little"))
        self.mu.mem_write(sobj + 8, len(data).to_bytes(self.ptr, "little"))
        self.mu.mem_write(sobj + 16, len(data).to_bytes(self.ptr, "little"))

    def _lib__ZNSt14basic_ifstreamIcSt11char_traitsIcEEC1EPKcSt13_Ios_Openmode(self):
        # basic_ifstream(const char*, openmode). The stream object is
        # recorded as open (serving the staged flag file's content) only when
        # the requested path is one of the modeled flag-file conventions;
        # anything else stays closed, which is the honest sandbox answer for an
        # unmodeled path. With no staged value there is nothing to serve and
        # the stream stays closed too (vanilla is_open()==0 behavior).
        obj, name_p = self._arg(0), self._arg(1)
        name = self._cstr(name_p, cap=256) if name_p else b""
        if self.staged_flag is not None and name in _IFSTREAM_FLAG_PATHS:
            self._ifstream[obj] = self.staged_flag
            self._ifstream_off[obj] = 0
            self.trace.append(f"ifstream({name.decode('latin-1')}) modeled: serving staged flag content")
        else:
            self._ifstream.pop(obj, None)
            self._ifstream_off.pop(obj, None)
            shown = name.decode("latin-1") if name else "<unavailable>"
            self.trace.append(f"ifstream({shown}) modeled: not a modeled flag path (stream stays closed)")
        self._ret(obj)

    def _lib__ZNSt14basic_ifstreamIcSt11char_traitsIcEE7is_openEv(self):
        obj = self._arg(0)
        self._ret(1 if obj in self._ifstream else 0)

    def _lib__ZNSt14basic_ifstreamIcSt11char_traitsIcEE5closeEv(self):
        obj = self._arg(0)
        self._ifstream.pop(obj, None)
        self._ifstream_off.pop(obj, None)
        self._ret(obj)

    def _lib__ZNSt14basic_ifstreamIcSt11char_traitsIcEED1Ev(self):
        obj = self._arg(0)
        self._ifstream.pop(obj, None)
        self._ifstream_off.pop(obj, None)
        self._ret(obj)

    def _lib__ZSt7getlineIcSt11char_traitsIcESaIcEERSt13basic_istreamIT_T0_ES7_RNSt7__cxx1112basic_stringIS4_S5_T1_EE(
        self,
    ):
        # std::getline(istream&, std::string&): serve one newline-
        # delimited line of the staged flag content into the string, consuming
        # per stream object like the real ifstream would. Untracked (closed)
        # streams produce an empty line instead of fabricating content.
        istream, sobj = self._arg(0), self._arg(1)
        content = self._ifstream.get(istream)
        line = b""
        if content is not None:
            off = self._ifstream_off.get(istream, 0)
            nl = content.find(b"\n", off)
            if nl == -1:
                line = content[off:]
                self._ifstream_off[istream] = len(content)
            else:
                line = content[off:nl]
                self._ifstream_off[istream] = nl + 1
            self.trace.append(f"ifstream getline modeled: served {len(line)} bytes of staged content")
        else:
            self.trace.append("ifstream getline modeled: stream not open (empty line)")
        if sobj:
            self._string_store(sobj, line)
        self._ret(istream)

    def _lib__ZStlsISt11char_traitsIcEERSt13basic_ostreamIcT_ES5_PKc(self):
        # libstdc++ operator<<(ostream&, const char*): the prompt and
        # result prints of C++ targets ride the same stdout capture as puts.
        self.stdout += self._cstr(self._arg(1))
        self._ret(self._arg(0))

    def _lib_rand(self):
        value = 0
        if self._real_libc is not None:
            try:
                value = self._real_libc.rand()
            except (OSError, AttributeError, ctypes.ArgumentError):
                self._real_libc = None
        self._ret(value)

    def _lib_srand(self):
        if self._real_libc is not None:
            try:
                self._real_libc.srand(self._arg(0) & 0xFFFFFFFF)
            except (OSError, AttributeError, ctypes.ArgumentError):
                self._real_libc = None
        self._ret(0)

    def _lib_atoi(self):
        try:
            self._ret(int(self._cstr(self._arg(0)).strip() or b"0"))
        except ValueError:
            self._ret(0)

    _lib_strtol = _lib_atoi

    def _lib_sigaction(self):
        # sigaction's second argument points at a struct sigaction
        # whose first 8 bytes hold the handler (the sa_handler/sa_sigaction
        # union) and whose sa_flags live at +136 (SA_SIGINFO = 4). The old
        # model stored the struct pointer itself as the handler, which only
        # ever worked because skip-modeling never executed the stored value.
        # Deref the struct; an unmapped pointer falls back to treating the
        # argument as a raw handler address so nothing registered is lost.
        sig = self._arg(0) & 0xFF
        act = self._arg(1)
        handler = act
        try:
            handler = int.from_bytes(self.mu.mem_read(act, 8), "little")
        except _uc.UcError:
            pass
        if handler:
            self.sig_handlers[sig] = handler
        else:
            self.sig_handlers.pop(sig, None)  # SIG_DFL-style clear
        self._ret(0)

    def _lib_signal(self):
        # signal(2) passes the handler address directly in rsi (no struct).
        sig = self._arg(0) & 0xFF
        handler = self._arg(1)
        if handler:
            self.sig_handlers[sig] = handler
        else:
            self.sig_handlers.pop(sig, None)
        self._ret(0)

    def _scan_ws(self):
        i = 0
        while i < len(self.stdin) and self.stdin[i : i + 1] in b" \t\r\n":
            i += 1
        del self.stdin[:i]

    def _lib_scanf(self):
        # Multi-spec format consumption (%x/%d/%i/%u numeric and %s
        # strings), keeping the single-numeric-spec behavior byte-identical to
        # the original single-spec version. Unsupported specs consume nothing (_ret(0)).
        fmt = self._cstr(self._arg(0))
        if b"%%" in fmt:
            self._ret(0)
            return
        specs = []
        pos = 0
        for m in _SCAN_SPEC_RE.finditer(fmt):
            if b"%" in fmt[pos : m.start()]:
                self._ret(0)
                return
            specs.append(m)
            pos = m.end()
        if not specs or b"%" in fmt[pos:]:
            self._ret(0)
            return
        argi = 1
        count = 0
        for spec in specs:
            conv = spec.group(2)
            width = int(spec.group(1)) if spec.group(1) else 0
            self._scan_ws()
            if conv == b"s":
                pat = rb"\S+"
            elif conv == b"x":
                pat = rb"[-+]?[0-9a-fA-F]+"
            else:
                pat = rb"[-+]?[0-9]+"
            m = re.match(pat, bytes(self.stdin))
            if not m:
                break
            text = m.group(0)[:width] if width else m.group(0)
            if conv == b"s":
                text = text[:_SCAN_VALUE_CHARS]
                self.mu.mem_write(self._arg(argi), text + b"\x00")
            else:
                try:
                    value = int(text, 16 if conv == b"x" else 10)
                except ValueError:
                    break
                self.mu.mem_write(self._arg(argi), (value & 0xFFFFFFFF).to_bytes(4, "little"))
            self.stdin = self.stdin[len(m.group(0)) :]
            argi += 1
            count += 1
        self._ret(count)

    _lib___isoc99_scanf = _lib_scanf
