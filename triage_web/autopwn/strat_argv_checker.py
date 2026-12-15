from __future__ import annotations

import re
import time
from dataclasses import dataclass, field

from triage_web.autopwn import runner
from triage_web.autopwn.strat_emulate import (
    _FAKE_RET,
    _HEAP_BASE,
    _HEAP_SIZE,
    _STACK_BASE,
    _STACK_SIZE,
    HAS_UNICORN,
    _EmuState,
    _iter_load_segments,
    _plt_targets,
    _resolve_func,
)
from triage_web.loader import BinaryLoader

try:
    import unicorn as _uc
    import unicorn.x86_const as _x86
except ImportError:
    _uc = None
    _x86 = None

SUCCESS_WORDS = ("correct", "congrat", "well done", "success", "win")
MAX_POS = 48
FILL = "A"
MAX_INSNS = 300_000
SCANF_WS = b" \t\r\n"
PRINTABLE = list(range(0x21, 0x7F))


@dataclass
class ArgvCheckerResult:
    ok: bool
    flag: str | None = None
    answer: str = ""
    reason: str = ""
    log: list[str] = field(default_factory=list)


def _looks_success(data: bytes, flag_pattern: str | None = None) -> bool:
    s = data.decode("utf-8", "ignore").lower()
    if any(w in s for w in SUCCESS_WORDS):
        return True
    if flag_pattern:
        return bool(re.search(flag_pattern, data.decode("utf-8", "ignore")))
    return bool(runner.extract_flags(data, flag_pattern))


class _CheckerState(_EmuState):
    def __init__(self, mu, r, is64, ptr, stdin: bytearray, plt: dict[int, str]):
        super().__init__(mu, r, is64, ptr, stdin, plt)
        self.counts: dict[int, int] = {}
        self._last_out = 0

    def on_code(self, mu, addr, size, user):
        super().on_code(mu, addr, size, user)
        self.counts[addr] = self.counts.get(addr, 0) + 1
        if len(self.stdout) != self._last_out:
            self._last_out = len(self.stdout)
            if _looks_success(bytes(self.stdout)):
                mu.emu_stop()

    def _lib_scanf(self):
        fmt = self._cstr(self._arg(0))
        m = re.match(rb"%(\d*)s", fmt)
        if m and fmt.count(b"%") == 1:
            width = int(m.group(1) or b"0") or 4096
            buf = self._arg(1)
            s = bytes(self.stdin)
            i = 0
            while i < len(s) and s[i] in SCANF_WS:
                i += 1
            j = i
            while j < len(s) and s[j] not in SCANF_WS and j - i < width - 1:
                j += 1
            self.mu.mem_write(buf, s[i:j] + b"\x00")
            self.stdin = bytearray(s[j:])
            self._ret(1)
            return
        super()._lib_scanf()

    _lib___isoc99_scanf = _lib_scanf

    def _lib_getchar(self):
        ch = bytes(self.stdin[:1])
        self.stdin = self.stdin[1:]
        self._ret(ch[0] if ch else 0xFFFFFFFFFFFFFFFF)

    def _lib_setvbuf(self):
        self._ret(0)

    _lib_fflush = _lib_setvbuf


def _run_candidate(ldr, run, payload: bytes) -> tuple[int, bytes]:
    info = ldr.get_info()
    is64 = info["bits"] == 64
    mu = _uc.Uc(_uc.UC_ARCH_X86, _uc.UC_MODE_64 if is64 else _uc.UC_MODE_32)
    r = _x86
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
    r64 = is64
    sp = _STACK_BASE - 0x1000
    mu.reg_write(r.UC_X86_REG_RSP if r64 else r.UC_X86_REG_ESP, sp)
    state = _CheckerState(mu, r, r64, 8 if r64 else 4, bytearray(payload), _plt_targets(ldr))
    mu.hook_add(_uc.UC_HOOK_CODE, state.on_code)
    mu.hook_add(_uc.UC_HOOK_MEM_UNMAPPED, state.on_unmapped)
    sp -= 8 if r64 else 4
    mu.mem_write(sp, _FAKE_RET.to_bytes(8 if r64 else 4, "little"))
    mu.reg_write(r.UC_X86_REG_RSP if r64 else r.UC_X86_REG_ESP, sp)
    try:
        mu.emu_start(run, _FAKE_RET, count=MAX_INSNS)
    except _uc.UcError:
        pass
    return max(state.counts.values(), default=0), bytes(state.stdout), dict(state.counts)


def _char_order() -> list[str]:
    pri = "etaoinshrdlcumwfgypbvkjxqz_0123456789"
    seen = set(pri)

    def rank(c: str) -> tuple[int, int]:
        low = c.lower()
        if c in pri:
            return (0, pri.index(c))
        if low in seen:
            return (1, pri.index(low))
        return (2, ord(c))

    return sorted((chr(k) for k in PRINTABLE), key=rank)


def _brute_positions(
    run_fn,
    *,
    flag_pattern: str | None,
    max_positions: int,
    deadline: float,
    log: list[str],
) -> tuple[str, str | None]:
    answer = ""
    flag = None
    for pos in range(max_positions):
        if time.monotonic() > deadline:
            log.append(f"deadline at position {pos}")
            break
        prog0, out0, base = run_fn((answer + FILL * 128).encode() + b"\n")
        if _looks_success(out0, flag_pattern):
            break
        chosen = ""
        best_prog = prog0
        best_diff = 0
        for c in _char_order():
            cand = answer + c + FILL * 128
            prog, out, counts = run_fn(cand.encode() + b"\n")
            if _looks_success(out, flag_pattern):
                chosen = c
                flags = runner.extract_flags(out, flag_pattern)
                if flags:
                    flag = flags[0]
                break
            diff = _counts_diff(base, counts)
            if diff > best_diff or (diff == best_diff and prog > best_prog and diff):
                best_diff = diff
                best_prog = prog
                chosen = c
        if not chosen:
            log.append(f"no candidate advances past position {pos} (prog={prog0}, diff={best_diff})")
            break
        answer += chosen
        log.append(f"position {pos}: {chosen!r} (prog {prog0} -> {best_prog}, branch diff {best_diff})")
    return answer, flag


def _counts_diff(base: dict[int, int], counts: dict[int, int]) -> int:
    total = 0
    for addr in set(base) | set(counts):
        total += abs(counts.get(addr, 0) - base.get(addr, 0))
    return total


def solve_argv_checker(
    path: str,
    flag_pattern: str | None = None,
    *,
    timeout: float = 120.0,
    max_positions: int = MAX_POS,
) -> ArgvCheckerResult:
    t0 = time.monotonic()
    kind = runner.target_kind(path)
    if kind != "elf":
        return ArgvCheckerResult(False, reason=f"not an elf target ({kind})")
    if not HAS_UNICORN or _uc is None:
        return ArgvCheckerResult(False, reason="unicorn not installed")
    ldr = BinaryLoader(path)
    try:
        info = ldr.get_info()
        if info["format"] != "ELF" or info["arch"] != "x86_64":
            return ArgvCheckerResult(False, reason=f"need x86_64 ELF, got {info['arch']} {info['format']}")
        plt = _plt_targets(ldr)
        if not ({"scanf", "__isoc99_scanf"} & set(plt.values())):
            return ArgvCheckerResult(False, reason="no scanf PLT stub; not an inline-checker stdin binary")
        start = _resolve_func(ldr, "main")
        if start is None:
            return ArgvCheckerResult(False, reason="main not resolvable; cannot emulate")
        log = [f"emulating main @ {start:#x}"]

        def run_fn(data: bytes) -> tuple[int, bytes]:
            return _run_candidate(ldr, start, data)

        answer, flag = _brute_positions(
            run_fn, flag_pattern=flag_pattern, max_positions=max_positions, deadline=t0 + timeout, log=log
        )
        if not answer:
            return ArgvCheckerResult(
                False, answer="", reason="no position solved; checker loop not observable", log=log
            )
        if flag is None:
            candidates = [answer, answer + "}"]
            out = b""
            confirmed = False
            for cand in candidates:
                p = runner.run_target(path, stdin=(cand + "\n").encode(), timeout=10.0)
                out = (p.stdout or b"") + (p.stderr or b"")
                flags = runner.extract_flags(out, flag_pattern)
                if flags:
                    flag = flags[0]
                    confirmed = True
                    break
                if _looks_success(out, flag_pattern):
                    confirmed = True
                    break
            if not confirmed:
                return ArgvCheckerResult(
                    False,
                    answer=answer,
                    reason=f"emulated answer {answer!r} not confirmed against the real target (out={out[:120]!r})",
                    log=log,
                )
        log.append(f"answer={answer!r} in {time.monotonic() - t0:.1f}s")
        return ArgvCheckerResult(True, flag=flag, answer=answer, reason=f"solved {len(answer)} position(s)", log=log)
    finally:
        ldr.close()
