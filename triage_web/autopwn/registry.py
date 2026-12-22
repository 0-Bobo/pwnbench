from __future__ import annotations

import json
import multiprocessing
import os
import queue
import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from triage_web.analysis import find_win_functions, has_win_name
from triage_web.autopwn.attempt import Attempt
from triage_web.autopwn.evidence import KIND_TARGETS, flag_shaped
from triage_web.loader import BinaryLoader

_BOF_SINKS = {"gets", "strcpy", "strcat", "sprintf", "scanf", "read", "recv", "fread", "fgets", "memcpy"}
_FMT_FUNCS = {"printf", "fprintf", "sprintf", "snprintf", "vprintf", "vfprintf", "syslog", "vsnprintf"}
_NET_FUNCS = {"socket", "bind", "listen", "accept", "recv", "send"}
_INPUT_FUNCS = {"scanf", "gets", "fgets", "read", "getchar", "__isoc99_scanf", "fread"}
_CMP_FUNCS = {"strcmp", "strncmp", "memcmp", "strstr"}


@dataclass
class StratPlan:
    name: str
    score: int
    why: str


@dataclass(frozen=True)
class StaticView:
    path: str
    fmt: str
    arch: str
    bits: int
    imports: frozenset[str]
    func_names: frozenset[str]
    strings_lc: str
    wins: tuple[str, ...]
    smc_reason: str | None
    gnu_stack: str = ""
    capa: frozenset[str] = frozenset()
    companions: dict[str, str] = field(default_factory=dict)
    # Dynamic evidence ("triage-evidence/1" rows from evidence.py).
    # Additive default: every pre-existing constructor keeps its exact shape.
    evidence: tuple[dict, ...] = ()
    # One recon pass shares its probes across score functions
    # (see _probe_cached). Mutable by design even though the dataclass is
    # frozen: frozen blocks attribute assignment, not in-place dict updates.
    # compare=False keeps hashing/equality on the recon facts only.
    probe_cache: dict[str, Any] = field(default_factory=dict, compare=False)

    @property
    def x86(self) -> bool:
        return self.arch in ("x86", "x86_64")

    @property
    def has_win(self) -> bool:
        return bool(self.wins) or any(has_win_name(n) for n in self.func_names)

    @property
    def has_bof_sink(self) -> bool:
        return bool(self.imports & _BOF_SINKS)

    @property
    def has_fmt(self) -> bool:
        return bool(self.imports & _FMT_FUNCS)

    @property
    def is_net(self) -> bool:
        return bool(self.imports & _NET_FUNCS)

    @property
    def reads_input(self) -> bool:
        return bool(self.imports & _INPUT_FUNCS) or "password" in self.strings_lc or "enter" in self.strings_lc

    @property
    def checker_words(self) -> bool:
        words = ("correct", "wrong", "denied", "congrat", "flag", "password", "invalid")
        return any(w in self.strings_lc for w in words)

    @property
    def gnu_stack_rwe(self) -> bool:
        return bool(self.gnu_stack) and all(c in self.gnu_stack.upper() for c in "RWX")

    def capa_hit(self, *needles: str) -> bool:
        return any(any(n in cap for n in needles) for cap in self.capa)


def _looks_self_modifying(ldr: BinaryLoader) -> str | None:
    try:
        raw = bytes(ldr._raw)
    except Exception:  # pragma: no cover - loader always has _raw
        raw = b""
    if raw[:4] == b"\x7fELF" and len(raw) >= 16:
        if raw[6] != 1 or any(raw[9:16]):
            return "mangled ELF e_ident (anti-tooling)"
    for seg in ldr.get_segments():
        if seg["type"] == "PT_LOAD" and set(seg["flags"]) >= {"W", "X"}:
            return "writable+executable PT_LOAD segment"
    return None


def build_view(
    ldr: BinaryLoader,
    capa: frozenset[str] = frozenset(),
    companions: dict[str, str] | None = None,
    evidence: tuple[dict, ...] = (),
) -> StaticView:
    info = ldr.get_info()
    try:
        strings = "\n".join(ldr.get_strings(min_len=4)).lower()
    except Exception:  # pragma: no cover - get_strings has its own fallbacks
        strings = ""
    try:
        gnu_stack = next((s.get("flags", "") for s in ldr.get_segments() if s.get("type") == "PT_GNU_STACK"), "")
    except Exception:  # pragma: no cover - get_segments has its own fallbacks
        gnu_stack = ""
    return StaticView(
        path=str(getattr(ldr, "path", "")),
        fmt=info["format"],
        arch=info["arch"],
        bits=info["bits"],
        imports=frozenset(i["name"].split("@")[0] for i in ldr.get_imports()),
        func_names=frozenset(n for n, _ in ldr.get_functions()),
        strings_lc=strings,
        wins=tuple(find_win_functions(ldr)),
        smc_reason=_looks_self_modifying(ldr),
        gnu_stack=gnu_stack,
        capa=capa,
        companions=companions or {},
        evidence=evidence,
    )


def _probe_cached(view: StaticView, key: str, factory: Callable[[], Any]) -> Any:
    """Plan-pass probe memoization: each score function used to reopen the
    binary for its own recon (pie_probe / srop_probe / heap_probe / probe_pivot
    / _has_raw_syscalls / the fmt-sink sweep). Within one plan() pass a single
    probe per key is computed and shared; zero behavior change, recon-latency
    only. The cached value may be None (a genuine probe result), hence the
    membership test rather than a truthiness check."""
    cache = view.probe_cache
    if key in cache:
        return cache[key]
    value = factory()
    cache[key] = value
    return value


Scored = "tuple[int, str] | None"
ScoreFn = Callable[[StaticView], "tuple[int, str] | None"]
RunFn = Callable[["RunCtx"], Attempt]


@dataclass(frozen=True)
class RunCtx:
    path: str
    flag_pattern: str | None
    remaining: float
    companions: dict[str, str] = field(default_factory=dict)
    cancel: threading.Event | None = None
    remote: tuple[str, int] | None = None
    server_cmd: str | None = None
    args: tuple[str, ...] = ()
    stdin: str = ""


@dataclass(frozen=True)
class Strategy:
    name: str
    score: ScoreFn
    run: RunFn
    remote_capable: bool = False


def _score_smc(v: StaticView) -> tuple[int, str] | None:
    if v.smc_reason:
        return 90, f"{v.smc_reason}; try a static self-modifying-code unwrap first"
    if v.capa_hit("self-modifying", "unpack", "decrypt data", "packed"):
        return 62, "capa: unpacking / self-modifying behaviour, so try the SMC unwrap"
    return None


def _score_keygen(v: StaticView) -> tuple[int, str] | None:
    if v.has_win and (v.reads_input or v.checker_words):
        score = 84 if not v.x86 else 78
        return score, "win-style function + reads input; check for a hard-coded compare guard"
    return None


def _score_emulate(v: StaticView) -> tuple[int, str] | None:
    if v.x86 and v.fmt == "ELF" and not v.is_net:
        score = 55
        if not v.reads_input:
            score += 25
        if "flag" in v.strings_lc or "key" in v.strings_lc:
            score += 10
        return score, f"{v.arch} ELF, unicorn can run a function and scan memory"
    return None


def _score_uncalled_fn(v: StaticView) -> tuple[int, str] | None:
    if v.x86 and v.fmt == "ELF" and not v.is_net:
        return 50, "interactive binary; a flag-printing function may sit off the reachable call graph"
    return None


def _run_stdin_fuzz(ctx: RunCtx) -> Attempt:
    from triage_web.autopwn.strat_stdin_fuzz import solve_stdin_fuzz

    r = solve_stdin_fuzz(
        ctx.path,
        flag_pattern=ctx.flag_pattern,
        timeout=max(30.0, min(180.0, ctx.remaining)),
        args=ctx.args,
        stdin=ctx.stdin,
    )
    finding = f"recipe={r.recipe!r}" if r.recipe else None
    return Attempt("stdin_fuzz", r.ok, 0.0, _detail(finding, r.reason), r.flag)


def _score_stdin_fuzz(v: StaticView) -> tuple[int, str] | None:
    if v.fmt == "ELF" and v.x86 and not v.is_net and v.reads_input and not v.has_bof_sink:
        return 46, "stdin-driven menu; enumerate numeric input sequences against a staged dummy flag"
    return None


def _score_ret2win(v: StaticView) -> tuple[int, str] | None:
    if not v.has_win:
        return None
    sink = ", ".join(sorted(v.imports & _BOF_SINKS))
    strong = "overflow" in v.strings_lc or v.has_bof_sink
    base = 80 if strong else 40
    if v.is_net:  # pragma: no cover - needs a stripped networked binary with a recoverable win sym
        base -= 18
    if not v.x86:  # pragma: no cover - needs a non-x86 (e.g. SPARC) win-function fixture
        base -= 5
    why = "win-style function present" + (f" + overflow sink ({sink})" if strong else "; try a plain overflow")
    return base, why


def _score_uaf(v: StaticView) -> tuple[int, str] | None:
    if v.is_net and {"free", "getenv"} <= v.imports:  # pragma: no cover - needs a networked free()+getenv() fixture
        score = 74 if "flag" in v.strings_lc else 66
        return score, "networked service that free()s + getenv()s; check for a dangling-callback UAF"
    return None


def _fmt_sink_for(v: StaticView) -> int | None:
    """Detect an uncontrolled-printf sink for ELF targets of either PIE-ness.

    pie_leak.pie_probe() only sweeps PIE images, so non-PIE printf targets
    (checker-style binaries) run the same find_fmt_sink sweep directly; for PIE
    images this is exactly the address pie_probe computes. Memoized per view.
    """
    if "printf" not in v.imports:
        return None
    from triage_web.autopwn import pie_leak
    from triage_web.engine import Disassembler
    from triage_web.loader import BinaryLoader

    def _sweep() -> int | None:
        try:
            ldr = BinaryLoader(v.path)
        except Exception:
            return None
        try:
            imports = {i["name"].split("@")[0] for i in ldr.get_imports()}
            info = ldr.get_info()
            if info["format"] != "ELF" or info["arch"] not in ("x86", "x86_64"):
                return None
            try:
                disasm = Disassembler(arch=info["arch"], bits=info["bits"])
            except Exception:
                return None
            return pie_leak.find_fmt_sink(ldr, disasm, imports)
        except Exception:
            return None
        finally:
            ldr.close()

    return _probe_cached(v, "fmt_sink", _sweep)


def _score_format_string(v: StaticView) -> tuple[int, str] | None:
    # Tightened - fire on a DETECTED uncontrolled-format sink, not
    # merely on a printf import (the sweep is pie_leak.find_fmt_sink, the same
    # detector pie_probe uses for PIE images, memoized per view).
    if not (v.has_fmt and "printf" in v.imports):
        return None
    sink = _fmt_sink_for(v)
    if sink is None:
        return None
    return (
        70 if v.is_net else 45,
        f"uncontrolled printf format argument detected at {sink:#x}, likely a user-controlled format string"
        + (" on a socket" if v.is_net else ""),
    )


def _score_angr(v: StaticView) -> tuple[int, str] | None:
    if v.fmt in ("ELF", "PE") and (v.reads_input or v.checker_words):
        score = 60
        if v.bits == 32:  # pragma: no cover - needs a 32-bit checker fixture
            score += 8
        if v.is_net:  # pragma: no cover - needs a networked checker fixture
            score -= 20
        return score, "reads input + success/failure text that symbolic execution can invert"
    if v.fmt in ("ELF", "PE") and v.has_win and v.has_bof_sink:
        return 45, "win-style function + overflow sink but no stdin/checker text; try symbolic argv"
    return None


def _score_z3(v: StaticView) -> tuple[int, str] | None:
    if not v.reads_input:
        return None
    if v.capa_hit("checksum", "crc", "hash", "arithmetic", "encode data using xor"):
        return 68, "capa: arithmetic / checksum over input; solve the constraint with z3"
    if v.x86 and v.fmt in ("ELF", "PE"):
        return 42, "reads input + compares against a value; try a z3 constraint solve"
    return None


def _score_stackcmp(v: StaticView) -> tuple[int, str] | None:
    if v.x86 and v.fmt == "ELF" and v.has_bof_sink and not v.has_win:
        return 70, "stack overflow, no win function; an overflow may clobber a neighbouring constant-compare guard"
    return None


def _score_stack_leak(v: StaticView) -> tuple[int, str] | None:
    if v.x86 and v.fmt == "ELF" and v.gnu_stack_rwe and v.has_bof_sink:
        return 82, "executable stack (PT_GNU_STACK RWX) + overflow sink; leak a stack address and jump to shellcode"
    return None


def _score_ret2libc(v: StaticView) -> tuple[int, str] | None:
    if v.arch == "x86_64" and v.fmt == "ELF" and v.has_bof_sink and not v.has_win:
        if {"puts", "printf", "write"} & v.imports:
            return 65, "overflow sink, no win function, dynamically linked: leak + identify libc for a ret2libc chain"
    return None


def _score_pie_ret2libc(v: StaticView) -> tuple[int, str] | None:
    # The leak-and-compute variant of ret2libc, scored BELOW the
    # plain strategy so it only fires when plain ret2libc cannot build a
    # chain (remote PIE, no readable base).
    if not (v.arch == "x86_64" and v.fmt == "ELF" and v.has_bof_sink and not v.has_win):
        return None
    if not ({"puts", "printf", "write"} & v.imports) or not ({"printf", "vprintf"} & v.imports):
        return None
    if not v.reads_input:
        # the sweep is an input-driven format-string: an argv-only channel
        # cannot carry it
        return None
    from triage_web.autopwn import pie_leak

    probe = _probe_cached(v, "pie_probe", lambda: pie_leak.pie_probe(v.path))
    if probe is None or not probe.is_pie or probe.fmt_sink is None:
        return None
    return (
        63,
        "PIE target with a format-string sink and no static base: sweep %p leaks, cross-check the load "
        "base, then run the ret2libc chain rebased (fires only after plain ret2libc declines)",
    )


def _score_rop_syscall(v: StaticView) -> tuple[int, str] | None:
    if not (v.fmt == "ELF" and v.x86 and not v.has_win and not v.has_bof_sink and not v.reads_input):
        return None
    if not v.gnu_stack or v.gnu_stack_rwe:
        return None
    from triage_web.autopwn.strat_rop_syscall import _has_raw_syscalls

    if not _probe_cached(v, "raw_syscalls", lambda: _has_raw_syscalls(v.path)):
        return None
    return 77, "raw syscall instructions with no libc imports; build an open/read/write ROP chain"


def _score_srop(v: StaticView) -> tuple[int, str] | None:
    if not (v.arch == "x86_64" and v.fmt == "ELF" and v.has_bof_sink and not v.has_win):
        return None
    from triage_web.autopwn import strat_srop

    probe = _probe_cached(v, "srop_probe", lambda: strat_srop.srop_probe(v.path))
    if probe is None:
        return None
    _gad, binsh, pie = probe
    score = 74 if binsh is not None else 64
    why = (
        "SROP: syscall;ret + rax=15 setter with an overflow sink and no win function; "
        "a single rt_sigreturn frame drives execve('/bin/sh')"
    )
    if binsh is not None:
        why += f"; /bin/sh in image at {binsh:#x}"
    else:
        why += "; payload needs /bin/sh staged into a writable page first (write chain not built in this phase)"
    if pie:
        score -= 6
        why += "; static-PIE: gadget addresses need a leaked base at runtime"
    return score, why


_SECRET_CMP_FUNCS = {"strcmp", "strncmp", "memcmp"}


def _score_secretleak(v: StaticView) -> tuple[int, str] | None:
    if v.reads_input and "rand" in v.imports and (v.imports & _SECRET_CMP_FUNCS) and not v.has_win:
        return 75, "unseeded rand()-derived secret + string-compare checker; replay the real libc's rand() sequence"
    return None


def _score_brute(v: StaticView) -> tuple[int, str] | None:
    if v.fmt == "ELF" and v.x86 and v.reads_input and not v.has_win:
        return 30, "runnable checker with a pass/fail oracle; brute the key char-by-char"
    return None


def _score_argv_transform(v: StaticView) -> tuple[int, str] | None:
    if (
        v.x86
        and v.fmt == "ELF"
        and not v.is_net
        and not v.reads_input
        and not v.has_win
        and v.checker_words
        and v.imports & _CMP_FUNCS
    ):
        return 25, "argv[1]-style checker, no stdin input; brute per-position char sets under gdb (last resort)"
    return None


def _score_menu_ret2libc(v: StaticView) -> tuple[int, str] | None:
    if not (v.arch == "x86_64" and v.fmt == "ELF" and v.has_bof_sink and v.reads_input and not v.has_win):
        return None
    if not ({"fgets", "gets", "read"} & v.imports):
        return None
    if not ({"puts", "printf"} & v.imports):
        return None
    if not ({"scanf", "__isoc99_scanf"} & v.imports):
        return None
    if "%d" not in v.strings_lc and "%i" not in v.strings_lc and not _has_scanf_int_fmt(v):
        return None
    return 73, "overflow sink behind an stdin menu loop, no win; drive the menu protocol for a two-stage ret2libc"


def _has_scanf_int_fmt(v: StaticView) -> bool:
    try:
        with open(v.path, "rb") as handle:
            data = handle.read(2 * 1024 * 1024)
    except OSError:
        return False
    return re.search(rb"%[-0-9 ]{0,8}[di]", data) is not None


def _score_argv_checker(v: StaticView) -> tuple[int, str] | None:
    if not (v.x86 and v.fmt == "ELF" and not v.is_net and v.reads_input and v.checker_words and not v.has_win):
        return None
    if not ({"scanf", "__isoc99_scanf"} & v.imports):
        return None
    return 72, "stdin checker with inline per-character compares, no win; emulate and brute position by position"


_VM_STRING_HINTS = ("opcode", "bytecode", "unknown instruction", "interpreter")


def _score_vm(v: StaticView) -> tuple[int, str] | None:
    if "bytecode" not in v.companions:
        return None
    hint = next((h for h in _VM_STRING_HINTS if h in v.strings_lc), None)
    if hint is None:
        return None
    return 88, f"bytecode companion loaded + {hint!r} string hint; try the VM-interpreter decode"


def _score_vm_lift(v: StaticView) -> tuple[int, str] | None:
    # Embedded (XOR-obfuscated) bytecode for a known-profile stack VM.
    # Also fires when a bytecode companion exists (learned lift
    # interprets the companion in Python - no full-length emulation).
    if not (v.x86 and v.fmt == "ELF" and not v.is_net and not v.reads_input and not v.has_win and not v.has_bof_sink):
        return None
    if "bytecode" in v.companions:
        return 47, "bytecode companion loaded; learned stack-VM lift interprets it without emulation"
    from triage_web.autopwn.strat_vm_lift import bytecode_blobs

    if not bytecode_blobs(v.path):
        return None
    return 47, "ELF with an embedded bytecode-like data blob; known-profile stack-VM lift"


def _score_remote_quiz(_v: StaticView) -> tuple[int, str] | None:
    return None


def _detail(finding: str | None, reason: str) -> str:
    if finding is None:
        return reason
    return f"{finding} ({reason})" if reason else finding


def _run_smc(ctx: RunCtx) -> Attempt:
    from triage_web.autopwn.strat_smc import solve_smc

    r = solve_smc(ctx.path, timeout=min(60.0, max(20.0, ctx.remaining)), dynamic=True)
    detail = r.reason or "unwrapped SMC layer"
    if r.decoded_path:
        extra = ", anti-debug neutralised" if r.antidebug_patched else ""
        detail += f" [transform={r.transform!r}{extra}, decoded image: {r.decoded_path}]"
    if r.dump_path:
        detail += f" [dynamic dump: {r.dump_path}]"
    return Attempt("smc", bool(r.flag), 0.0, detail, r.flag, r.dump_path or r.decoded_path or "")


def _run_emulate(ctx: RunCtx) -> Attempt:
    from triage_web.autopwn.strat_emulate import emulate_for_flag

    r = emulate_for_flag(ctx.path, flag_pattern=ctx.flag_pattern)
    if r.flag and r.flag.encode() not in r.stdout:
        finding = f"flag recovered from emulated memory, never printed to stdout (stdout={r.stdout[:120]!r})"
    elif r.stdout:
        finding = f"stdout={r.stdout[:120]!r}"
    else:
        finding = None
    detail = _detail(finding, r.reason)
    # Surface differential-emulation notes (synthetic TLS wins) so the
    # divergence is visible wherever the attempt detail is shown. Scores and
    # plan ordering are untouched.
    notes = getattr(r, "notes", ()) or ()
    if notes:
        detail += " [" + "; ".join(notes) + "]"
    return Attempt("emulate", r.ok, 0.0, detail, r.flag)


def _run_uncalled_fn(ctx: RunCtx) -> Attempt:
    from triage_web.autopwn.strat_uncalled_fn import solve_uncalled_fn

    r = solve_uncalled_fn(ctx.path, flag_pattern=ctx.flag_pattern)
    finding = f"uncalled={len(r.uncalled)}, candidates={len(r.candidates)}" if r.uncalled or r.candidates else None
    return Attempt("uncalled_fn", r.ok, 0.0, _detail(finding, r.reason), r.flag)


def _run_angr(ctx: RunCtx) -> Attempt:
    from triage_web.autopwn.strat_angr import AngrResult

    angr_budget = min(90.0, ctx.remaining)
    budget = int(max(4000, angr_budget * 300))
    deadline = time.monotonic() + angr_budget
    r = solver_call(
        "triage_web.autopwn.strat_angr:solve_with_angr",
        AngrResult,
        cancel=ctx.cancel,
        budget=angr_budget,
        path=ctx.path,
        flag_pattern=ctx.flag_pattern,
        step_budget=budget,
        timeout=angr_budget,
    )
    tried_argv = False
    if not r.ok and not (ctx.cancel is not None and ctx.cancel.is_set()):
        remaining_for_argv = max(0.0, deadline - time.monotonic())
        r2 = solver_call(
            "triage_web.autopwn.strat_angr:solve_with_angr",
            AngrResult,
            cancel=ctx.cancel,
            budget=remaining_for_argv,
            path=ctx.path,
            flag_pattern=ctx.flag_pattern,
            step_budget=budget,
            use_argv=True,
            timeout=remaining_for_argv,
        )
        tried_argv = True
        if r2.ok:
            r = r2
    detail = r.reason or f"input={r.stdin!r} stdout={r.stdout[:160]!r}"
    if tried_argv and not r.ok:
        detail += " (also tried symbolic argv, no success)"
    elif tried_argv and r.ok:
        detail = f"[via symbolic argv] {detail}"
    return Attempt("angr", r.ok, 0.0, detail, r.flag, r.script, confidence=r.confidence)


def _run_keygen(ctx: RunCtx) -> Attempt:
    from triage_web.autopwn.strat_keygen import solve_keygen

    r = solve_keygen(ctx.path)
    finding = f"key={r.key!r} → {r.win} @ {r.win_addr:#x}" if r.key is not None else None
    return Attempt("keygen", bool(r.flag), 0.0, _detail(finding, r.reason), r.flag, "")


def _run_uaf(ctx: RunCtx) -> Attempt:
    from triage_web.autopwn.strat_uaf import solve_uaf

    endpoint = {"host": ctx.remote[0], "port": ctx.remote[1]} if ctx.remote is not None else {}
    if ctx.server_cmd is not None:
        endpoint["server_cmd"] = ctx.server_cmd
    r = solve_uaf(ctx.path, timeout=min(200.0, max(60.0, ctx.remaining)), **endpoint)
    finding = None
    if r.flag_func is not None:
        finding = f"a dangling callback at {r.flag_func:#x} is reachable after its backing struct is freed"
        if r.struct_size is not None:
            finding += f" (struct size {r.struct_size:#x})"
        finding += f", driven over a {'websocket' if r.websocket else 'TCP'} connection"
        if r.route != "unknown":
            route_desc = {"id": "an index/identifier", "fd": "a file descriptor", "ptr": "a raw pointer"}[r.route]
            finding += f"; its first argument is used as {route_desc}"
    return Attempt("uaf", bool(r.flag), 0.0, _detail(finding, r.reason), r.flag, r.script)


def _run_ret2win(ctx: RunCtx) -> Attempt:
    from triage_web.autopwn.strat_ret2win import solve_ret2win

    endpoint = {"host": ctx.remote[0], "port": ctx.remote[1]} if ctx.remote is not None else {}
    if ctx.server_cmd is not None:
        endpoint["server_cmd"] = ctx.server_cmd
    r = solve_ret2win(ctx.path, timeout=min(90.0, max(20.0, ctx.remaining)), **endpoint)
    parts = []
    if r.win_addr is not None:
        parts.append(f"win={r.win}@{r.win_addr:#x}")
    if r.offset is not None:
        parts.append(f"offset={r.offset}")
    finding = " ".join(parts) or None
    return Attempt("ret2win", r.ok, 0.0, _detail(finding, r.reason), r.flag, r.script)


def _run_stack_leak(ctx: RunCtx) -> Attempt:
    from triage_web.autopwn.strat_stack_leak import solve_stack_leak

    endpoint = {"host": ctx.remote[0], "port": ctx.remote[1]} if ctx.remote is not None else {}
    if ctx.server_cmd is not None:
        endpoint["server_cmd"] = ctx.server_cmd
    r = solve_stack_leak(
        ctx.path, flag_pattern=ctx.flag_pattern, timeout=min(90.0, max(20.0, ctx.remaining)), **endpoint
    )
    finding = f"{len(r.io_log)} exchange(s) with the target" if r.io_log else None
    return Attempt("stack_leak", r.ok, 0.0, _detail(finding, r.reason), r.flag)


def _run_stackcmp(ctx: RunCtx) -> Attempt:
    from triage_web.autopwn.strat_stackcmp import solve_stackcmp

    r = solve_stackcmp(ctx.path, timeout=min(20.0, max(10.0, ctx.remaining)), remote=ctx.remote)
    finding = f"buf_off={r.buf_off}, cmp_off={r.cmp_off}, const={r.const:#x}" if r.const is not None else None
    return Attempt("stackcmp", r.ok, 0.0, _detail(finding, r.reason), r.flag)


def _run_ret2libc(ctx: RunCtx) -> Attempt:
    from triage_web.autopwn.strat_ret2libc import solve_ret2libc

    endpoint = {"host": ctx.remote[0], "port": ctx.remote[1]} if ctx.remote is not None else {}
    if ctx.server_cmd is not None:
        endpoint["server_cmd"] = ctx.server_cmd
    r = solve_ret2libc(
        ctx.path, timeout=min(90.0, max(20.0, ctx.remaining)), companions=ctx.companions or None, **endpoint
    )
    parts = []
    if r.leak_fn:
        parts.append(f"leak={r.leak_fn}")
    if r.offset is not None:
        parts.append(f"offset={r.offset}")
    if r.libc_id:
        parts.append(f"libc={r.libc_id}")
    if r.bundled_libc:
        parts.append(f"bundled={r.bundled_libc}")
    if any(line.startswith("canary leaked:") for line in r.log):
        parts.append("canary=leaked")
    finding = " ".join(parts) or None
    return Attempt("ret2libc", r.ok, 0.0, _detail(finding, r.reason), r.flag, r.script)


def _run_pie_ret2libc(ctx: RunCtx) -> Attempt:
    from triage_web.autopwn.strat_ret2libc import solve_ret2libc

    endpoint = {"host": ctx.remote[0], "port": ctx.remote[1]} if ctx.remote is not None else {}
    if ctx.server_cmd is not None:
        endpoint["server_cmd"] = ctx.server_cmd
    r = solve_ret2libc(
        ctx.path,
        timeout=min(90.0, max(20.0, ctx.remaining)),
        companions=ctx.companions or None,
        pie_leak=True,
        **endpoint,
    )
    parts = []
    if r.leak_fn:
        parts.append(f"leak={r.leak_fn}")
    if r.offset is not None:
        parts.append(f"offset={r.offset}")
    if any(line.startswith("PIE load base:") for line in r.log):
        parts.append("pie=computed")
    if r.libc_id:
        parts.append(f"libc={r.libc_id}")
    if r.bundled_libc:
        parts.append(f"bundled={r.bundled_libc}")
    finding = " ".join(parts) or None
    return Attempt("pie_ret2libc", r.ok, 0.0, _detail(finding, r.reason), r.flag, r.script)


def _run_rop_syscall(ctx: RunCtx) -> Attempt:
    from triage_web.autopwn.strat_rop_syscall import solve_rop_syscall

    r = solve_rop_syscall(
        ctx.path,
        flag_pattern=ctx.flag_pattern,
        remote=ctx.remote,
        server_cmd=ctx.server_cmd,
        timeout=min(120.0, max(30.0, ctx.remaining)),
    )
    parts = []
    if r.gadgets:
        parts.append(f"gadgets={len(r.gadgets)}")
    if r.chain_path:
        parts.append(f"chain={r.chain_path}")
    finding = " ".join(parts) or None
    return Attempt("rop_syscall", r.ok, 0.0, _detail(finding, r.reason), r.flag, r.chain_path)


def _run_srop(ctx: RunCtx) -> Attempt:
    from triage_web.autopwn.strat_srop import solve_srop

    r = solve_srop(
        ctx.path,
        flag_pattern=ctx.flag_pattern,
        remote=ctx.remote,
        server_cmd=ctx.server_cmd,
        timeout=min(120.0, max(30.0, ctx.remaining)),
    )
    parts = []
    if r.gadgets:
        parts.append(f"gadgets={len(r.gadgets)}")
    if r.binsh_addr is not None:
        parts.append(f"binsh={r.binsh_addr:#x}")
    if r.frame_path:
        parts.append(f"frame={r.frame_path}")
    finding = " ".join(parts) or None
    return Attempt("srop", r.ok, 0.0, _detail(finding, r.reason), r.flag, r.frame_path)


def _run_format_string(ctx: RunCtx) -> Attempt:
    from triage_web.autopwn.strat_fmt import solve_format_string

    endpoint = {"host": ctx.remote[0], "port": ctx.remote[1]} if ctx.remote is not None else {}
    if ctx.server_cmd is not None:
        endpoint["server_cmd"] = ctx.server_cmd
    r = solve_format_string(ctx.path, timeout=min(60.0, max(15.0, ctx.remaining)), **endpoint)
    finding = f"leak={r.leak[:160]!r}" if r.leak else None
    return Attempt("format_string", r.ok, 0.0, _detail(finding, r.reason), r.flag, r.script)


def _run_argv_transform(ctx: RunCtx) -> Attempt:
    from triage_web.autopwn.strat_argv_transform import solve_argv_transform

    r = solve_argv_transform(ctx.path, ctx.flag_pattern)
    finding = (
        f"candidates={len(r.candidates)}, constrained={len(r.per_position)} position(s)"
        if r.candidates or r.per_position
        else None
    )
    return Attempt("argv_transform", r.ok, 0.0, _detail(finding, r.reason), r.flag)


def _run_z3(ctx: RunCtx) -> Attempt:
    from triage_web.autopwn.strat_z3 import Z3Result

    r = solver_call(
        "triage_web.autopwn.strat_z3:solve_z3",
        Z3Result,
        cancel=ctx.cancel,
        budget=60.0,
        path=ctx.path,
    )
    finding = f"key={r.key!r} → {r.win}" if r.key is not None else None
    return Attempt("z3", bool(r.flag), 0.0, _detail(finding, r.reason), r.flag, r.script)


# "spawn" avoids inheriting the parent's memory/fds: the parent is a FastAPI request
# handler (server.py's api_autopwn calls solve() synchronously), so a fork-based child
# would otherwise carry over open sockets and server state alongside the hostile libc load.
_ISOLATION_CTX = multiprocessing.get_context("spawn")
_KILL_GRACE_S = 5.0


def _secretleak_child(
    path: str, timeout: float, result_queue: multiprocessing.Queue
) -> None:  # pragma: no cover - runs in an isolated child process, not traced by the parent's coverage run
    try:
        from triage_web.autopwn.strat_secretleak import solve_secretleak

        result_queue.put(("ok", solve_secretleak(path, timeout=timeout)))
    except BaseException as exc:
        result_queue.put(("error", f"{type(exc).__name__}: {exc}"))


def _run_isolated(child: Callable, args: tuple, timeout_s: float) -> tuple[str, object]:
    result_queue = _ISOLATION_CTX.Queue()
    proc = _ISOLATION_CTX.Process(target=child, args=(*args, result_queue))
    proc.start()

    deadline = time.monotonic() + timeout_s
    got_result = False
    died_early = False
    result: object = None
    while time.monotonic() < deadline:
        try:
            result = result_queue.get(timeout=0.5)
            got_result = True
            break
        except queue.Empty:
            if not proc.is_alive():
                died_early = True  # child died on its own before the deadline, a crash, not a timeout
                break

    exitcode = _shutdown_isolated(proc, result_queue)

    if not got_result:
        if died_early and exitcode not in (0, None):
            return "crashed", f"worker exited with code {exitcode} before reporting a result"
        return "timeout", None
    if not (isinstance(result, tuple) and len(result) == 2 and result[0] in ("ok", "error")):
        return "error", f"malformed worker result: {result!r}"
    return result


def _shutdown_isolated(proc: multiprocessing.Process, result_queue: multiprocessing.Queue) -> int | None:
    """Bring the child down deterministically: never block the parent on a hung/SIGTERM-ignoring worker."""
    if proc.is_alive():
        proc.terminate()
        proc.join(_KILL_GRACE_S)
    if proc.is_alive():
        proc.kill()
        proc.join(_KILL_GRACE_S)
    result_queue.close()
    return proc.exitcode


def _run_secretleak(ctx: RunCtx) -> Attempt:
    from triage_web.autopwn.strat_secretleak import SecretLeakResult

    budget = min(30.0, max(10.0, ctx.remaining))
    tag, payload = _run_isolated(_secretleak_child, (ctx.path, budget), budget + 10.0)
    if tag == "timeout":
        return Attempt("secretleak", False, 0.0, f"isolated secretleak worker timed out after {budget + 10.0:.0f}s")
    if tag in ("crashed", "error"):
        return Attempt("secretleak", False, 0.0, f"isolated secretleak worker crashed: {payload}")
    if not isinstance(payload, SecretLeakResult):
        return Attempt("secretleak", False, 0.0, f"isolated secretleak worker returned unexpected result: {payload!r}")
    r = payload
    finding = f"func={r.func}, secret={r.secret!r}" if r.secret else None
    return Attempt("secretleak", r.ok, 0.0, _detail(finding, r.reason), r.flag)


def _run_brute(ctx: RunCtx) -> Attempt:
    from triage_web.autopwn.strat_brute import solve_brute

    r = solve_brute(ctx.path, timeout=min(90.0, max(20.0, ctx.remaining)))
    finding = f"key={r.key!r}" if r.key is not None else None
    return Attempt("brute", bool(r.flag), 0.0, _detail(finding, r.reason), r.flag, "")


def _run_argv_checker(ctx: RunCtx) -> Attempt:
    from triage_web.autopwn.strat_argv_checker import solve_argv_checker

    r = solve_argv_checker(ctx.path, ctx.flag_pattern, timeout=min(120.0, max(30.0, ctx.remaining)))
    finding = f"answer={r.answer!r}" if r.answer else None
    return Attempt("argv_checker", r.ok, 0.0, _detail(finding, r.reason), r.flag)


def _run_menu_ret2libc(ctx: RunCtx) -> Attempt:
    from triage_web.autopwn.strat_menu_ret2libc import solve_menu_ret2libc

    endpoint = {"host": ctx.remote[0], "port": ctx.remote[1]} if ctx.remote is not None else {}
    if ctx.server_cmd is not None:
        endpoint["server_cmd"] = ctx.server_cmd
    r = solve_menu_ret2libc(
        ctx.path, flag_pattern=ctx.flag_pattern, timeout=min(150.0, max(40.0, ctx.remaining)), **endpoint
    )
    parts = []
    if r.offset is not None:
        parts.append(f"offset={r.offset}")
    if r.libc_id:
        parts.append(f"libc={r.libc_id}")
    finding = " ".join(parts) or None
    return Attempt("menu_ret2libc", r.ok, 0.0, _detail(finding, r.reason), r.flag, r.script)


def _run_vm(ctx: RunCtx) -> Attempt:
    bytecode = ctx.companions.get("bytecode")
    if not bytecode:
        return Attempt("vm", False, 0.0, "no bytecode companion loaded")

    from triage_web.autopwn.strat_vm import solve_vm

    r = solve_vm(ctx.path, bytecode, timeout=min(30.0, max(10.0, ctx.remaining)))
    finding = f"stdout={r.stdout[:160]!r}" if r.stdout else None
    return Attempt("vm", r.ok, 0.0, _detail(finding, r.reason), r.flag)


def _run_vm_lift(ctx: RunCtx) -> Attempt:
    from triage_web.autopwn.strat_vm_lift import solve_vm_lift

    r = solve_vm_lift(ctx.path, flag_pattern=ctx.flag_pattern)
    if r.ok:
        finding = f"stack-VM program lifted (key={r.key:#04x}, {r.ops} ops)"
        return Attempt("vm_lift", r.ok, 0.0, _detail(finding, r.reason), r.flag)
    # Learned lift generalizes tiny_vm's hardcoded map. Learn the
    # dispatch construct and handler effects, then interpret the bytecode in
    # Python at the lifted level - no full-length emulation.
    from triage_web.autopwn.strat_vm_general import solve_external_bytecode, solve_vm_lift_learned

    bytecode = ctx.companions.get("bytecode")
    if bytecode:
        lr = solve_external_bytecode(ctx.path, bytecode, flag_pattern=ctx.flag_pattern)
    else:
        lr = solve_vm_lift_learned(ctx.path, flag_pattern=ctx.flag_pattern)
    if lr.ok:
        finding = f"learned op-map lift (key={lr.key:#04x}, {lr.ops} ops)"
        return Attempt("vm_lift", True, 0.0, _detail(finding, lr.reason), lr.flag)
    return Attempt("vm_lift", False, 0.0, _detail(None, lr.reason), None)


def _score_heap(v: StaticView) -> tuple[int, str] | None:
    # glibc heap family (tcache poisoning). Fires only when heap
    # functions are present, the binary reads input, and no stack-strategy win
    # path is reachable; scored below the stack family (ret2libc 65 /
    # pie_ret2libc 63) until proven.
    if not (v.fmt == "ELF" and v.arch == "x86_64" and v.reads_input and not v.has_win):
        return None
    from triage_web.autopwn import strat_heap

    heap_funcs = sorted(v.imports & strat_heap.HEAP_FUNCS)
    if not heap_funcs:
        return None
    probe = _probe_cached(v, "heap_probe", lambda: strat_heap.heap_probe(v.path, v.companions or None))
    if probe is None or probe.tcache is False:
        # glibc < 2.26 has no tcache; the fastbin family is not built this phase
        return None
    names = ", ".join(heap_funcs)
    if probe.tcache and probe.write_primitive:
        ver = probe.glibc_version
        assert ver is not None  # tcache confidence implies a known version
        return (
            55,
            f"heap functions ({names}) with a write-into-heap primitive under tcache-capable glibc "
            f"{ver[0]}.{ver[1]}: tcache poisoning via double free / UAF, scored below the stack family",
        )
    if probe.tcache:
        ver = probe.glibc_version
        assert ver is not None
        return (
            45,
            f"heap functions ({names}) under tcache-capable glibc {ver[0]}.{ver[1]} but no obvious "
            "write-into-heap primitive, scored below the stack family",
        )
    return (
        45,
        f"heap functions ({names}); bundled glibc version unverified, tcache layout assumed modern, "
        "scored below the stack family",
    )


def _run_heap(ctx: RunCtx) -> Attempt:
    from triage_web.autopwn.strat_heap import solve_heap

    endpoint = {"host": ctx.remote[0], "port": ctx.remote[1]} if ctx.remote is not None else {}
    if ctx.server_cmd is not None:
        endpoint["server_cmd"] = ctx.server_cmd
    r = solve_heap(
        ctx.path,
        flag_pattern=ctx.flag_pattern,
        timeout=min(150.0, max(40.0, ctx.remaining)),
        companions=ctx.companions or None,
        **endpoint,
    )
    parts = []
    if r.target:
        parts.append(r.target)
    if r.fd_variants:
        parts.append(f"fd_variants={r.fd_variants}")
    finding = " ".join(parts) or None
    return Attempt("heap", r.ok, 0.0, _detail(finding, r.reason), r.flag, r.script)


def _run_remote_quiz(ctx: RunCtx) -> Attempt:
    if ctx.remote is None:
        return Attempt("remote_quiz", False, 0.0, "no remote endpoint")
    from triage_web.autopwn.strat_remote_quiz import solve_remote_quiz

    r = solve_remote_quiz(
        ctx.remote[0], ctx.remote[1], flag_pattern=ctx.flag_pattern, timeout=min(60.0, max(10.0, ctx.remaining))
    )
    finding = f"answered {r.steps} task(s)" if r.steps else None
    return Attempt("remote_quiz", r.ok, 0.0, _detail(finding, r.reason), r.flag)


def _score_static_strings(v: StaticView) -> tuple[int, str] | None:
    if re.search(r"flag\s*\{[^}]{4,}\}", v.strings_lc):
        return 76, "flag-pattern string present in the binary; cheap static read before heavier strategies"
    if v.fmt in ("ELF", "PE") and not v.is_net:
        return 30, "cheap static scan; flags can hide as zero-padded word arrays in data sections"
    return None


def _run_static_strings(ctx: RunCtx) -> Attempt:
    from triage_web.autopwn.strat_static_strings import solve_static_strings

    r = solve_static_strings(ctx.path, flag_pattern=ctx.flag_pattern)
    finding = f"{len(r.candidates)} candidate(s)" if r.candidates else None
    return Attempt("static_strings", r.ok, 0.0, _detail(finding, r.reason), r.flag)


def _score_gdb_answers(v: StaticView) -> tuple[int, str] | None:
    if v.fmt != "ELF" or not v.x86 or v.is_net:
        return None
    if not (v.reads_input or v.checker_words):
        return None
    if v.has_win or v.has_bof_sink:
        return None
    from triage_web.autopwn.tracer import gdb_probe

    if gdb_probe() == "missing":
        return None
    return 74, "runtime-only value: trace under gdb and decode registers/memory"


def _run_gdb_answers(ctx: RunCtx) -> Attempt:
    from triage_web.autopwn.strat_gdb_answers import solve_gdb_answers

    r = solve_gdb_answers(
        ctx.path,
        flag_pattern=ctx.flag_pattern,
        timeout=min(120.0, max(30.0, ctx.remaining)),
        args=ctx.args,
        stdin=ctx.stdin,
    )
    finding = f"candidates={len(r.candidates)}" if r.candidates else None
    return Attempt("gdb_answers", r.ok, 0.0, _detail(finding, r.reason), r.flag)


def _score_pivot(v: StaticView) -> tuple[int, str] | None:
    # Stack-pivot / multi-gadget chain synthesis. Fires only when
    # recon shows overflow-space pressure (a bounded stack sink cannot hold
    # the plain win chain) AND a pivot primitive plus a staging buffer with
    # a delivery sink exist; scored below the stack family (pie_ret2libc 63
    # / heap 55).
    if not (v.fmt == "ELF" and v.arch == "x86_64" and v.has_bof_sink and v.has_win):
        return None
    from triage_web.autopwn import strat_pivot

    probe = _probe_cached(v, "pivot_probe", lambda: strat_pivot.probe_pivot(v.path))
    if probe is None or probe.is_pie:
        return None
    if not probe.pivots or probe.staging is None or probe.staging_src != "global_sink":
        return None
    if not strat_pivot.pressure(probe.stack_cap, probe.est_offset):
        return None
    assert probe.stack_cap is not None and probe.est_offset is not None
    prims = [k for k in strat_pivot._MODE_ORDER if k in probe.pivots]
    if probe.add_rsp:
        prims.append(f"add rsp ({len(probe.add_rsp)} shifts)")
    return (
        52,
        f"bounded stack sink ({probe.stack_cap} bytes, ret at +{probe.est_offset}) cannot hold the win chain; "
        f"pivot via {', '.join(prims)} relocates it to the staging buffer at {probe.staging:#x} "
        "fed by the global read; fires only under overflow-space pressure, scored below the stack family",
    )


def _run_pivot(ctx: RunCtx) -> Attempt:
    if ctx.remote is not None:
        return Attempt("pivot", False, 0.0, "pivot solver is local-only this phase")
    from triage_web.autopwn.strat_pivot import solve_pivot

    r = solve_pivot(ctx.path, flag_pattern=ctx.flag_pattern, timeout=min(120.0, max(40.0, ctx.remaining)))
    finding = f"mode={r.mode}" if r.ok and r.mode else None
    return Attempt("pivot", r.ok, 0.0, _detail(finding, r.reason), r.flag, r.script)


# angr's confident baseline in _score_angr. At or above it angr
# already owns the target, so triton_concolic declines instead of duplicating.
_ANGR_CONFIDENT = 60


def _score_triton(v: StaticView) -> tuple[int, str] | None:
    # Triton concolic execution. Fires when the evidence shows an
    # inline compare path (cmp_value rows), the target is an x86/x86_64 ELF,
    # and angr has not confidently claimed it. Triton is optional: no plan row
    # at all when the probe cannot find it in the solver environment.
    if not (v.fmt == "ELF" and v.x86):
        return None
    from triage_web.autopwn import strat_triton

    if strat_triton.triton_probe() == "missing":
        return None
    if not any(isinstance(r, dict) and r.get("kind") == "cmp_value" for r in v.evidence):
        return None
    angr_plan = _score_angr(v)
    if angr_plan is not None and angr_plan[0] >= _ANGR_CONFIDENT:
        return None
    data = strat_triton.gather(v.path, v.evidence)
    if data is None:
        return None
    assert data.check_addr is not None
    if data.side_len is not None:
        score, why = (
            58,
            f"evidence shows an inline compare at {data.check_addr:#x} with an input-length signal "
            f"({data.side_len} bytes expected); Triton concolic models the path predicate from the "
            "compare site (scored below the stack family)",
        )
    else:
        score, why = (
            46,
            f"evidence shows an inline compare at {data.check_addr:#x} but no input-length signal; "
            "Triton concolic falls back to a default buffer length (scored below the stack family)",
        )
    return score, why


def _run_triton(ctx: RunCtx) -> Attempt:
    if ctx.remote is not None:
        return Attempt("triton_concolic", False, 0.0, "triton solver is local-only this phase")
    from triage_web.autopwn.strat_triton import solve_triton

    r = solve_triton(
        ctx.path,
        flag_pattern=ctx.flag_pattern,
        timeout=min(120.0, max(40.0, ctx.remaining)),
        cancel=ctx.cancel,
    )
    finding = f"candidate={r.candidate[:48]!r}" if r.candidate else None
    return Attempt("triton_concolic", r.ok, 0.0, _detail(finding, r.reason), r.flag, r.script)


def _score_ussd_channel(v: StaticView) -> tuple[int, str] | None:
    from triage_web.autopwn.strat_ussd_channel import plan_score

    return plan_score(v)


def _run_ussd_channel(ctx: RunCtx) -> Attempt:
    from triage_web.autopwn.strat_ussd_channel import run_ussd_channel

    return run_ussd_channel(ctx)


def _score_gs_vm(v: StaticView) -> tuple[int, str] | None:
    from triage_web.autopwn.strat_gs_vm import plan_score

    return plan_score(v)


def _run_gs_vm(ctx: RunCtx) -> Attempt:
    from triage_web.autopwn.strat_gs_vm import run_gs_vm

    return run_gs_vm(ctx)


def _score_meda(v: StaticView) -> tuple[int, str] | None:
    from triage_web.autopwn.strat_meda import plan_score

    return plan_score(v)


def _run_meda(ctx: RunCtx) -> Attempt:
    from triage_web.autopwn.strat_meda import run_meda

    return run_meda(ctx)


def _score_medisplay(v: StaticView) -> tuple[int, str] | None:
    from triage_web.autopwn.strat_medisplay import plan_score

    return plan_score(v)


def _run_medisplay(ctx: RunCtx) -> Attempt:
    from triage_web.autopwn.strat_medisplay import run_medisplay

    return run_medisplay(ctx)


# Three sink-precision strategies, appended to
# STRATEGIES last (heap/pivot concurrent-merge discipline). Shared helpers
# first: the fmt sink detector lives next to the format_string gate above.

_GLIBC_SCAN_BYTES = 2 * 1024 * 1024  # mirrors strat_heap's identity scan depth


def _score_fmt_write(v: StaticView) -> tuple[int, str] | None:
    # Arbitrary write via the format string. The stack family owns overflow
    # sinks, so this declines on binaries that already have one; the sink
    # detection is the same sweep the tightened format_string gate uses.
    if not (v.has_fmt and "printf" in v.imports and v.x86 and v.reads_input and not v.has_bof_sink):
        return None
    sink = _fmt_sink_for(v)
    if sink is None:
        return None
    why = (
        f"uncontrolled printf format argument at {sink:#x}: arbitrary write with %hn chunks "
        "(reads input, no overflow sink for the stack family to own)"
    )
    if v.is_net:
        why += "; networked target"
    return (66 if v.is_net else 58), why


def _run_fmt_write(ctx: RunCtx) -> Attempt:
    if ctx.remote is not None:
        return Attempt("fmt_write", False, 0.0, "fmt_write solver is local-only this phase")
    from triage_web.autopwn.strat_fmt_write import solve_fmt_write

    r = solve_fmt_write(
        ctx.path,
        flag_pattern=ctx.flag_pattern,
        timeout=min(60.0, max(15.0, ctx.remaining)),
    )
    parts = []
    if r.fmt_site is not None:
        parts.append(f"fmt_site={r.fmt_site:#x}")
    if r.offset is not None:
        parts.append(f"offset={r.offset}")
    finding = " ".join(parts) or None
    return Attempt("fmt_write", r.ok, 0.0, _detail(finding, r.reason), r.flag, r.script)


def _score_one_gadget(v: StaticView) -> tuple[int, str] | None:
    # Constraint-checked execve("/bin/sh") as the scarce-frame fallback for the
    # ret2libc family. Fires only when the 4-slot system() chain does not fit
    # the bounded sink (pressure with 3 chain qwords: retaddr slot + pop_rdi +
    # binsh + system) or a seccomp signal exists, and only with a bundled libc
    # plus one_gadget tool output; candidates are never fabricated.
    if not (v.fmt == "ELF" and v.arch == "x86_64" and v.has_bof_sink and not v.has_win):
        return None
    companions = v.companions or {}
    libc = companions.get("libc")
    if not libc:
        return None
    from triage_web.autopwn import strat_pivot
    from triage_web.autopwn.runner import bundled_libc_identity
    from triage_web.autopwn.strat_heap import glibc_version_from_bytes

    probe = _probe_cached(v, "pivot_probe", lambda: strat_pivot.probe_pivot(v.path))
    scarce = probe is not None and strat_pivot.pressure(probe.stack_cap, probe.est_offset, need_qwords=3)
    if not (scarce or v.capa_hit("seccomp")):
        return None
    from triage_web.autopwn.strat_one_gadget import parse_one_gadgets

    cands = parse_one_gadgets(companions.get("one_gadget") or "")
    if not cands:
        return None
    ident = bundled_libc_identity(libc)
    ver = None
    try:
        with open(libc, "rb") as fh:
            ver = glibc_version_from_bytes(fh.read(_GLIBC_SCAN_BYTES))
    except OSError:
        ver = None
    why = f"one_gadget execve('/bin/sh') from {ident} ({len(cands)} candidate(s) in the bundled tool output): "
    why += "the 4-slot system() chain does not fit the bounded sink" if scarce else "capa shows a seccomp signal"
    if ver is not None:
        why += f"; glibc {ver[0]}.{ver[1]}"
    why += "; constraints checked on a synthetic NULL frame, fires only when the system() chain cannot fit"
    return 56, why


def _run_one_gadget(ctx: RunCtx) -> Attempt:
    if ctx.remote is not None:
        return Attempt("one_gadget", False, 0.0, "one_gadget solver is local-only this phase")
    from triage_web.autopwn.strat_one_gadget import solve_one_gadget

    r = solve_one_gadget(
        ctx.path,
        flag_pattern=ctx.flag_pattern,
        timeout=min(120.0, max(40.0, ctx.remaining)),
        companions=ctx.companions or None,
    )
    finding = f"candidate={r.candidate:#x}" if r.ok and r.candidate is not None else None
    return Attempt("one_gadget", r.ok, 0.0, _detail(finding, r.reason), r.flag, r.script)


def _score_partial(v: StaticView) -> tuple[int, str] | None:
    # 1-2 byte saved-RIP partial overwrite. Fires when a bounded sink leaves
    # only 1-3 spare bytes past the estimated return offset (so neither the
    # win chain nor the pivot chain fits) AND the pivot row would decline.
    if not (v.fmt == "ELF" and v.arch == "x86_64" and v.has_bof_sink and v.has_win):
        return None
    from triage_web.autopwn import strat_pivot

    probe = _probe_cached(v, "pivot_probe", lambda: strat_pivot.probe_pivot(v.path))
    if probe is None or probe.stack_cap is None or probe.est_offset is None:
        return None
    if not (probe.est_offset < probe.stack_cap <= probe.est_offset + 3):
        return None
    pivot_fires = (
        not probe.is_pie
        and bool(probe.pivots)
        and probe.staging is not None
        and probe.staging_src == "global_sink"
        and strat_pivot.pressure(probe.stack_cap, probe.est_offset)
    )
    if pivot_fires:
        return None
    return (
        51,
        f"bounded sink ({probe.stack_cap} bytes, ret at ~+{probe.est_offset}) leaves only "
        f"{probe.stack_cap - probe.est_offset - 1} spare byte(s) past the return slot: partial-overwrite the "
        "saved RIP low byte(s) into the win function; fires only because pivot declines here (no usable "
        "staging buffer), scored below pivot",
    )


def _run_partial(ctx: RunCtx) -> Attempt:
    if ctx.remote is not None:
        return Attempt("partial_overwrite", False, 0.0, "partial overwrite solver is local-only this phase")
    from triage_web.autopwn.strat_partial import solve_partial

    r = solve_partial(ctx.path, flag_pattern=ctx.flag_pattern, timeout=min(120.0, max(40.0, ctx.remaining)))
    finding = f"mode={r.mode}" if r.ok and r.mode else None
    return Attempt("partial_overwrite", r.ok, 0.0, _detail(finding, r.reason), r.flag, r.script)


STRATEGIES: list[Strategy] = [
    Strategy("static_strings", _score_static_strings, _run_static_strings),
    Strategy("smc", _score_smc, _run_smc),
    Strategy("keygen", _score_keygen, _run_keygen),
    Strategy("emulate", _score_emulate, _run_emulate),
    Strategy("uncalled_fn", _score_uncalled_fn, _run_uncalled_fn),
    Strategy("gdb_answers", _score_gdb_answers, _run_gdb_answers),
    Strategy("z3", _score_z3, _run_z3),
    Strategy("stdin_fuzz", _score_stdin_fuzz, _run_stdin_fuzz),
    Strategy("ret2win", _score_ret2win, _run_ret2win, remote_capable=True),
    Strategy("stack_leak", _score_stack_leak, _run_stack_leak, remote_capable=True),
    Strategy("stackcmp", _score_stackcmp, _run_stackcmp, remote_capable=True),
    Strategy("ret2libc", _score_ret2libc, _run_ret2libc, remote_capable=True),
    Strategy("pie_ret2libc", _score_pie_ret2libc, _run_pie_ret2libc, remote_capable=True),
    Strategy("menu_ret2libc", _score_menu_ret2libc, _run_menu_ret2libc, remote_capable=True),
    Strategy("rop_syscall", _score_rop_syscall, _run_rop_syscall, remote_capable=True),
    Strategy("srop", _score_srop, _run_srop, remote_capable=True),
    Strategy("uaf", _score_uaf, _run_uaf, remote_capable=True),
    Strategy("format_string", _score_format_string, _run_format_string, remote_capable=True),
    Strategy("remote_quiz", _score_remote_quiz, _run_remote_quiz, remote_capable=True),
    Strategy("angr", _score_angr, _run_angr),
    Strategy("secretleak", _score_secretleak, _run_secretleak),
    Strategy("brute", _score_brute, _run_brute),
    Strategy("argv_transform", _score_argv_transform, _run_argv_transform),
    Strategy("argv_checker", _score_argv_checker, _run_argv_checker),
    Strategy("vm", _score_vm, _run_vm),
    Strategy("vm_lift", _score_vm_lift, _run_vm_lift),
    # glibc heap family (tcache poisoning); appended last so a
    # concurrent lane adding entries mid-list does not conflict here.
    Strategy("heap", _score_heap, _run_heap, remote_capable=True),
    # stack-pivot chain synthesis; appended last (same discipline).
    Strategy("pivot", _score_pivot, _run_pivot),
    # Triton concolic execution (evidence-driven); appended last
    # (heap/pivot concurrent-merge discipline).
    Strategy("triton_concolic", _score_triton, _run_triton),
    # SS7 USSD covert-channel replay (pcap + APK/DEX pair); appended
    # last (heap/pivot concurrent-merge discipline).
    Strategy("ussd_channel", _score_ussd_channel, _run_ussd_channel),
    # GS-segment VM license inversion (static Newton-iteration
    # port); appended last (heap/pivot concurrent-merge discipline).
    Strategy("gs_vm", _score_gs_vm, _run_gs_vm),
    # smd-cc pack finish (meda OOB leak + SROP, medisplay viewport
    # UAF); appended last (heap/pivot concurrent-merge discipline).
    Strategy("meda", _score_meda, _run_meda),
    Strategy("medisplay", _score_medisplay, _run_medisplay),
    # format-string arbitrary write; appended last
    # (heap/pivot concurrent-merge discipline).
    Strategy("fmt_write", _score_fmt_write, _run_fmt_write),
    # Constraint-checked one_gadget execve("/bin/sh"); appended
    # last (heap/pivot concurrent-merge discipline).
    Strategy("one_gadget", _score_one_gadget, _run_one_gadget),
    # 1-2 byte saved-RIP partial overwrite; appended last
    # (heap/pivot concurrent-merge discipline).
    Strategy("partial_overwrite", _score_partial, _run_partial),
]

_BY_NAME: dict[str, Strategy] = {s.name: s for s in STRATEGIES}

# How much a dynamic-evidence row argues for its target strategies.
# Only bumps scores of strategies that are already planned.
_EVIDENCE_BOOST = 15


def _evidence_targets(row: dict) -> tuple[str, ...]:
    """Which strategies one evidence row argues for (evidence.KIND_TARGETS routing)."""
    kind = row.get("kind")
    if kind == "decrypted_buffer" and not flag_shaped(row.get("value")):
        return ()  # decrypted buffers only count when flag-shaped
    if kind == "syscall" and not str(row.get("note", "")).startswith("write"):
        return ()  # only write-family syscalls argue for the ret2libc family
    return KIND_TARGETS.get(kind, ())


def _evidence_boosts(view: StaticView) -> dict[str, str]:
    """Map strategy name → why-suffix for each target the observed evidence argues for."""
    whys: dict[str, str] = {}
    for row in view.evidence:
        if not isinstance(row, dict):
            continue
        for name in _evidence_targets(row):
            whys.setdefault(name, f"dynamic evidence: {row.get('kind')} row observed")
    if "ret2libc" in whys:
        # The pie leak-and-compute variant is the same ret2libc
        # family - a syscall row argues for it too (plain ret2libc keeps its
        # higher base score either way).
        whys.setdefault("pie_ret2libc", whys["ret2libc"])
    return whys


def plan(view: StaticView) -> list[StratPlan]:
    boosts = _evidence_boosts(view)
    plans: list[StratPlan] = []
    for s in STRATEGIES:
        scored = s.score(view)
        if scored is None:
            continue
        score, why = scored
        if s.name in boosts:
            score += _EVIDENCE_BOOST
            why = f"{why}; {boosts[s.name]}"
        plans.append(StratPlan(s.name, score, why))
    if not plans:  # pragma: no cover - safety net for exotic arch/format with no signal
        plans = [
            StratPlan("emulate", 20, "no strong signal; try emulation, then symbolic execution"),
            StratPlan("angr", 15, "fallback"),
        ]
    plans.sort(key=lambda p: p.score, reverse=True)
    seen: set[str] = set()
    uniq: list[StratPlan] = []
    for p in plans:
        if p.name not in seen:
            seen.add(p.name)
            uniq.append(p)
    return uniq


def run_strategy(name: str, ctx: RunCtx) -> Attempt:
    strat = _BY_NAME.get(name)
    if strat is None:
        return Attempt(name, False, 0.0, f"unknown strategy {name!r}")
    return strat.run(ctx)


# A child interpreter never gets more than this, even when ctx.remaining
# is huge: a runaway symbolic execution must not hold a worker slot open
# for the whole session budget.
_ISOLATED_CAP = 300.0


def solver_call(
    ref: str,
    result_cls: type | None,
    *,
    cancel: threading.Event | None = None,
    budget: float | None = None,
    **kwargs,
):
    """Run one named solver callable in a child interpreter.

    angr and z3 abort the whole interpreter from native code, so the
    strategies that lean on them keep their orchestration here and ship only
    the solver call out: `ref` names the callable ("module:func"), result_cls
    is the dataclass the call returns. A child that dies hard (native abort,
    OOM kill) or overstays `timeout` comes back as a failed result instead of
    taking out the server; `cancel` kills the child.

    With result_cls=None the call returns the plain decoded value (int, str,
    dict, ...) and every failure path — timeout, refusal, hard death,
    malformed output — folds to None instead of a typed result.
    """
    from triage_web.autopwn import worker
    from triage_web.autopwn.runner import run_script

    payload = {"ref": ref, "kwargs": worker._encode(kwargs)}
    budget = max(1.0, min(budget or _ISOLATED_CAP, _ISOLATED_CAP))
    # The payload rides in the script source: run_script feeds the child's
    # code through a heredoc, so the child's own stdin is the already-consumed
    # heredoc stream and cannot carry data.
    src = (
        "import json\n"
        "from triage_web.autopwn.worker import run_solver_payload\n"
        f"run_solver_payload(json.loads({json.dumps(json.dumps(payload))}))\n"
    )
    proc = run_script(src, timeout=budget, cancel=cancel, python=_fast_child_python())
    if proc.timed_out:
        return None if result_cls is None else result_cls(False, reason=f"isolated solver timed out after {budget:g}s")
    if not proc.runnable:
        reason = proc.stderr.decode("utf-8", "replace")[:200] or "isolated solver refused"
        return None if result_cls is None else result_cls(False, reason=reason)
    parsed = None
    if result_cls is None:
        # Raw mode: the probe answers with plain JSON (int, null, ...), so
        # any parseable stdout line counts; a bare `null` is a real answer.
        for line in reversed(proc.text.splitlines()):
            try:
                parsed = json.loads(line.strip())
                break
            except ValueError:
                continue
    else:
        for line in reversed(proc.text.splitlines()):
            line = line.strip()
            if line.startswith("{") and line.endswith("}"):
                try:
                    parsed = json.loads(line)
                    break
                except ValueError:
                    continue
    if parsed is None:
        # No JSON answer means the child died hard: native abort, OOM kill,
        # or interpreter teardown. That is the contained crash this wrapper
        # exists to absorb.
        rc = proc.returncode
        return (
            None
            if result_cls is None
            else result_cls(False, reason=f"isolated worker died (rc={rc}) — native solver crash contained")
        )
    result = worker._decode(parsed)
    if result_cls is None:
        return result
    if not isinstance(result, result_cls):
        return result_cls(False, reason=f"malformed worker result: {str(parsed)[:120]}")
    return result


def _fast_child_python() -> str | None:
    """Interpreter for solver children: a native-side venv mirror when present.

    Solver children re-import the heavy native stacks (angr, z3, capstone) on
    every run. When the repo venv sits on a slow mount — /mnt/c under WSL —
    those imports cost 10s+ of filesystem wait each time, which is enough to
    blow an attempt's watchdog slice. A native-FS mirror venv (~/
    triage-solver-venv, same packages) cuts them to seconds. TRIAGE_SOLVER_
    PYTHON overrides the location; without either, children use the repo
    interpreter.
    """
    env = os.environ.get("TRIAGE_SOLVER_PYTHON")
    if env:
        return env
    candidate = os.path.join(os.path.expanduser("~"), "triage-solver-venv", "bin", "python")
    return candidate if os.path.isfile(candidate) else None


def is_remote_capable(name: str) -> bool:
    strat = _BY_NAME.get(name)
    return bool(strat and strat.remote_capable)
