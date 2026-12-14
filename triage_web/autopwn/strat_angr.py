from __future__ import annotations

import logging
import re
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from triage_web.autopwn.runner import extract_flags

try:
    import angr

    try:
        import claripy
    except ImportError:
        claripy = angr.claripy

    HAS_ANGR = True
except ImportError:  # pragma: no cover - angr is an install-time optional dep
    HAS_ANGR = False

for _n in ("angr", "cle", "pyvex", "claripy", "archinfo"):
    logging.getLogger(_n).setLevel(logging.ERROR)

_GOOD = (
    b"correct",
    b"congrat",
    b"well done",
    b"you win",
    b"access granted",
    b"flag is",
    b"flag{",
    b"pwn{",
    b"htb{",
    b":)",
    b"good job",
    b"oh si",
    b"corretta",
    b"giusta",
    b"esatto",
    b"esatta",
    b"bravo",
    b"congratulazioni",
    b"complimenti",
    b"ben fatto",
)
_BAD = (
    b"wrong",
    b"incorrect",
    b"denied",
    b"invalid",
    b"nope",
    b"try again",
    b"not welcome",
    b"fail",
    b"no.",
    b"sbagliat",
    b"errato",
    b"riprova",
    b"non ",
)


@dataclass
class AngrResult:
    ok: bool
    stdin: bytes | None = None
    flag: str | None = None
    stdout: bytes = b""
    reason: str = ""
    found: int = 0
    explored: int = 0
    script: str = ""
    log: list[str] = field(default_factory=list)
    confidence: str = "unconfirmed"


_IO_NAMES = {"puts", "printf", "puts@plt", "printf@plt", "_puts", "_printf"}
_ARG_REGS = ("rdi", "edi")
_TEXT_HINTS = (".text",)


def _read_cstr(loader, addr: int, cap: int = 96) -> bytes:
    if not addr:
        return b""
    try:
        raw = loader.read_vaddr(addr, cap) or b""
    except Exception:
        return b""
    end = raw.find(b"\x00")
    if end <= 0:
        return b""
    s = raw[:end]
    return s if all(32 <= b < 127 for b in s) else b""


def _lea_target(ins: dict) -> int | None:
    m = re.search(r"rip\s*([+-])\s*(0x[0-9a-fA-F]+)", ins.get("op_str", ""))
    if m is None:
        return None
    disp = int(m.group(2), 16)
    if m.group(1) == "-":
        disp = -disp
    return ins["address"] + ins["size"] + disp


def resolve_branch_targets(
    path: str,
    *,
    find_markers: tuple[bytes, ...] = _GOOD,
    avoid_markers: tuple[bytes, ...] = _BAD,
) -> tuple[tuple[int, ...], tuple[int, ...], list[str]]:
    from triage_web.analysis import has_win_name
    from triage_web.engine import Disassembler
    from triage_web.loader import BinaryLoader

    log: list[str] = []
    lower_find = tuple(m.lower() for m in find_markers)
    lower_avoid = tuple(m.lower() for m in avoid_markers)
    try:
        loader = BinaryLoader(path)
    except Exception as exc:
        log.append(f"resolve: loader failed ({exc})")
        return (), (), log
    try:
        if loader.arch not in ("x86_64", "x86"):
            log.append(f"resolve: unsupported arch {loader.arch}")
            return (), (), log
        text = next((s for s in loader.get_sections() if s["name"] == ".text"), None)
        if text is None:
            log.append("resolve: no .text section")
            return (), (), log
        code = loader.read_vaddr(text["vaddr"], text["size"]) or b""
        if len(code) < 16:
            log.append("resolve: .text too small")
            return (), (), log
        dis = Disassembler(loader.arch).disassemble(code, text["vaddr"])
        io_addrs = {
            imp["address"]
            for imp in loader.get_imports()
            if str(imp.get("name", "")).lower() in _IO_NAMES and imp.get("address")
        }
        find: set[int] = set()
        avoid: set[int] = set()
        for name, addr in loader.get_functions():
            if has_win_name(name):
                find.add(addr)
        strings: dict[str, int] = {}
        for ins in dis:
            m = ins["mnemonic"]
            op = ins["op_str"]
            if m == "lea" and "rip" in op:
                dst = op.split(",")[0].strip()
                target = _lea_target(ins)
                if target is not None:
                    strings[dst] = target
            elif m == "mov" and "," in op:
                dst, src = (p.strip() for p in op.split(",", 1))
                if dst in _ARG_REGS and src in strings:
                    strings[dst] = strings[src]
            elif m == "push" and re.fullmatch(r"0x[0-9a-fA-F]+", op):
                strings["__push"] = int(op, 16)
            elif m == "call":
                callee = int(op, 16) if re.fullmatch(r"0x[0-9a-fA-F]+", op) else None
                if callee in io_addrs:
                    saddr = next((strings[r] for r in _ARG_REGS if r in strings), strings.get("__push"))
                    s = _read_cstr(loader, saddr or 0)
                    lower = s.lower()
                    site = ins["address"] + ins["size"]
                    if any(g in lower for g in lower_find):
                        find.add(site)
                    elif any(b in lower for b in lower_avoid):
                        avoid.add(site)
        find -= avoid
        log.append(f"resolve: {len(find)} find sites, {len(avoid)} avoid sites ({len(io_addrs)} io imports scanned)")
        return tuple(sorted(find)), tuple(sorted(avoid)), log
    except Exception as exc:
        log.append(f"resolve failed: {exc}")
        return (), (), log
    finally:
        loader.close()


def grade_confidence(flag: str | None, flag_pattern: str | None) -> str:
    if flag is not None and flag.count("{") > flag.count("}"):
        return "truncated"
    if flag is None:
        return "unconfirmed"
    if flag_pattern is None:
        if flag and flag.count("{") == flag.count("}") and flag.count("{") > 0:
            return "needs-replay"
        return "unconfirmed"
    if flag is not None and re.search(flag_pattern, flag):
        return "verified"
    return "shape-only"


def _emit_script(path: str, payload: bytes, use_argv: bool) -> str:
    binary = str(Path(path).resolve())
    if use_argv:
        send = f"io = process([BINARY, {payload!r}])\n"
    else:
        send = (
            f"io = process(BINARY)\n"
            f"io.recv(timeout=2)  # drain banners/prompts printed before the input prompt\n"
            f"io.send({payload!r})\n"
        )
    return (
        f"from pwn import *\n\n"
        f"BINARY = {binary!r}\n"
        f'context.log_level = "info"\n\n'
        f"# Concrete input recovered by angr's symbolic execution - replay it\n"
        f"# against the real binary to reproduce the flag.\n"
        f"{send}"
        f"print(io.recvall(timeout=5).decode(errors='replace'))\n"
    )


def solve_with_angr(
    path: str,
    *,
    find_markers: tuple[bytes, ...] = _GOOD,
    avoid_markers: tuple[bytes, ...] = _BAD,
    input_len: int = 48,
    use_argv: bool = False,
    printable: bool = True,
    step_budget: int = 60_000,
    timeout: float | None = None,
    cancel: threading.Event | None = None,
    max_active: int = 2000,
    flag_pattern: str | None = None,
    find_addrs: tuple[int, ...] = (),
    avoid_addrs: tuple[int, ...] = (),
    prefer_addresses: bool = True,
) -> AngrResult:
    if not HAS_ANGR:
        return AngrResult(False, reason="angr not installed")

    log: list[str] = []
    if prefer_addresses and not find_addrs:
        find_addrs, avoid_addrs, rlog = resolve_branch_targets(
            path, find_markers=find_markers, avoid_markers=avoid_markers
        )
        log.extend(rlog)
    find_set = set(find_addrs)
    avoid_set = set(avoid_addrs)
    if find_set:
        log.append(
            "address-guided: find=["
            + ", ".join(hex(a) for a in sorted(find_set))
            + "] avoid=["
            + ", ".join(hex(a) for a in sorted(avoid_set))
            + "]"
        )
    try:
        proj = angr.Project(path, auto_load_libs=False)
    except Exception as exc:
        return AngrResult(
            False,
            reason=f"angr could not load the target: {exc}",
            log=log,
            confidence=grade_confidence(None, flag_pattern),
        )

    sym = claripy.BVS("input", 8 * input_len)
    if use_argv:
        state = proj.factory.full_init_state(args=[path, sym])
    else:
        stdin = angr.SimFileStream(name="stdin", content=sym, has_end=True)
        state = proj.factory.full_init_state(
            stdin=stdin,
            add_options={angr.options.LAZY_SOLVES, angr.options.ZERO_FILL_UNCONSTRAINED_MEMORY},
        )
    if printable:
        for i in range(input_len):
            byte = sym.get_byte(i)
            state.solver.add(claripy.Or(byte == 0, claripy.And(byte >= 0x20, byte <= 0x7E)))

    simgr = proj.factory.simulation_manager(state)
    try:
        simgr.use_technique(angr.exploration_techniques.LoopSeer(bound=64))
    except Exception:  # pragma: no cover - LoopSeer needs a CFG on some versions
        pass

    lower_find = tuple(m.lower() for m in find_markers)
    lower_avoid = tuple(m.lower() for m in avoid_markers)

    def _marker_find(st) -> bool:
        return any(m in st.posix.dumps(1).lower() for m in lower_find)

    def _marker_avoid(st) -> bool:
        return any(m in st.posix.dumps(1).lower() for m in lower_avoid)

    def _run(simgr, find, avoid, steps, s_deadline):
        while simgr.active and not simgr.stashes.get("found") and steps < step_budget:
            steps_used[0] = steps
            if cancel is not None and cancel.is_set():
                return AngrResult(
                    False,
                    reason=f"cancelled after {steps} steps ({len(simgr.active)} active left)",
                    explored=steps,
                    log=log,
                    confidence=grade_confidence(None, flag_pattern),
                )
            if s_deadline is not None and time.monotonic() > s_deadline:
                return AngrResult(
                    False,
                    reason=f"wall-clock timeout after {steps} steps ({len(simgr.active)} active left)",
                    explored=steps,
                    log=log,
                    confidence=grade_confidence(None, flag_pattern),
                )
            if len(simgr.active) > max_active:
                return AngrResult(
                    False,
                    reason=(
                        f"state explosion - {len(simgr.active)} active states "
                        f"exceeds cap of {max_active} after {steps} steps"
                    ),
                    explored=steps,
                    log=log,
                    confidence=grade_confidence(None, flag_pattern),
                )
            simgr.explore(find=find, avoid=avoid, num_find=1, n=20)
            steps += 20
            steps_used[0] = steps
            if steps % 8000 == 0:
                log.append(f"...{steps} steps, {len(simgr.active)} active")
        steps_used[0] = steps
        return None

    steps_used = [0]
    deadline2 = time.monotonic() + timeout if timeout is not None else None

    def _addr_find(st) -> bool:
        return st.addr in find_set

    def _addr_avoid(st) -> bool:
        return st.addr in avoid_set

    if find_set:
        failure = _run(simgr, _addr_find, _addr_avoid, 0, deadline2)
        if failure is not None:
            return failure
        if simgr.stashes.get("found"):
            found = simgr.stashes["found"][0]
            raw_in = found.posix.dumps(0)
            win_in = (
                raw_in.split(b"\x00")[0] if not use_argv else found.solver.eval(sym, cast_to=bytes).split(b"\x00")[0]
            )
            out = found.posix.dumps(1)
            flags = extract_flags(out, flag_pattern) or extract_flags(win_in, flag_pattern)
            flag = flags[0] if flags else (win_in.decode("utf-8", "replace") or None)
            return AngrResult(
                ok=True,
                stdin=win_in,
                flag=flag,
                stdout=out,
                found=len(simgr.stashes["found"]),
                explored=steps_used[0],
                script=_emit_script(path, win_in, use_argv),
                log=log,
                confidence=grade_confidence(flag, flag_pattern),
            )
        if avoid_set:
            try:
                simgr.move(from_stash="avoided", to_stash="active")
                simgr.move(from_stash="deadended", to_stash="active")
            except Exception:  # pragma: no cover - stash names are fixed
                pass
        if not simgr.active:
            simgr = proj.factory.simulation_manager(state)
        log.append("marker fallback: address-guided explore found no success state")
        find, avoid = _marker_find, _marker_avoid
    else:
        find, avoid = _marker_find, _marker_avoid

    found_result = _run(simgr, find, avoid, 0, deadline2)
    if found_result is not None:
        return found_result
    if not simgr.stashes.get("found"):
        return AngrResult(
            False,
            reason=f"no success path within {step_budget} steps ({len(simgr.active)} active left)",
            explored=steps_used[0],
            log=log,
            confidence=grade_confidence(None, flag_pattern),
        )

    found = simgr.stashes["found"][0]
    raw_in = found.posix.dumps(0)
    win_in = raw_in.split(b"\x00")[0] if not use_argv else found.solver.eval(sym, cast_to=bytes).split(b"\x00")[0]
    out = found.posix.dumps(1)
    flags = extract_flags(out, flag_pattern) or extract_flags(win_in, flag_pattern)
    if flags:
        flag = flags[0]
    else:
        flag = win_in.decode("utf-8", "replace") or None
    return AngrResult(
        ok=True,
        stdin=win_in,
        flag=flag,
        stdout=out,
        found=len(simgr.stashes["found"]),
        explored=steps_used[0],
        script=_emit_script(path, win_in, use_argv),
        log=log,
        confidence=grade_confidence(flag, flag_pattern),
    )
