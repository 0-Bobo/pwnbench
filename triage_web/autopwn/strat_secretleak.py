from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from triage_web.autopwn.runner import _prepare_loader, extract_flags, run_target
from triage_web.autopwn.strat_emulate import HAS_UNICORN, emulate_for_flag
from triage_web.engine import Disassembler
from triage_web.loader import BinaryLoader


@dataclass
class SecretLeakResult:
    ok: bool
    flag: str | None = None
    secret: bytes | None = None
    func: str | None = None
    reason: str = ""
    log: list[str] = field(default_factory=list)


def solve_secretleak(path: str, *, timeout: float = 30.0) -> SecretLeakResult:
    if not HAS_UNICORN:
        return SecretLeakResult(False, reason="unicorn not installed")

    ldr = BinaryLoader(path)
    log: list[str] = []
    try:
        info = ldr.get_info()
        if info["format"] != "ELF" or info["arch"] not in ("x86", "x86_64"):
            return SecretLeakResult(False, reason=f"unsupported target: {info['arch']} {info['format']}")

        try:
            disasm = Disassembler(arch=info["arch"], bits=info["bits"])
        except Exception as exc:  # pragma: no cover - only if capstone is missing
            return SecretLeakResult(False, reason=f"no disassembler available: {exc}")

        found = _find_rand_caller(ldr, disasm)
        if found is None:
            return SecretLeakResult(False, reason="no helper function calling rand() found")
        func, _addr = found
        log.append(f"candidate secret-builder: {func}()")

        real_libc = _companion_libc(path)
        log.append(f"real libc: {real_libc or 'host default (no paired libs.zip found)'}")

        r = emulate_for_flag(path, func=func, real_libc=real_libc or "libc.so.6", capture_retval_cstr=True)
        secret = r.retval_cstr
        if not secret:
            return SecretLeakResult(False, func=func, reason="emulated function returned no usable C string", log=log)
        log.append(f"recovered secret: {secret!r}")

        proc = run_target(path, stdin=secret + b"\n", timeout=timeout)
        flags = extract_flags(proc.stdout + proc.stderr)
        if flags:
            return SecretLeakResult(True, flags[0], secret, func, log=log)
        if not proc.runnable:
            return SecretLeakResult(
                False, secret=secret, func=func, reason=f"cannot run target here: {proc.text[:200]}", log=log
            )
        return SecretLeakResult(
            False,
            secret=secret,
            func=func,
            reason=f"replayed secret but no flag (rc={proc.returncode}); {proc.text[:300]!r}",
            log=log,
        )
    finally:
        ldr.close()


def _companion_libc(path: str) -> str | None:
    p = Path(path)
    _prepare_loader(p)
    libc = p.parent / "libc.so.6"
    return str(libc) if libc.exists() else None


def _code_at(ldr, vaddr: int, size: int) -> bytes:
    raw = bytes(ldr._raw)
    for s in ldr.get_sections():
        off, sz, va = s.get("offset", -1), s.get("size", 0), s.get("vaddr")
        if va and va <= vaddr < va + sz:
            start = off + (vaddr - va)
            return raw[start : start + size]
    return b""


def _find_rand_caller(ldr, disasm) -> tuple[str, int] | None:
    rand_plt = next((i.get("address") for i in ldr.get_imports() if i["name"].split("@")[0] == "rand"), None)
    if not rand_plt:
        return None
    funcs = sorted(ldr.get_functions(), key=lambda nf: nf[1])
    addrs = [a for _, a in funcs]
    for i, (name, addr) in enumerate(funcs):
        if name in ("main", "_start", "_init", "_fini", "frame_dummy"):
            continue
        end = addrs[i + 1] if i + 1 < len(addrs) else addr + 0x300
        code = _code_at(ldr, addr, min(max(end - addr, 0), 0x300))
        if not code:
            continue
        for insn in disasm.disassemble(code, addr):
            if insn["mnemonic"] != "call":
                continue
            try:
                target = int(insn["op_str"].split()[0], 16)
            except ValueError:
                continue
            if target == rand_plt:
                return name, addr
    return None
