"""Triton concolic strategy: wire the solvers.py Triton template
(`_triton_solve_flag`, a hand-fill worksheet) into autopwn as a real,
evidence-driven strategy.

The template's knobs are auto-populated from the evidence rows (evidence.collect)
and recon branch analysis:

- CHECK_ADDR    the evidence compare site: a ``cmp_value`` row's ``addr`` (the
                PLT stub of the compare import for unicorn-produced rows, the
                caller return-site for gdb-produced rows),
- INPUT_LEN     the longest printable side of any ``cmp_value`` row (the
                expected answer length is the best input-length guess), else
                the template's 32 default,
- INPUT_ADDR    a fixed scratch page (0x70000000). No evidence row carries a
                real input-buffer address, so the script leans on the
                template's calling convention (first arg -> rdi/[esp+4] points
                at the buffer); targets that read a hardcoded global buffer
                instead are an honest limit this phase,
- SUCCESS/FAIL  ``strat_angr.resolve_branch_targets`` find/avoid sites (recon
                branch analysis, read-only reuse), first entry each.

The script runs through the existing sandbox ``run_script`` plumbing; its
``TT-CANDIDATE`` output is parsed, replayed against the real target via
``run_target`` (the evidence-input finishing convention) and validated with
the package flag oracle, so the existing solve() finishing path takes over.
Triton stays optional: the strategy scores None (no plan row) when the probe
cannot find triton in the environment the solver script will actually run in,
and every run-time failure degrades to an honest Attempt reason.
"""

from __future__ import annotations

import functools
import importlib.util
import logging
import re
from dataclasses import dataclass, field
from pathlib import Path

from triage_web.autopwn.runner import (
    extract_flags,
    run_script,
    run_target,
    target_kind,
)

log = logging.getLogger(__name__)

INPUT_ADDR = 0x70000000  # scratch symbolic buffer; above any normal image, below the template stack
_DEFAULT_INPUT_LEN = 32  # the template's own default
_MAX_INPUT_LEN = 128  # keep the symbolic model tractable
_INSN_CAP = 200_000  # template loop cap
_DEFAULT_PATTERN = r"flag\{[^}\n]{4,190}\}"

_CANDIDATE_RE = re.compile(r"TT-CANDIDATE ([0-9a-fA-F]+)")


def triton_probe() -> str:
    """Availability of triton in this interpreter (the one run_script uses
    for solver scripts): exactly "native" | "missing".

    Mirrors tracer.gdb_probe's two-tier shape: ``importlib.util.find_spec("triton")``,
    the HAS_Z3 precedent (strat_z3). Cached with lru_cache(maxsize=1).
    """
    return "native" if importlib.util.find_spec("triton") is not None else "missing"


triton_probe = functools.lru_cache(maxsize=1)(triton_probe)


@dataclass
class TritonPlanData:
    """Auto-populated knobs for the solvers.py Triton template."""

    check_addr: int | None = None
    input_addr: int = INPUT_ADDR
    input_len: int = _DEFAULT_INPUT_LEN
    side_len: int | None = None  # longest printable compare side; None = input length defaulted
    success_addr: int | None = None
    fail_addr: int | None = None
    notes: list[str] = field(default_factory=list)


@dataclass
class TritonResult:
    ok: bool = False
    flag: str | None = None
    candidate: bytes | None = None
    script: str = ""
    reason: str = ""
    log: list[str] = field(default_factory=list)


def _row_addr(row: dict) -> int:
    addr = row.get("addr")
    try:
        return int(str(addr), 16)
    except (TypeError, ValueError):
        return 0


def gather(path: str, rows) -> TritonPlanData | None:
    """Auto-populate the template knobs from evidence rows + recon branch
    analysis. Returns None when no ``cmp_value`` row carries a usable compare
    address - the strategy then honestly declines (never a plan row that
    cannot run)."""
    data = TritonPlanData()
    cmp_rows = [r for r in rows if r.get("kind") == "cmp_value"]
    if not cmp_rows:
        data.notes.append("no cmp_value rows: no inline compare site to anchor CHECK_ADDR")
        return None
    addr = _row_addr(cmp_rows[0])
    if not addr:
        data.notes.append("cmp_value row has no usable compare address")
        return None
    data.check_addr = addr
    data.notes.append(
        f"CHECK_ADDR {addr:#x} from the first cmp_value row (note={cmp_rows[0].get('note') or 'compare'!r})"
    )
    sides: list[int] = []
    for row in cmp_rows:
        value = row.get("value")
        if isinstance(value, dict):
            for side in (value.get("a"), value.get("b")):
                if isinstance(side, str) and side and side.isprintable():
                    sides.append(len(side))
    if sides:
        data.side_len = min(max(sides), _MAX_INPUT_LEN)
        data.input_len = data.side_len
        data.notes.append(f"INPUT_LEN {data.input_len} from the longest printable compare side")
    else:
        data.notes.append(f"INPUT_LEN defaulted to {data.input_len} (no printable compare sides)")
    # recon branch analysis (read-only reuse of strat_angr.resolve_branch_targets)
    from triage_web.autopwn.strat_angr import resolve_branch_targets

    find, avoid, resolve_log = resolve_branch_targets(path)
    if find:
        data.success_addr = find[0]
        data.notes.append(f"SUCCESS_ADDR {find[0]:#x} from recon branch analysis ({len(find)} find site(s))")
    else:
        data.notes.append("SUCCESS_ADDR unresolved: the script runs to the instruction cap and reports honestly")
    if avoid:
        data.fail_addr = avoid[0]
        data.notes.append(f"FAIL_ADDR {avoid[0]:#x} from recon branch analysis")
    data.notes.extend(resolve_log)
    return data


def _build_script(binary: str, bits: int, data: TritonPlanData) -> str:
    """Emit the auto-populated solver script (solvers.py _triton_solve_flag
    logic with the config block filled from evidence/recon and structured
    TT- diagnostics added)."""
    success = data.success_addr or 0
    fail = data.fail_addr or 0
    assert data.check_addr, "gather() guarantees a compare address before a script is built"
    return (
        f"import sys\n"
        f"BINARY = {binary!r}\n\n"
        f"# auto-populated by strat_triton.gather (evidence rows + recon branch analysis)\n"
        f"CHECK_ADDR   = {data.check_addr:#x}      # the evidence compare site\n"
        f"INPUT_ADDR   = {data.input_addr:#x}   # scratch symbolic buffer (rdi/[esp+4] convention)\n"
        f"INPUT_LEN    = {data.input_len}            # from the longest printable compare side\n"
        f"SUCCESS_ADDR = {success:#x}      # recon find site (0 = unresolved, run to cap)\n"
        f"FAIL_ADDR    = {fail:#x}      # recon avoid site (0 = none)\n\n"
        f"try:\n"
        f"    from triton import TritonContext, ARCH, Instruction, MemoryAccess, MODE\n"
        f"except ImportError:\n"
        f'    print("TRITON_UNAVAILABLE: the solver environment has no triton; cannot run")\n'
        f"    sys.exit(3)\n"
        f"try:\n"
        f"    import lief\n"
        f"except ImportError:\n"
        f'    print("TRITON_UNAVAILABLE: the solver environment has no lief; cannot run")\n'
        f"    sys.exit(3)\n\n"
        f"ctx = TritonContext(ARCH.X86_64 if {bits} == 64 else ARCH.X86)\n"
        f"ctx.setMode(MODE.ALIGNED_MEMORY, True)\n"
        f"ctx.setMode(MODE.CONSTANT_FOLDING, True)\n\n"
        f"# map the binary image so call targets / rodata resolve\n"
        f"bin_ = lief.parse(BINARY)\n"
        f"if bin_ is None:\n"
        f'    print("TT-NOMAP: lief could not parse the binary; cannot run")\n'
        f"    sys.exit(4)\n"
        f'for seg in getattr(bin_, "segments", []):\n'
        f"    if int(seg.virtual_size) and list(seg.content):\n"
        f"        ctx.setConcreteMemoryAreaValue(int(seg.virtual_address), bytes(seg.content))\n\n"
        f"sp = 0x7fffff00\n"
        f"ctx.setConcreteRegisterValue(ctx.registers.rsp if {bits}==64 else ctx.registers.esp, sp)\n"
        f"ctx.setConcreteRegisterValue(ctx.registers.rbp if {bits}==64 else ctx.registers.ebp, sp)\n\n"
        f"# symbolise the input buffer\n"
        f"for i in range(INPUT_LEN):\n"
        f"    ctx.setConcreteMemoryValue(MemoryAccess(INPUT_ADDR + i, 1), 0x41)\n"
        f'    ctx.symbolizeMemory(MemoryAccess(INPUT_ADDR + i, 1), f"flag_{{i}}")\n\n'
        f"# common calling convention: first arg -> rdi/[esp+4] points at the buffer\n"
        f"if {bits} == 64:\n"
        f"    ctx.setConcreteRegisterValue(ctx.registers.rdi, INPUT_ADDR)\n"
        f"else:\n"
        f"    ctx.setConcreteMemoryValue(MemoryAccess(sp + 4, 4), INPUT_ADDR)\n\n"
        f"pc = CHECK_ADDR\n"
        f'assert pc, "CHECK_ADDR must be set"\n'
        f"ctx.setConcreteRegisterValue(ctx.registers.rip if {bits}==64 else ctx.registers.eip, pc)\n\n"
        f"hit_success = False\n"
        f"hit_fail = False\n"
        f"steps = 0\n"
        f"for steps in range(1, {_INSN_CAP + 1}):\n"
        f"    opc = ctx.getConcreteMemoryAreaValue(pc, 16)\n"
        f"    inst = Instruction(pc, opc)\n"
        f"    ctx.processing(inst)\n"
        f"    pc = ctx.getConcreteRegisterValue(ctx.registers.rip if {bits}==64 else ctx.registers.eip)\n"
        f"    if SUCCESS_ADDR and pc == SUCCESS_ADDR:\n"
        f"        hit_success = True\n"
        f"        break\n"
        f"    if FAIL_ADDR and pc == FAIL_ADDR:\n"
        f"        hit_fail = True\n"
        f"        break\n"
        f"    if pc == 0:\n"
        f"        break\n\n"
        f"if hit_fail:\n"
        f'    print(f"TT-FAILBRANCH reached FAIL_ADDR after {{steps}} insns; the concrete path is wrong")\n'
        f"    sys.exit(4)\n\n"
        f"# conjunction of every branch actually taken -> ask for an input model\n"
        f"cond = ctx.getPathPredicate()\n"
        f"model = ctx.getModel(cond) if cond is not None else {{}}\n"
        f"if not model:\n"
        f'    print(f"TT-NOMODEL no path-predicate model after {{steps}} insns '
        f'(hit_success={{hit_success}}); the concrete path may be wrong")\n'
        f"    sys.exit(4)\n\n"
        f"out = bytearray(INPUT_LEN)\n"
        f"filled = 0\n"
        f"for sym_id, sm in model.items():\n"
        f'    alias = ctx.getSymbolicVariable(sym_id).getAlias()   # "flag_<i>"\n'
        f'    idx = int(alias.split("_")[1])\n'
        f"    if 0 <= idx < INPUT_LEN:\n"
        f"        out[idx] = sm.getValue() & 0xff\n"
        f"        filled += 1\n"
        f'print(f"TT-STATE hit_success={{hit_success}} insns={{steps}} model_vars={{filled}}")\n'
        f'print("TT-CANDIDATE " + bytes(out).hex())\n'
        f'print("candidate input:", bytes(out))\n'
    )


def _parse_candidate(text: str) -> bytes | None:
    matches = _CANDIDATE_RE.findall(text)
    if not matches:
        return None
    try:
        return bytes.fromhex(matches[-1])
    except ValueError:
        return None


def _diagnostic(text: str) -> str:
    lines = [ln for ln in text.splitlines() if ln.startswith("TT-") and not ln.startswith("TT-CANDIDATE")]
    return lines[-1] if lines else ""


def solve_triton(
    path: str,
    *,
    flag_pattern: str | None = None,
    timeout: float = 90.0,
    cancel=None,
) -> TritonResult:
    """Local-only concolic solve: re-collect evidence rows, auto-populate the
    template, run the script in the sandbox, validate the candidate against
    the flag oracle (direct, then replayed on the real target)."""
    res = TritonResult()
    path = str(Path(path).resolve())
    if target_kind(path) != "elf":
        res.reason = "not an ELF target"
        return res
    if triton_probe() == "missing":
        res.reason = "triton unavailable in the solver environment; strategy cannot run"
        return res
    try:
        from triage_web.loader import BinaryLoader

        ldr = BinaryLoader(path)
        try:
            bits, arch = ldr.bits, ldr.arch
        finally:
            ldr.close()
    except Exception as exc:
        res.reason = f"loader failed ({exc})"
        return res
    if arch not in ("x86", "x86_64") or bits not in (32, 64):
        res.reason = f"unsupported arch for Triton concolic: {arch}/{bits}bit"
        return res
    # read-only reuse of evidence.collect for the evidence rows
    from triage_web.autopwn.evidence import collect as collect_evidence_rows

    rows = collect_evidence_rows(path, flag_pattern=flag_pattern)
    if cancel is not None and cancel.is_set():
        res.reason = "cancelled"
        return res
    data = gather(path, rows)
    if data is None:
        has_cmp = any(isinstance(r, dict) and r.get("kind") == "cmp_value" for r in rows)
        res.reason = "no usable compare evidence: " + (
            "cmp_value rows exist but none carries a usable compare address"
            if has_cmp
            else "evidence.collect returned no cmp_value rows"
        )
        return res
    res.log.extend(data.notes)
    res.script = _build_script(str(path), bits, data)
    proc = run_script(res.script, timeout=timeout, cancel=cancel)
    out = proc.stdout + proc.stderr
    text = out.decode("utf-8", "replace")
    res.log.extend(ln for ln in text.splitlines() if ln.startswith("TT-") or ln.startswith("TRITON_UNAVAILABLE"))
    if "TRITON_UNAVAILABLE" in text:
        res.reason = "solver environment reported triton unavailable at run time (probe raced or drifted)"
        return res
    if not proc.runnable:
        res.reason = proc.note or "sandbox could not run the solver script"
        return res
    if proc.timed_out:
        res.reason = f"solver script timed out after {timeout:.0f}s"
        return res
    candidate = _parse_candidate(text)
    diag = _diagnostic(text)
    if candidate is None:
        res.reason = diag or "no TT-CANDIDATE in the solver output"
        return res
    res.candidate = candidate
    from triage_web.autopwn import _flag_accepted

    cand_str = candidate.decode("utf-8", "ignore").strip("\x00\r\n")
    if cand_str and _flag_accepted(cand_str, flag_pattern):
        res.ok = True
        res.flag = cand_str
        res.reason = "triton model candidate accepted by the flag oracle directly"
        return res
    # evidence-input replay convention: feed the candidate to the real target
    replay = run_target(path, stdin=candidate + b"\n", timeout=15.0, cancel=cancel)
    flags = extract_flags(replay.stdout + replay.stderr, flag_pattern)
    flag = next((f for f in flags if _flag_accepted(f, flag_pattern)), None)
    if flag is not None:
        res.ok = True
        res.flag = flag
        res.reason = f"triton candidate replayed on the target; oracle-accepted ({len(flags)} flag hit(s))"
        return res
    res.reason = (diag or "triton candidate did not validate") + "; replay produced no oracle-accepted flag"
    return res
