"""Runtime-only flag recovery: trace the target under gdb and decode its registers/memory.

For x86 ELF challenges where the answer never exists as a static string, register
arithmetic, stack-built strings, value checks (the sw-12..16 class): a generic gdb
recipe breaks on the comparison/print surface, snapshots at every stop, and feeds a
small candidate set on stdin so input-reading targets progress. Each stop's raw
snapshot is decoded by trace_snapshots.decode_flag_candidates; a first run with
default input plus up to two feed-forward runs (numeric candidates re-fed as stdin)
cover value-check binaries.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from triage_web.autopwn import runner
from triage_web.autopwn.trace_snapshots import FLAG_PATTERN
from triage_web.autopwn.tracer import TraceAdapter

TRACE_SYMS = ("scanf", "__isoc99_scanf", "printf", "puts", "strcmp", "strncmp", "memcmp", "gets", "fgets")
WRITE_SYSCALL_CATCH = "catch syscall write"
DEFAULT_STDIN_LINES = (b"0", b"1", b"-1", b"4919", b"31337", b"flag{test}", b"password")
MAX_RUNS = 3
MAX_STDIN_LINES = 32
_DEC_RE = re.compile(r"-?\d{1,19}")
_HEX_RE = re.compile(r"[0-9a-fA-F]{1,16}")
_STDIN_PREFIX = ".gdb_answers_stdin"


@dataclass
class GdbAnswersResult:
    ok: bool
    flag: str | None
    candidates: list[str]
    reason: str
    log: list[str] = field(default_factory=list)


def _imports_of(path: Path) -> frozenset[str]:
    try:
        from triage_web.loader import BinaryLoader

        loader = BinaryLoader(str(path))
        try:
            return frozenset(i["name"].split("@")[0] for i in loader.get_imports())
        finally:
            loader.close()
    except Exception:
        return frozenset()


def _arch_of(path: Path) -> tuple[str, str]:
    try:
        from triage_web.loader import BinaryLoader

        loader = BinaryLoader(str(path))
        try:
            info = loader.get_info()
            return str(info.get("format", "?")), str(info.get("arch", "?"))
        finally:
            loader.close()
    except Exception:
        return ("?", "?")


def _gate_refusal(path: Path) -> str | None:
    if runner.target_kind(path) != "elf":
        return f"not an ELF ({runner.target_kind(path)})"
    fmt, arch = _arch_of(path)
    if fmt != "ELF":
        return f"not an ELF ({fmt})"
    if arch not in ("x86", "x86_64"):
        return f"unsupported arch {arch}"
    from triage_web.autopwn.tracer import gdb_probe

    if gdb_probe() == "missing":
        return "gdb unavailable"
    return None


def build_gdb_cmds(imports: Iterable[str]) -> tuple[str, ...]:
    known = set(imports)
    hits = tuple(f"break {sym}" for sym in TRACE_SYMS if sym in known)
    return hits or (WRITE_SYSCALL_CATCH,)


def _stage_stdin(workdir: Path, lines: list[bytes], run_idx: int) -> str:
    name = f"{_STDIN_PREFIX}_{run_idx}.txt"
    (workdir / name).write_bytes(b"\n".join(lines) + b"\n")
    return name


def _numeric_feed(candidates: Iterable[str]) -> list[str]:
    feed: list[str] = []
    for cand in candidates:
        if _DEC_RE.fullmatch(cand):
            feed.append(cand)
            continue
        if _HEX_RE.fullmatch(cand) and int(cand, 16) < (1 << 63):
            feed.append(str(int(cand, 16)))
            feed.append(cand)
    seen: dict[str, None] = {}
    for line in feed:
        seen.setdefault(line, None)
    return list(seen)[:MAX_STDIN_LINES]


def _flag_shaped(candidates: Iterable[str], pattern: re.Pattern[str]) -> list[str]:
    seen: dict[str, None] = {}
    for cand in candidates:
        if pattern.search(cand):
            seen.setdefault(cand, None)
    return list(seen)


def solve_gdb_answers(
    path: str | Path,
    *,
    flag_pattern: str | None = None,
    timeout: float = 120.0,
    args: tuple[str, ...] = (),
    stdin: str = "",
) -> GdbAnswersResult:
    binary = Path(path).resolve()
    log: list[str] = []
    refusal = _gate_refusal(binary)
    if refusal:
        return GdbAnswersResult(False, None, [], refusal, log)
    try:
        pattern = re.compile(flag_pattern) if flag_pattern else FLAG_PATTERN
    except re.error as exc:
        return GdbAnswersResult(False, None, [], f"invalid flag pattern: {exc}", log)
    cmds = build_gdb_cmds(_imports_of(binary))
    log.append(f"cmds={list(cmds)}")
    stdin_lines = list(DEFAULT_STDIN_LINES)
    if stdin:
        stdin_lines = [stdin.encode(), *stdin_lines]
    seen: dict[str, None] = {}
    matched: list[str] = []
    reason = ""
    adapter = TraceAdapter()
    run_budget = max(10.0, timeout / MAX_RUNS)
    for run_idx in range(MAX_RUNS):
        staged = _stage_stdin(binary.parent, stdin_lines[:MAX_STDIN_LINES], run_idx)
        try:
            result = adapter.run(binary, gdb_cmds=cmds, max_seconds=run_budget, stdin=staged, argv=tuple(args))
        finally:
            try:
                (binary.parent / staged).unlink(missing_ok=True)
            except OSError:
                pass
        if not result.events:
            reason = f"trace failed: {result.reason}: {result.note}"
            if not result.note:
                reason = f"trace failed: {result.reason}"
            break
        for answer in result.answers:
            for cand in answer["candidates"]:
                seen.setdefault(cand, None)
        all_cands = list(seen)
        matched = _flag_shaped(all_cands, pattern)
        log.append(f"run {run_idx + 1}: reason={result.reason} stops={len(result.answers)} decoded={len(all_cands)}")
        if matched:
            reason = f"flag candidate matched after {run_idx + 1} trace run(s)"
            break
        reason = f"no flag-shaped candidate in runtime state after {run_idx + 1} trace run(s)"
        feed = _numeric_feed(all_cands)
        if not feed:
            break
        stdin_lines = [line.encode() for line in feed]
        log.append(f"feed-forward {len(feed)} numeric candidate(s)")
    if matched:
        log.append(f"all_candidates={', '.join(list(seen)[:12])[:500]}")
    else:
        log.append(f"all_candidates={', '.join(list(seen)[:16])[:500]}")
    return GdbAnswersResult(bool(matched), matched[0] if matched else None, matched, reason, log)
