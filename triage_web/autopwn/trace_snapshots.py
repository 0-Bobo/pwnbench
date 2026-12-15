"""The trace snapshot schema contract ("triage-trace/1"): the stable seam across both trace sources.

The snapshot SCHEMA is the stable contract across both sources, gdb on the host (the
batch-Python driver) and the unicorn emulator (strat_emulate hooks) emit rows that
normalize() turns into one identical shape; consumers (the SSE endpoint, the frontend
renderers) bind to the schema, never to a source.

Every event carries schema:"triage-trace/1", the field set verbatim
(``ts``, ``event``, ``regs``, ``stack_frames``, ``heap``, ``highlight``) plus additive-only
fields (``seq``, ``source``, ``pid``, ``sp``, ``regions``, ``stack_mem_hex``). Every address is a
lowercase ``0x…`` hex string (JS numbers lose precision beyond 2^53); numeric ``size`` fields
stay ints. Unknown fields are dropped (forward-compat: ignorable); malformed rows return
None (skip, never raise).

This module is INSIDE the fail_under=100 coverage gate, all snapshot
building/normalizing/joining/coalescing logic lives here, so the coverage-omit-listed
strat_emulate.py emits through it without breaking the gate.
"""

from __future__ import annotations

import os
import re
import struct
import time
from collections import deque
from collections.abc import Callable

SCHEMA_VERSION = "triage-trace/1"
EVENTS = ("stop", "alloc", "free", "exit")
SOURCES = ("gdb", "unicorn")

# Caps and cadence constants, env-overridable at import (mirrors server.py's
# os.environ.get-at-import pattern). Defaults are research-derived:
# PUMP_N 1200 ≈ 4 snapshots/s at the measured 4,871 stepi/s; 20/s coalescing
# rate cap; 5,000-snapshot and 120 s hard caps per run.
PUMP_N_DEFAULT = int(os.environ.get("TRIAGE_TRACE_PUMP_N", "1200"))
SNAPSHOT_RATE_CAP = int(os.environ.get("TRIAGE_TRACE_RATE_CAP", "20"))
MAX_SNAPSHOTS = int(os.environ.get("TRIAGE_TRACE_MAX_SNAPSHOTS", "5000"))
STACK_MEM_BYTES = int(os.environ.get("TRIAGE_TRACE_STACK_MEM", "256"))
STACK_SCAN_WORDS = int(os.environ.get("TRIAGE_TRACE_STACK_WORDS", "64"))
DATA_SCAN_BYTES = int(os.environ.get("TRIAGE_TRACE_DATA_SCAN", "65536"))
TRACE_MAX_SECONDS = float(os.environ.get("TRIAGE_TRACE_MAX_SECONDS", "120"))


def _hex(value: object) -> str:
    """Coerce an address to a lowercase ``0x…`` hex string; ValueError on anything else."""
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise ValueError(f"not an address: {value!r}")
    if isinstance(value, int):
        if value < 0:
            raise ValueError(f"negative address: {value!r}")
        return hex(value)
    text = value.strip().lower()
    if text.startswith("0x"):
        text = text[2:]
    if not text or any(ch not in "0123456789abcdef" for ch in text):
        raise ValueError(f"not an address: {value!r}")
    return "0x" + text


def _addr_field(value: object) -> str | None:
    """Coerce an optional address field: None when absent, ValueError when present-but-garbage."""
    if value is None:
        return None
    return _hex(value)


def _ts(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0.0
    return float(value)


def _pid(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _frame(fr: object) -> dict | None:
    """Normalize one stack frame; non-dict frames are skipped, garbage addresses reject the row."""
    if not isinstance(fr, dict):
        return None
    name = fr.get("name")
    frame: dict = {"name": name if isinstance(name, str) else None, "vars": []}
    lo = _addr_field(fr.get("lo"))
    if lo is not None:
        frame["lo"] = lo
    hi = _addr_field(fr.get("hi"))
    if hi is not None:
        frame["hi"] = hi
    vars_raw = fr.get("vars")
    if isinstance(vars_raw, list):
        for var_raw in vars_raw:
            if not isinstance(var_raw, dict):
                continue
            var_name = var_raw.get("name")
            var: dict = {"name": var_name if isinstance(var_name, str) else None}
            addr = _addr_field(var_raw.get("addr"))
            if addr is not None:
                var["addr"] = addr
            size = var_raw.get("size")
            if isinstance(size, int) and not isinstance(size, bool):
                var["size"] = size
            frame["vars"].append(var)
    return frame


def _heap_row(row: object) -> dict:
    if not isinstance(row, dict):
        raise ValueError(f"malformed heap row: {row!r}")
    state = row.get("state")
    tag = row.get("tag")
    return {
        "lo": _hex(row.get("lo")),
        "hi": _hex(row.get("hi")),
        "state": state if state in ("live", "freed") else "live",
        "tag": tag if isinstance(tag, str) else "",
    }


def _region(rg: object) -> dict:
    if not isinstance(rg, dict):
        raise ValueError(f"malformed region row: {rg!r}")
    path = rg.get("path")
    return {"lo": _hex(rg.get("lo")), "hi": _hex(rg.get("hi")), "path": path if isinstance(path, str) else ""}


def normalize(raw: object, *, source: str, seq: int) -> dict | None:
    """Normalize one raw trace row into the "triage-trace/1" contract.

    Returns None for non-dict input, a source outside SOURCES, an unknown/malformed
    ``event``, or any present-but-unparseable address value. Unknown fields are dropped;
    missing optional containers get empty defaults so consumers always see the full key
    set. Never raises on any input shape: None is the only failure mode.
    """
    if not isinstance(raw, dict):
        return None
    if source not in SOURCES:
        return None
    event = raw.get("event")
    if event not in EVENTS:
        return None
    out: dict = {
        "schema": SCHEMA_VERSION,
        "seq": seq,
        "source": source,
        "event": event,
        "ts": _ts(raw.get("ts")),
        "pid": _pid(raw.get("pid")),
        "sp": None,
        "regs": {},
        "stack_frames": [],
        "heap": [],
        "regions": [],
        "stack_mem_hex": None,
        "highlight": {"dangling": []},
    }
    try:
        sp = _addr_field(raw.get("sp"))
        if sp is not None:
            out["sp"] = sp
        regs_raw = raw.get("regs")
        if isinstance(regs_raw, dict):
            for reg_name, reg_value in regs_raw.items():
                out["regs"][str(reg_name)] = _hex(reg_value)
        frames_raw = raw.get("stack_frames")
        if isinstance(frames_raw, list):
            for fr in frames_raw:
                frame = _frame(fr)
                if frame is not None:
                    out["stack_frames"].append(frame)
        heap_raw = raw.get("heap")
        if isinstance(heap_raw, list):
            for row in heap_raw:
                out["heap"].append(_heap_row(row))
        regions_raw = raw.get("regions")
        if isinstance(regions_raw, list):
            for rg in regions_raw:
                out["regions"].append(_region(rg))
        mem_hex = raw.get("stack_mem_hex")
        if isinstance(mem_hex, str):
            out["stack_mem_hex"] = mem_hex[: STACK_MEM_BYTES * 2]
        highlight = raw.get("highlight")
        if isinstance(highlight, dict):
            dangling = highlight.get("dangling")
            if isinstance(dangling, list):
                out["highlight"]["dangling"] = [_hex(addr) for addr in dangling]
    except ValueError:
        return None
    return out


class DanglingTracker:
    """Host-side alloc/free table and the dangling-pointer join.

    The highlight is a computed host-side join, not an observation: ``free`` flips a live
    range to ``freed`` (range retained), and :meth:`scan` flags freed ranges referenced by
    pointer-shaped values (a value falling inside a known heap range) from the
    caller-provided surfaces: registers + 64 stack words at $sp + a bounded
    writable-data window. Slice INDEX alignment to 8 bytes is the CALLER's contract,
    enforced in the gdb driver / unicorn hooks, not here. Integer-as-pointer false
    positives are possible; the UI labels the result heuristic.
    """

    def __init__(self) -> None:
        self._ranges: list[dict] = []

    def on_alloc(self, lo: int, hi: int, tag: str) -> None:
        """Insert a live range, or refresh the exact same range back to live (no duplicate rows)."""
        for row in self._ranges:
            if row["lo"] == lo and row["hi"] == hi:
                row["state"] = "live"
                row["tag"] = tag
                return
        self._ranges.append({"lo": lo, "hi": hi, "state": "live", "tag": tag})

    def on_free(self, addr: int) -> bool:
        """Flip the containing live range to freed (range retained); True iff a live range matched.

        Repeated frees of an already-freed range are idempotent (state unchanged, False).
        """
        for row in self._ranges:
            if row["state"] == "live" and row["lo"] <= addr < row["hi"]:
                row["state"] = "freed"
                return True
        return False

    def heap(self) -> list[dict]:
        """The sorted alloc/free table as hex-string rows."""
        return [
            {"lo": hex(row["lo"]), "hi": hex(row["hi"]), "state": row["state"], "tag": row["tag"]}
            for row in sorted(self._ranges, key=lambda r: (r["lo"], r["hi"]))
        ]

    def scan(self, regs: dict[str, int], stack_words: list[int], data_words: list[int]) -> list[str]:
        """Hex addresses of FREED ranges referenced by any scanned pointer-shaped value.

        Scan surface = register values + stack words + writable-data words (all ints,
        pointer-width slices supplied by the caller). Non-int values are ignored; the
        returned list is deduplicated in first-seen order.
        """
        freed = [row for row in self._ranges if row["state"] == "freed"]
        if not freed:
            return []
        out: list[str] = []
        for value in [*regs.values(), *stack_words, *data_words]:
            if isinstance(value, bool) or not isinstance(value, int):
                continue
            for row in freed:
                if row["lo"] <= value < row["hi"]:
                    addr = hex(row["lo"])
                    if addr not in out:
                        out.append(addr)
                    break
        return out


class Coalescer:
    """Order-preserving throttle for the snapshot stream.

    alloc/free/exit events are order-bearing and ALWAYS forward (never coalesced, never
    reordered). Consecutive ``stop`` snapshots coalesce to the latest under a sliding
    1-second window (driven by the injectable clock, sleep-free tests): at most
    ``rate_cap`` stop snapshots forward per second, excess stops are dropped, and the
    skipped counter (public attr AND the latest forwarded stop's ``skipped`` field) tracks
    what was compressed. Once ``forwarded`` reaches ``max_snapshots`` the coalescer caps:
    feed() returns [] from there on and :attr:`capped` is True.
    """

    def __init__(
        self,
        max_snapshots: int | None = None,
        rate_cap: int | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.max_snapshots = MAX_SNAPSHOTS if max_snapshots is None else max_snapshots
        self.rate_cap = SNAPSHOT_RATE_CAP if rate_cap is None else rate_cap
        self.clock = clock or time.monotonic
        self.forwarded = 0
        self.skipped = 0
        self.capped = False
        self._window: deque[float] = deque()
        self._pending = 0
        self._last_stop: dict | None = None

    def feed(self, ev: dict) -> list[dict]:
        if self.capped or self.forwarded >= self.max_snapshots:
            self.capped = True
            return []
        if ev.get("event") != "stop":
            self.forwarded += 1
            self._pending = 0
            return [ev]
        now = float(self.clock())
        while self._window and now - self._window[0] >= 1.0:
            self._window.popleft()
        if len(self._window) >= self.rate_cap:
            self.skipped += 1
            self._pending += 1
            if self._last_stop is not None:
                self._last_stop["skipped"] = self._pending
            return []
        self._window.append(now)
        self.forwarded += 1
        self._pending = 0
        self._last_stop = ev
        return [ev]


def build_gdb_snapshot(
    *,
    ts: float,
    pid: int | None,
    regs: dict[str, int],
    sp: int | None,
    stack_frames: list[dict],
    heap_rows: list[dict],
    regions: list[dict],
    stack_mem_hex: str | None = None,
    dangling: list[str],
) -> dict:
    """Assemble a gdb-source raw snapshot dict that passes through normalize() unchanged-in-kind.

    Emits ``event: "stop"``: the adapter overwrites the kind (alloc/free/exit) before
    normalizing a non-stop row. ``sp``/``pid`` accept None for post-exit rows (the exit
    event carries no registers or stack).
    """
    return {
        "ts": ts,
        "event": "stop",
        "pid": pid,
        "regs": dict(regs),
        "sp": sp,
        "stack_frames": list(stack_frames),
        "heap": list(heap_rows),
        "regions": list(regions),
        "stack_mem_hex": stack_mem_hex,
        "highlight": {"dangling": list(dangling)},
    }


def build_unicorn_snapshot(
    *,
    ts: float,
    regs: dict[str, int],
    sp: int,
    stack_top: int,
    entry_name: str,
    heap_rows: list[dict],
    regions: list[dict],
    dangling: list[str],
) -> dict:
    """Assemble a unicorn-source raw snapshot dict: same key set as the gdb builder.

    No DWARF exists in the emulator, so stack_frames hard-codes the single emulated entry
    frame ``[{lo: stack_top, hi: sp, name: entry_name, vars: []}]``.
    """
    return {
        "ts": ts,
        "event": "stop",
        "pid": None,
        "regs": dict(regs),
        "sp": sp,
        "stack_frames": [{"lo": hex(stack_top), "hi": hex(sp), "name": entry_name, "vars": []}],
        "heap": list(heap_rows),
        "regions": list(regions),
        "stack_mem_hex": None,
        "highlight": {"dangling": list(dangling)},
    }


def telemetry_row(
    *,
    path: str,
    source: str,
    success: bool,
    event_count: int,
    seconds: float,
    snapshot_bytes: int,
) -> dict:
    """The JSONL telemetry row appended per trace run (mirrors the autopwn _record convention)."""
    return {
        "ts": round(time.time(), 1),
        "path": path,
        "context": "trace",
        "success": success,
        "event_count": event_count,
        "source": source,
        "seconds": seconds,
        "snapshot_bytes": snapshot_bytes,
    }


FLAG_PATTERN = re.compile(r"[A-Za-z0-9_]{2,32}\{[!-~]{4,64}\}")
_CONCAT_REGS = ("rax", "rbx", "rcx")
_RBP_WINDOW = 64
_Q64 = (1 << 64) - 1


def _reg_bits(value):
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        return None
    if isinstance(value, str):
        try:
            value = int(value.strip(), 0)
        except ValueError:
            return None
    if value < 0:
        value &= _Q64
    return value


def _signed64(value):
    return value - (1 << 64) if value >= (1 << 63) else value


def _window_bytes(snapshot, key):
    blob = snapshot.get(key)
    if not isinstance(blob, str):
        return None
    try:
        return bytes.fromhex(blob)
    except ValueError:
        return None


def _rbp_slot(snapshot, size, offset):
    if _reg_bits(snapshot.get("rbp")) is None or offset <= 0:
        return None
    blob = _window_bytes(snapshot, "rbp_mem_hex")
    if blob is None:
        return None
    lo = _RBP_WINDOW - offset
    if lo < 0 or lo + size > len(blob):
        return None
    return blob[lo : lo + size]


def _memory_blobs(snapshots):
    for snapshot in snapshots:
        for key in ("stack_mem_hex", "rbp_mem_hex"):
            blob = _window_bytes(snapshot, key)
            if blob:
                yield blob
        for key in ("stack_words", "data_words"):
            words = snapshot.get(key)
            if isinstance(words, list):
                packed = b"".join(
                    (w & _Q64).to_bytes(8, "little") for w in words if isinstance(w, int) and not isinstance(w, bool)
                )
                if packed:
                    yield packed


def decode_flag_candidates(*snapshots):
    snaps = []
    for snapshot in snapshots:
        if isinstance(snapshot, dict):
            snaps.append(snapshot)
        elif isinstance(snapshot, (list, tuple)):
            snaps.extend(s for s in snapshot if isinstance(s, dict))
    candidates: list[str] = []
    seen: set[str] = set()

    def push(text):
        if text and text not in seen:
            seen.add(text)
            candidates.append(text)

    for blob in _memory_blobs(snaps):
        for hit in FLAG_PATTERN.findall(blob.decode("utf-8", "replace")):
            push(hit)
    regs: dict = {}
    for snapshot in snaps:
        raw = snapshot.get("regs")
        if isinstance(raw, dict):
            regs.update(raw)
    rax = _reg_bits(regs.get("rax"))
    parts = []
    padded = []
    concat_ok = True
    for name in _CONCAT_REGS:
        value = _reg_bits(regs.get(name))
        if value is None:
            concat_ok = False
            break
        parts.append(format(value, "x"))
        padded.append(format(value, "016x"))
    if concat_ok:
        push("".join(parts))
    if rax is not None:
        push(str(_signed64(rax)))
    for snapshot in reversed(snaps):
        slot = _rbp_slot(snapshot, 4, 4)
        if slot is not None:
            value = struct.unpack("<f", slot)[0]
            if 1e-3 <= abs(value) <= 1e15:
                push(str(int(value)))
                push(repr(value))
            break
    for snapshot in reversed(snaps):
        slot = _rbp_slot(snapshot, 8, 8)
        if slot is not None:
            push(format(int.from_bytes(slot, "little"), "x"))
            break
    if concat_ok:
        push("".join(padded))
    return candidates
