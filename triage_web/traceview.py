"""Snapshot diffing for the memviz replay surface.

Server-side, pure, import-light: the trace SSE layer stamps every forwarded
snapshot with its delta versus the previously forwarded snapshot, and the
browser animates strictly from that stamp. The diff runs once per snapshot
at forwarding time, so the client never re-parses raw snapshots per frame
and scrubbing to index i needs only snapshot[i] plus snapshot[i].delta.

Addresses are the schema's canonical hex strings ("triage-trace/1"); heap
identity is the (lo, hi) pair, matching DanglingTracker's retention model
(freed ranges stay in the table, a re-alloc of the exact range flips it
back to live).
"""

from __future__ import annotations


def _heap_key(row: dict) -> tuple[str, str]:
    return (row.get("lo"), row.get("hi"))


def _region_key(row: dict) -> tuple[str, str, str]:
    return (row.get("lo"), row.get("hi"), row.get("path"))


def diff_snapshots(prev: dict | None, cur: dict) -> dict:
    """Pure delta between two normalized "triage-trace/1" snapshots.

    prev=None (first snapshot) yields an init delta: the whole state counts as
    added, so the replay opens with the run building itself in. Only non-empty
    collections appear as keys; "event" is always present. Malformed containers
    are treated as empty rather than raising: a delta must never kill the stream.
    """
    prev = prev if isinstance(prev, dict) else {}
    cur = cur if isinstance(cur, dict) else {}
    delta: dict = {"event": cur.get("event")}

    prev_heap = {row.get("lo") + "-" + row.get("hi"): row for row in _rows(prev.get("heap"))}
    cur_heap_rows = _rows(cur.get("heap"))
    added: list[dict] = []
    freed: list[dict] = []
    for row in cur_heap_rows:
        old = prev_heap.get(row.get("lo") + "-" + row.get("hi"))
        if old is None or (old.get("state") == "freed" and row.get("state") == "live"):
            added.append(row)
        elif old.get("state") == "live" and row.get("state") == "freed":
            freed.append({"lo": row.get("lo"), "hi": row.get("hi")})
    cur_keys = {row.get("lo") + "-" + row.get("hi") for row in cur_heap_rows}
    removed = [
        {"lo": row.get("lo"), "hi": row.get("hi")}
        for row in _rows(prev.get("heap"))
        if row.get("lo") + "-" + row.get("hi") not in cur_keys
    ]
    if added:
        delta["heap_added"] = added
    if freed:
        delta["heap_freed"] = freed
    if removed:
        delta["heap_removed"] = removed

    prev_regs = prev.get("regs") if isinstance(prev.get("regs"), dict) else {}
    cur_regs = cur.get("regs") if isinstance(cur.get("regs"), dict) else {}
    changed_regs = {
        str(name): [prev_regs.get(name), value] for name, value in cur_regs.items() if prev_regs.get(name) != value
    }
    if changed_regs:
        delta["regs"] = changed_regs

    prev_dangling = _strs((prev.get("highlight") or {}).get("dangling"))
    cur_dangling = _strs((cur.get("highlight") or {}).get("dangling"))
    dangling_added = [addr for addr in cur_dangling if addr not in prev_dangling]
    dangling_cleared = [addr for addr in prev_dangling if addr not in cur_dangling]
    if dangling_added:
        delta["dangling_added"] = dangling_added
    if dangling_cleared:
        delta["dangling_cleared"] = dangling_cleared

    if _rows(prev.get("stack_frames")) != _rows(cur.get("stack_frames")):
        delta["frames_changed"] = True

    prev_regions = {_region_key(row) for row in _rows(prev.get("regions"))}
    cur_regions_rows = _rows(cur.get("regions"))
    cur_regions = {_region_key(row) for row in cur_regions_rows}
    regions_added = [row for row in cur_regions_rows if _region_key(row) not in prev_regions]
    regions_removed = [
        {"lo": row.get("lo"), "hi": row.get("hi"), "path": row.get("path")}
        for row in _rows(prev.get("regions"))
        if _region_key(row) not in cur_regions
    ]
    if regions_added:
        delta["regions_added"] = regions_added
    if regions_removed:
        delta["regions_removed"] = regions_removed

    if cur.get("sp") != prev.get("sp") and cur.get("sp") is not None:
        delta["sp"] = [prev.get("sp"), cur.get("sp")]

    return delta


class DeltaAnnotator:
    """Streams-side stamp: tracks the previous FORWARDED snapshot and annotates the next.

    Both trace forward paths (live on_event and the post-run flush) must share one
    annotator, otherwise the flush loop would diff against the wrong predecessor.
    """

    def __init__(self) -> None:
        self._prev: dict | None = None

    def annotate(self, snapshot: dict) -> dict:
        snapshot["delta"] = diff_snapshots(self._prev, snapshot)
        self._prev = snapshot
        return snapshot


def _rows(value: object) -> list:
    return value if isinstance(value, list) else []


def _strs(value: object) -> list[str]:
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, str)]


def synthetic_snapshots(count: int, *, base_sp: str = "0x7ffffffde000", seed: int = 0) -> list[dict]:
    """Synthetic "triage-trace/1" replay fixture for perf work and tests.

    Deterministic (seeded), never committed as a binary artifact: scripts generate
    it on the fly. Shapes follow the real mix: mostly stops with a few registers
    changing each step, interleaved allocs/frees growing the heap table, occasional
    frame pushes, and freed ranges becoming dangling once referenced.
    """
    state = _Rnd(seed)
    snaps: list[dict] = []
    heap: list[dict] = []
    dangling: list[str] = []
    referenced: set[str] = set()
    regs: dict[str, str] = dict.fromkeys(_REG_NAMES, "0x0")
    sp = int(base_sp, 16)
    alloc_count = 0
    for i in range(count):
        event = "stop"
        if i % 97 == 3:
            event = "alloc"
        elif i % 131 == 5:
            event = "free"
        lo = 0x405000 + alloc_count * 0x1000
        if event == "alloc":
            hi = lo + state.size()
            heap.append({"lo": hex(lo), "hi": hex(hi), "state": "live", "tag": f"m{alloc_count}"})
            alloc_count += 1
            # Every third allocation is referenced, so freeing it later makes it dangling.
            if alloc_count % 3 == 0:
                referenced.add(hex(lo))
        elif event == "free":
            live = [row for row in heap if row["state"] == "live"]
            if live:
                victim = live[state.pick(len(live))]
                victim["state"] = "freed"
                lo_hex = victim["lo"]
                if lo_hex in referenced and lo_hex not in dangling:
                    dangling.append(lo_hex)
        for name in state.reg_moves():
            regs[name] = hex(0x400000 + state.pick(0x100000))
        sp += state.sp_drift()
        frames = []
        for depth in range(1 + (i % 5)):
            flo = sp + depth * 0x40
            name = "main" if depth == 0 else f"fn{depth}"
            frames.append({"name": name, "lo": hex(flo), "hi": hex(flo + 0x38), "vars": []})
        snaps.append(
            {
                "schema": "triage-trace/1",
                "seq": i,
                "source": "gdb",
                "event": event,
                "ts": i * 0.05,
                "pid": 4242,
                "sp": hex(sp),
                "regs": dict(regs),
                "stack_frames": frames,
                "heap": [dict(row) for row in heap],
                "regions": _SYN_REGIONS,
                "stack_mem_hex": None,
                "highlight": {"dangling": list(dangling)},
            }
        )
    return snaps


class _Rnd:
    """Tiny deterministic PRNG (xorshift) so the fixture needs no random import shape."""

    def __init__(self, seed: int) -> None:
        self.s = (seed ^ 0x9E3779B9) & 0xFFFFFFFFFFFFFFFF

    def next(self) -> int:
        s = self.s
        s ^= (s << 13) & 0xFFFFFFFFFFFFFFFF
        s ^= s >> 7
        s ^= (s << 17) & 0xFFFFFFFFFFFFFFFF
        self.s = s
        return s

    def pick(self, bound: int) -> int:
        return self.next() % max(bound, 1)

    def size(self) -> int:
        return 0x20 + (self.next() % 0x10) * 0x10

    def sp_drift(self) -> int:
        return (self.next() % 96) - 48

    def reg_moves(self) -> list[str]:
        n = self.next() % 4
        return [_REG_NAMES[self.next() % len(_REG_NAMES)] for _ in range(n)]


_REG_NAMES = ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r12", "r13", "r14", "r15")

_SYN_REGIONS = [
    {"lo": "0x400000", "hi": "0x401000", "path": "/samples/memflag"},
    {"lo": "0x401000", "hi": "0x402000", "path": ""},
    {"lo": "0x7ffff7a00000", "hi": "0x7ffff7ccd000", "path": "/usr/lib/x86_64-linux-gnu/libc.so.6"},
    {"lo": "0x7ffffffde000", "hi": "0x7ffffffff000", "path": "[stack]"},
]
