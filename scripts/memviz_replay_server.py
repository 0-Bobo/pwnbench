"""Dev replay bench for the memviz tab.

Serves a generated, deterministic snapshot stream as NDJSON on
/dev/replay and mounts the real lab app on the same server. Point the
memviz tab at it with ?memviz_replay=http://127.0.0.1:<port>/dev/replay
and the tab ingests the stream through the same event path as a live SSE
tail, then plays it back at max speed to profile the render loop.

The stream mirrors what /api/trace/stream emits: full normalized
snapshots plus traceview-shaped deltas (alloc grows in, freed chunks
report once, then leave the heap map; a stale pointer lands on a freed
range roughly every 100 snapshots).

Nothing is written to disk; snapshots are generated on the fly from a
fixed seed so profiles are reproducible.
"""

from __future__ import annotations

import argparse
import json
import random
from collections import deque

import uvicorn
from starlette.applications import Starlette
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import StreamingResponse
from starlette.routing import Mount, Route

from triage_web.server import app as lab_app
from triage_web.traceview import diff_snapshots

SIZES = (16, 32, 64, 112, 128, 256, 512, 1024, 4096)
BASE = 0x405000
FRAME_NAMES = ("main", "parse_input", "handle_packet", "decode", "checksum")


def _chunk(lo: int, hi: int, state: str, tag: str) -> dict:
    return {"lo": hex(lo), "hi": hex(hi), "state": state, "tag": tag}


def _rng_range(lo: int, hi: int) -> dict:
    return {"lo": hex(lo), "hi": hex(hi)}


def _events(n: int):
    rng = random.Random(20261216)  # noqa: S311 - deterministic fixture data
    rip = 0x401200
    ts = 0.0
    live = deque()  # [lo, hi, tag, free_at]
    vanished: list[tuple[int, int, str]] = []
    next_lo = BASE
    regions = [
        {"lo": hex(a), "hi": hex(a + s), "path": p}
        for a, s, p in (
            (0x400000, 0x8000, "fixturers/bin/memstress"),
            (0x7FFFF7D00000, 0x1D0000, "/usr/lib/x86_64-linux-gnu/libc.so.6"),
            (0x7FFFF7ED0000, 0x10000, "/usr/lib/x86_64-linux-gnu/libgcc_s.so.1"),
            (0x7FFFFFFDE000, 0x21000, "[stack]"),
        )
    ]
    mmaps = deque()  # [lo, hi, drop_at]
    frames = [{"name": FRAME_NAMES[0], "lo": hex(rip), "hi": hex(rip + 0x80), "vars": []}]
    frame_pop_at = -1
    regs_prev: dict[str, str] = {}
    prev_sp: str | None = None
    rax = "0x0"
    dangling: list[str] = []
    mmap_next = 0x7FFFF7000000

    for i in range(n):
        ts += 0.001
        rip += rng.randrange(2, 40) * 2
        delta: dict = {"event": "stop"}
        reg_delta: dict = {}

        # Frees due this snapshot, and last snapshot's freed rows vanish.
        added: list[dict] = []
        freed_now: list[tuple[int, int, str]] = []
        while live and live[0][3] <= i:
            lo, hi, tag, _due = live.popleft()
            freed_now.append((lo, hi, tag))
        if vanished:
            delta["heap_removed"] = [_rng_range(lo, hi) for lo, hi, _t in vanished]
        # One allocation on average per snapshot.
        if rng.random() < 0.92:
            size = rng.choice(SIZES)
            lo = next_lo
            hi = lo + size
            next_lo = hi + 16
            tag = "malloc:" + str(size)
            live.append([lo, hi, tag, i + max(20, rng.gauss(400, 120))])
            added.append(_chunk(lo, hi, "live", tag))
        if added:
            delta["heap_added"] = added
        if freed_now:
            delta["heap_freed"] = [_rng_range(lo, hi) for lo, hi, _t in freed_now]
        # Roughly one dangling hit per 100 snapshots: rax keeps pointing at
        # a chunk freed this snapshot.
        new_dangling: list[str] = []
        if freed_now and rng.random() < 0.11:
            new_dangling = [hex(freed_now[0][0])]
        if dangling:
            gone = [d for d in dangling if d not in new_dangling]
            if gone:
                delta["dangling_cleared"] = gone
        if new_dangling:
            fresh = [d for d in new_dangling if d not in dangling]
            if fresh:
                delta["dangling_added"] = fresh
            rax = new_dangling[0]
        elif dangling:
            rax = hex(next_lo)
        dangling = new_dangling
        rip_hex = hex(rip)
        if regs_prev.get("rip") != rip_hex:
            reg_delta["rip"] = [regs_prev.get("rip"), rip_hex]
            regs_prev["rip"] = rip_hex
        if regs_prev.get("rax") != rax:
            reg_delta["rax"] = [regs_prev.get("rax"), rax]
            regs_prev["rax"] = rax
        if reg_delta:
            delta["regs"] = reg_delta
        sp_hex = hex(0x7FFFFFFDE000 - (i % 7) * 16)
        if prev_sp != sp_hex:
            delta["sp"] = [prev_sp, sp_hex]
            prev_sp = sp_hex

        # Frames: push a helper frame for five snapshots, then pop it.
        if i % 60 == 40 and frame_pop_at < 0:
            f = rng.randrange(1, len(FRAME_NAMES))
            frames = [
                {"name": FRAME_NAMES[0], "lo": hex(0x401200), "hi": hex(0x401280), "vars": []},
                {"name": FRAME_NAMES[f], "lo": hex(rip), "hi": hex(rip + 0x40), "vars": []},
            ]
            frame_pop_at = i + 5
            delta["frames_changed"] = True
        elif frame_pop_at > 0 and i >= frame_pop_at:
            frames = frames[:1]
            frame_pop_at = -1
            delta["frames_changed"] = True

        # mmap churn: a region lives for 200 snapshots.
        if i % 800 == 100:
            lo = mmap_next
            mmap_next += 0x100000
            hi = lo + 0x80000
            regions.append({"lo": hex(lo), "hi": hex(hi), "path": ""})
            delta["regions_added"] = [{"lo": hex(lo), "hi": hex(hi), "path": ""}]
            mmaps.append([lo, hi, i + 200])
        while mmaps and mmaps[0][2] <= i:
            lo, hi, _drop = mmaps.popleft()
            regions = [r for r in regions if r["lo"] != hex(lo)]
            delta["regions_removed"] = [{"lo": hex(lo), "hi": hex(hi), "path": ""}]

        full_heap = [_chunk(lo, hi, "live", tag) for lo, hi, tag, _due in live]
        full_heap += [_chunk(lo, hi, "freed", tag) for lo, hi, tag in freed_now]
        snap = {
            "schema": "triage-trace/1",
            "seq": i,
            "source": "gdb",
            "event": "stop",
            "ts": round(ts, 6),
            "pid": 12345,
            "sp": sp_hex,
            "regs": dict(regs_prev),
            "stack_frames": frames,
            "heap": full_heap,
            "regions": regions,
            "stack_mem_hex": None,
            "highlight": {"dangling": dangling},
            "delta": delta,
        }
        yield json.dumps({"kind": "snapshot", "snapshot": snap}, separators=(",", ":")) + "\n"
        vanished = freed_now

    exit_snap = {
        "schema": "triage-trace/1",
        "seq": n,
        "source": "gdb",
        "event": "exit",
        "ts": round(ts + 0.001, 6),
        "pid": 12345,
        "sp": "0x7ffffffde000",
        "regs": {},
        "stack_frames": [],
        "heap": [],
        "regions": [],
        "stack_mem_hex": None,
        "highlight": {"dangling": []},
        "delta": {"event": "exit"},
    }
    exit_snap["delta"] = diff_snapshots(snap, exit_snap)
    yield json.dumps({"kind": "snapshot", "snapshot": exit_snap}, separators=(",", ":")) + "\n"
    yield json.dumps({"kind": "trace_done", "reason": "exit"}) + "\n"


async def replay(request: Request) -> StreamingResponse:
    try:
        n = int(request.query_params.get("n", "50000"))
    except ValueError:
        n = 50000
    n = max(1, min(n, 200000))
    return StreamingResponse(_events(n), media_type="application/x-ndjson")


app = Starlette(routes=[Route("/dev/replay", replay), Mount("/", app=lab_app)])
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--port", type=int, default=8798)
    p.add_argument("--snapshots", type=int, default=50000)
    args = p.parse_args()
    uvicorn.run(app, host="127.0.0.1", port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
