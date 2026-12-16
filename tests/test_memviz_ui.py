from __future__ import annotations

import json

import pytest
from test_web_ui import NODE, run_ui

pytestmark = pytest.mark.skipif(NODE is None, reason="node is needed to run the page script")


def _snapshot(seq, event, *, regs=None, stack_frames=None, regions=None, heap=None, dangling=None, delta=None):
    snap = {
        "schema": "triage-trace/1",
        "seq": seq,
        "source": "gdb",
        "event": event,
        "ts": 1.0 + seq,
        "pid": 1234,
        "sp": "0x7ffffffde000",
        "regs": regs or {},
        "stack_frames": stack_frames or [],
        "heap": heap or [],
        "regions": regions or [],
        "stack_mem_hex": None,
        "highlight": {"dangling": dangling or []},
        "delta": delta or {"event": event},
    }
    return snap


def _feed(*snapshots) -> str:
    lines = ["T.feed({ kind: 'snapshot', snapshot: " + json.dumps(s) + " });" for s in snapshots]
    return "\n".join(lines)


_HANDLE = "const T = window.__triageMemviz;"


def test_the_degenerate_exit_snapshot_keeps_the_last_dangling_highlight() -> None:
    live_chunk = {"lo": "0x4051f0", "hi": "0x405230", "state": "live", "tag": "malloc:64"}
    freed_chunk = {"lo": "0x4052a0", "hi": "0x4052e0", "state": "freed", "tag": "malloc:64"}
    stop = _snapshot(
        0,
        "stop",
        regs={"rax": "0x4052a0"},
        stack_frames=[{"name": "main", "vars": []}],
        regions=[{"lo": "0x400000", "hi": "0x401000", "path": ""}],
        heap=[live_chunk, freed_chunk],
        dangling=["0x4052a0"],
        delta={"event": "stop", "heap_added": [live_chunk, freed_chunk], "dangling_added": ["0x4052a0"]},
    )
    exit_snap = _snapshot(1, "exit", delta={"event": "exit"})
    view = run_ui(
        _HANDLE
        + "\ndocument.getElementById('memviz-start').click();\n"
        + _feed(stop, exit_snap)
        + "\nconst s1 = T.state(1);"
        + "\nreturn { dang: s1.dang, heap: s1.heap, frames: s1.frames, regs: s1.regs,"
        + " live: T.MV.live, exitDelta: T.MV.recs[1].delta };"
    )
    assert view["dang"] == ["0x4052a0"]
    assert view["heap"] == [live_chunk, freed_chunk]
    assert view["frames"] == [{"name": "main", "vars": []}]
    assert view["regs"] == {"rax": "0x4052a0"}
    assert view["live"][0] == 64 and view["live"][1] == view["live"][0]
    assert view["exitDelta"] is None


def test_playhead_scrubs_alloc_free_and_dangling_snapshots_after_a_run() -> None:
    chunk = {"lo": "0x4052a0", "hi": "0x4052e0", "state": "live", "tag": "malloc:64"}
    freed = dict(chunk, state="freed")
    snaps = [
        _snapshot(0, "stop"),
        _snapshot(
            1,
            "stop",
            regs={"rax": "0x4052a0"},
            heap=[chunk],
            delta={"event": "stop", "heap_added": [chunk], "regs": {"rax": [None, "0x4052a0"]}},
        ),
        _snapshot(
            2,
            "stop",
            regs={"rax": "0x4052a0"},
            heap=[freed],
            delta={"event": "stop", "heap_freed": [{"lo": chunk["lo"], "hi": chunk["hi"]}]},
        ),
        _snapshot(
            3,
            "stop",
            regs={"rdi": "0x4052a0"},
            heap=[freed],
            dangling=["0x4052a0"],
            delta={"event": "stop", "dangling_added": ["0x4052a0"], "regs": {"rdi": [None, "0x4052a0"]}},
        ),
    ]
    view = run_ui(
        _HANDLE
        + "\ndocument.getElementById('memviz-start').click();\n"
        + _feed(*snaps)
        + "\nT.feed({ kind: 'trace_done', reason: 'exit' });\n"
        + "const at = (i) => { const s = T.state(i);"
        + " return { heap: s.heap.map((r) => r.state), dang: s.dang, regs: s.regs }; };\n"
        + "const out = { count: T.MV.count, idx: T.MV.idx, done: T.MV.done, states: [at(0), at(1), at(2), at(3)] };\n"
        + "T.goto(1);\n"
        + "out.scrubbedIdx = T.MV.idx;\n"
        + "out.scrubbed = at(T.MV.idx);\n"
        + "T.step(1);\n"
        + "out.steppedIdx = T.MV.idx;\n"
        + "return out;"
    )
    assert view["count"] == 4 and view["idx"] == 3
    assert view["done"] == {"reason": "exit"}
    assert view["states"][1]["heap"] == ["live"]
    assert view["states"][2]["heap"] == ["freed"] and view["states"][2]["dang"] == []
    assert view["states"][3]["dang"] == ["0x4052a0"]
    assert view["scrubbedIdx"] == 1
    assert view["scrubbed"]["heap"] == ["live"]
    assert view["steppedIdx"] == 2


def test_a_failed_trace_states_the_servers_reason_verbatim() -> None:
    view = run_ui(
        _HANDLE
        + "\ndocument.getElementById('memviz-start').click();\n"
        + "T.feed({ kind: 'trace_error', message: 'gdb failed: not found' });\n"
        + "return { status: document.getElementById('memviz-status').textContent,"
        + " err: T.MV.err, running: T.MV.running };",
        routes={"/api/trace/stream": {"body": {"stream": "ignored"}}},
    )
    assert view["err"] == "gdb failed: not found"
    assert "gdb failed: not found" in view["status"]
    assert view["running"] is False


def test_checkpoint_rematerialization_matches_forward_state_on_long_replays() -> None:
    # 600 alloc/free cycles: every odd snapshot allocates a chunk, every even
    # snapshot frees the previous one. Checkpoints land at 0 and 512.
    snaps = [_snapshot(0, "stop")]
    for i in range(1, 600):
        if i % 2 == 1:
            chunk = {
                "lo": hex(0x4052A0 + 0x40 * (i // 2)),
                "hi": hex(0x4052E0 + 0x40 * (i // 2)),
                "state": "live",
                "tag": "malloc:64",
            }
            d = {"event": "stop", "heap_added": [chunk]}
            heap = snaps[-1]["heap"] + [chunk]
        else:
            k = i // 2 - 1
            lo, hi = hex(0x4052A0 + 0x40 * k), hex(0x4052E0 + 0x40 * k)
            d = {"event": "stop", "heap_freed": [{"lo": lo, "hi": hi}]}
            heap = [dict(r, state="freed") if r["lo"] == lo else r for r in snaps[-1]["heap"]]
        dangling = [r["lo"] for r in heap if r["state"] == "freed"][-3:]
        d["dangling_added"] = [a for a in dangling if a not in snaps[-1]["highlight"]["dangling"]]
        d["dangling_cleared"] = [a for a in snaps[-1]["highlight"]["dangling"] if a not in dangling]
        regs = {"rax": [snaps[-1]["regs"].get("rax"), heap[-1]["lo"]]}
        d["regs"] = regs
        snaps.append(_snapshot(i, "stop", regs={"rax": heap[-1]["lo"]}, heap=heap, dangling=dangling, delta=d))

    view = run_ui(
        _HANDLE
        + "\n"
        + _feed(*snaps)
        + "\n"
        + "const dump = (i) => JSON.stringify(T.state(i));\n"
        + "T.state(517);\n"  # seed the materialization cache
        + "T.MV.mat.clear();\n"
        + "const fromCp512 = dump(517);\n"
        + "T.MV.mat.clear();\n"
        + "const cpIdx = T.MV.cps.map((c) => c.idx);\n"
        + "T.MV.cps = [T.MV.cps[0]];\n"
        + "const fromCp0 = dump(517);\n"
        + "return { count: T.MV.count, cps: cpIdx,"
        + " fromCp512, fromCp0, live599: T.MV.live[599], heap599: T.state(599).heap.length };"
    )
    assert view["count"] == 600
    assert view["cps"] == [0, 512]
    assert view["fromCp512"] == view["fromCp0"]
    # 300 chunks allocated, 299 freed, the last one still live (64 bytes)
    assert view["heap599"] == 300
    assert view["live599"] == 64
