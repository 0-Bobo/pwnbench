from __future__ import annotations

import json

import pytest
from test_web_ui import NODE, run_ui

pytestmark = pytest.mark.skipif(NODE is None, reason="node is needed to run the page script")


def _snapshot(seq, event, *, regs=None, stack_frames=None, regions=None, heap=None, dangling=None):
    return {
        "schema": "triage-trace/1",
        "seq": seq,
        "source": "gdb",
        "event": event,
        "ts": 1.0,
        "pid": 1234,
        "sp": "0x7ffffffde000",
        "regs": regs or {},
        "stack_frames": stack_frames or [],
        "heap": heap or [],
        "regions": regions or [],
        "stack_mem_hex": None,
        "highlight": {"dangling": dangling or []},
    }


def _feed(*snapshots) -> str:
    lines = [
        "streams[0].onmessage({ data: " + json.dumps(json.dumps({"kind": "snapshot", "snapshot": s})) + " });"
        for s in snapshots
    ]
    return "\n".join(lines)


def test_the_degenerate_exit_snapshot_keeps_the_last_dangling_highlight() -> None:
    freed_chunk = {"lo": "0x4052a0", "hi": "0x4052e0", "state": "freed", "tag": "malloc:64"}
    stop = _snapshot(
        0,
        "stop",
        regs={"rax": "0x1"},
        stack_frames=[{"name": "main", "vars": []}],
        regions=[{"lo": "0x400000", "hi": "0x401000", "path": ""}],
        heap=[freed_chunk],
        dangling=["0x4052a0"],
    )
    exit_snap = _snapshot(1, "exit", heap=[freed_chunk])
    view = run_ui(
        "document.getElementById('memviz-start').click();\n"
        + _feed(stop, exit_snap)
        + "\nreturn { dangling: MV.dangling, heap: MV.heap, frames: MV.frames };"
    )
    assert view["dangling"] == ["0x4052a0"]
    assert view["heap"] == [freed_chunk]
    assert view["frames"] == [{"name": "main", "vars": []}]
