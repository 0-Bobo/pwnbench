"""traceview diff tests: the memviz animation contract, no browser required."""

from __future__ import annotations

import json
from pathlib import Path

from triage_web import server
from triage_web.autopwn import tracer
from triage_web.autopwn.tracer import TraceResult
from triage_web.traceview import DeltaAnnotator, diff_snapshots, synthetic_snapshots

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def _snap(**over):
    base = {
        "schema": "triage-trace/1",
        "seq": 1,
        "source": "gdb",
        "event": "stop",
        "ts": 1.0,
        "pid": 1,
        "sp": "0x7fff0000",
        "regs": {"rax": "0x1"},
        "stack_frames": [{"name": "main", "vars": []}],
        "heap": [],
        "regions": [{"lo": "0x400000", "hi": "0x401000", "path": "/bin/x"}],
        "stack_mem_hex": None,
        "highlight": {"dangling": []},
    }
    base.update(over)
    return base


def _heap(lo, hi, state="live", tag=""):
    return {"lo": lo, "hi": hi, "state": state, "tag": tag}


def test_init_delta_marks_everything_added():
    cur = _snap(heap=[_heap("0x1000", "0x2000")], highlight={"dangling": ["0x1000"]})
    delta = diff_snapshots(None, cur)
    assert delta["event"] == "stop"
    assert delta["heap_added"] == [_heap("0x1000", "0x2000")]
    assert delta["regs"] == {"rax": [None, "0x1"]}
    assert delta["dangling_added"] == ["0x1000"]
    assert delta["frames_changed"] is True
    assert delta["regions_added"] == cur["regions"]
    assert delta["sp"] == [None, "0x7fff0000"]


def test_alloc_and_free_transitions():
    prev = _snap(heap=[_heap("0x1000", "0x2000", "live", "m0")])
    cur = _snap(
        heap=[
            _heap("0x1000", "0x2000", "freed", "m0"),
            _heap("0x3000", "0x4000", "live", "m1"),
        ]
    )
    delta = diff_snapshots(prev, cur)
    assert delta["heap_added"] == [_heap("0x3000", "0x4000", "live", "m1")]
    assert delta["heap_freed"] == [{"lo": "0x1000", "hi": "0x2000"}]
    assert "heap_removed" not in delta


def test_relive_counts_as_added():
    prev = _snap(heap=[_heap("0x1000", "0x2000", "freed", "m0")])
    cur = _snap(heap=[_heap("0x1000", "0x2000", "live", "m0")])
    delta = diff_snapshots(prev, cur)
    assert delta["heap_added"] == [_heap("0x1000", "0x2000", "live", "m0")]
    assert "heap_freed" not in delta


def test_heap_removed_when_row_disappears():
    prev = _snap(heap=[_heap("0x1000", "0x2000")])
    cur = _snap(heap=[])
    delta = diff_snapshots(prev, cur)
    assert delta["heap_removed"] == [{"lo": "0x1000", "hi": "0x2000"}]


def test_only_changed_regs_appear():
    prev = _snap(regs={"rax": "0x1", "rbx": "0x2"})
    cur = _snap(regs={"rax": "0x9", "rbx": "0x2", "rcx": "0x3"})
    delta = diff_snapshots(prev, cur)
    assert delta["regs"] == {"rax": ["0x1", "0x9"], "rcx": [None, "0x3"]}


def test_dangling_added_and_cleared():
    prev = _snap(highlight={"dangling": ["0x1000"]})
    cur = _snap(highlight={"dangling": ["0x3000"]})
    delta = diff_snapshots(prev, cur)
    assert delta["dangling_added"] == ["0x3000"]
    assert delta["dangling_cleared"] == ["0x1000"]


def test_frames_changed_flag():
    prev = _snap(stack_frames=[{"name": "main", "vars": []}])
    cur = _snap(stack_frames=[{"name": "main", "vars": []}, {"name": "f", "vars": []}])
    assert diff_snapshots(prev, cur)["frames_changed"] is True
    assert "frames_changed" not in diff_snapshots(cur, cur)


def test_regions_added_and_removed():
    prev = _snap(regions=[{"lo": "0x400000", "hi": "0x401000", "path": "/bin/x"}])
    stack_region = {"lo": "0x7f0000", "hi": "0x7f1000", "path": "[stack]"}
    cur = _snap(regions=[prev["regions"][0], stack_region])
    delta = diff_snapshots(prev, cur)
    assert delta["regions_added"] == [stack_region]
    assert "regions_removed" not in delta
    back = diff_snapshots(cur, prev)
    assert back["regions_removed"] == [stack_region]


def test_unchanged_snapshots_yield_event_only():
    cur = _snap(heap=[_heap("0x1000", "0x2000")])
    delta = diff_snapshots(cur, cur)
    assert delta == {"event": "stop"}


def test_malformed_containers_do_not_raise():
    cur = {"event": "stop", "heap": "nope", "regs": None, "regions": 7, "highlight": None}
    delta = diff_snapshots(None, cur)
    assert delta["event"] == "stop"
    assert "heap_added" not in delta
    assert "regs" not in delta
    assert delta == {"event": "stop"}


def test_delta_annotator_chains():
    ann = DeltaAnnotator()
    s1 = _snap(seq=0, regs={"rax": "0x1"})
    s2 = _snap(seq=1, regs={"rax": "0x2"})
    s3 = _snap(seq=2, regs={"rax": "0x2"})
    out1 = ann.annotate(s1)
    out2 = ann.annotate(s2)
    out3 = ann.annotate(s3)
    assert out1["delta"]["regs"] == {"rax": [None, "0x1"]}
    assert out2["delta"]["regs"] == {"rax": ["0x1", "0x2"]}
    assert "regs" not in out3["delta"]


def test_synthetic_fixture_shape_and_determinism():
    snaps_a = synthetic_snapshots(64, seed=7)
    snaps_b = synthetic_snapshots(64, seed=7)
    assert snaps_a == snaps_b
    assert len(snaps_a) == 64
    assert snaps_a[0]["schema"] == "triage-trace/1"
    for i, snap in enumerate(snaps_a):
        assert snap["seq"] == i
        assert snap["event"] in ("stop", "alloc", "free")
        for row in snap["heap"]:
            assert row["state"] in ("live", "freed")
    # The mixed run exercises every animation class the renderer consumes.
    delta = diff_snapshots(snaps_a[30], snaps_a[31])
    assert "event" in delta


def test_synthetic_fixture_dangling_matches_freed_referenced():
    snaps = synthetic_snapshots(600, seed=3)
    dangling = set(snaps[-1]["highlight"]["dangling"])
    freed_starts = {row["lo"] for row in snaps[-1]["heap"] if row["state"] == "freed"}
    assert dangling <= freed_starts
    assert dangling


# --- SSE transport: the stream stamps every snapshot with its delta (server-side diff) ---


def test_trace_stream_stamps_deltas(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient

    monkeypatch.delenv("TRIAGE_RESULTS", raising=False)
    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "r.jsonl"))
    monkeypatch.setattr(tracer, "gdb_probe", lambda: "native")

    snap_a = _snap(seq=0, heap=[_heap("0x1000", "0x2000", "live", "m0")])
    snap_b = _snap(seq=1, heap=[_heap("0x1000", "0x2000", "freed", "m0")], highlight={"dangling": ["0x1000"]})
    snap_c = _snap(seq=2, heap=[_heap("0x1000", "0x2000", "freed", "m0")], highlight={"dangling": []})

    class _FakeTraceAdapter:
        def run(self, binary, **kwargs):
            assert callable(kwargs["on_event"])
            kwargs["on_event"](snap_a)
            return TraceResult(
                events=[snap_b, snap_c],
                event_count=3,
                seconds=0.1,
                reason="completed",
                note="ok",
                snapshot_bytes=10,
            )

    monkeypatch.setattr(tracer, "TraceAdapter", _FakeTraceAdapter)
    c = TestClient(server.app)
    assert c.post("/api/load", data={"path": str(SAMPLES / "memflag")}).status_code == 200
    with c.stream("GET", "/api/trace/stream") as r:
        events = [json.loads(line[len("data: ") :]) for line in r.iter_lines() if line.startswith("data: ")]

    snaps = [e for e in events if e["kind"] == "snapshot"]
    assert [e["snapshot"]["seq"] for e in snaps] == [0, 1, 2]
    assert snaps[0]["snapshot"]["delta"]["heap_added"] == [_heap("0x1000", "0x2000", "live", "m0")]
    assert snaps[1]["snapshot"]["delta"]["heap_freed"] == [{"lo": "0x1000", "hi": "0x2000"}]
    assert snaps[1]["snapshot"]["delta"]["dangling_added"] == ["0x1000"]
    assert snaps[2]["snapshot"]["delta"]["dangling_cleared"] == ["0x1000"]
    # The live and flushed paths share one annotator: the flushed snapshot diffs
    # against the last LIVE one, so seq 2 sees no heap change versus seq 1.
    assert "heap_freed" not in snaps[2]["snapshot"]["delta"]
    assert events[-1]["kind"] == "trace_done"
