"""tests/test_tracer.py: the fail_under=100 gate module for the gdb tracer.

Sections: fixture replay (fake Popen, no gdb needed) → driver template pins → command
shape (sandbox prohibition enforcement) → command-shape branch coverage → adapter
behaviors (cap/cancel/error/timeout/on_event with scripted fake Popen) → telemetry →
native-gdb live smoke (LAST, real gdb run).

The replay fake's stdout interleaves REAL gdb chatter recorded verbatim from the live
memflag capture this plan performed (Breakpoint lines, libthread_db notice, the malloc
bp hit with its missing-source warning) so the @@TRACE@@ sentinel filter is tested
against truth. capture_fixture excludes chatter from its output file, pinned here.
"""

from __future__ import annotations

import io
import json
import platform
import shutil
import subprocess
import threading
import time
import types
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from triage_web import server
from triage_web.autopwn import runner, trace_snapshots, tracer
from triage_web.autopwn.tracer import TraceResult, capture_fixture, trace_path

SAMPLES = Path(__file__).resolve().parent.parent / "samples"
FIXTURE = Path(__file__).resolve().parent.parent / "tests" / "golden" / "trace" / "memflag-trace.jsonl"


def _native_gdb() -> bool:
    return platform.system() == "Linux" and shutil.which("gdb") is not None


# Real chatter lines recorded verbatim from the live memflag capture (gdb 15.1).
# No empty entries: a b"" line from a stream means EOF to the adapter's readline loop.
RECORDED_CHATTER = [
    b"Breakpoint 1 at 0x40119e",
    b"[Thread debugging using libthread_db enabled]",
    b'Using host libthread_db library "/lib/x86_64-linux-gnu/libthread_db.so.1"',
    b"Breakpoint 1, 0x000000000040119e in main ()",
    b"Breakpoint 2.1, __GI___libc_malloc (bytes=64) at ./malloc/malloc.c:3294",
    b"warning: 3294 ./malloc/malloc.c: No such file or directory",
    b"Run till exit from #0  __GI___libc_malloc (bytes=64)",
]


def _fixture_lines() -> list[bytes]:
    raw = FIXTURE.read_text(encoding="utf-8")
    return [line.encode("utf-8") for line in raw.splitlines() if line.startswith("@@TRACE@@")]


def _fixture_with_chatter() -> list[bytes]:
    """Fixture lines with the real recorded chatter interleaved around them."""
    lines = _fixture_lines()
    out: list[bytes] = []
    for i, line in enumerate(lines):
        out.append(RECORDED_CHATTER[i % len(RECORDED_CHATTER)])
        out.append(line)
    out.append(RECORDED_CHATTER[0])
    return out


class _FakeStream:
    def __init__(self, lines: list[bytes]) -> None:
        self._lines = list(lines)
        self.closed = False

    def readline(self) -> bytes:
        return self._lines.pop(0) if self._lines else b""

    def close(self) -> None:
        self.closed = True


class _InfiniteStream:
    """Never-ending chatter: drives the adapter's between-line deadline into 'timeout'."""

    def __init__(self) -> None:
        self.closed = False

    def readline(self) -> bytes:
        return b"Breakpoint 1, 0x0 in main ()\n"

    def close(self) -> None:
        self.closed = True


class _CancelAfterStream:
    """Chatter forever, but sets the cancel event after `after` lines are served."""

    def __init__(self, cancel_event, after: int) -> None:
        self._cancel = cancel_event
        self._after = after
        self._served = 0
        self.closed = False

    def readline(self) -> bytes:
        self._served += 1
        if self._served > self._after:
            self._cancel.set()
        return b"Breakpoint 1, 0x0 in main ()\n"

    def close(self) -> None:
        self.closed = True


class _FakePopen:
    def __init__(self, cmd, stdout_lines: list[bytes] | None = None, stderr: bytes = b"", **kwargs) -> None:
        self.cmd = cmd
        self.stdout = _FakeStream(stdout_lines if stdout_lines is not None else [])
        self.stderr = io.BytesIO(stderr)
        self.pid = 4242
        self.returncode = 0
        self.kill_called = False

    def poll(self):
        return None

    def kill(self) -> None:
        self.kill_called = True

    def wait(self, timeout=None) -> int:
        return self.returncode


class _ExplodingPopen:
    def __init__(self, cmd, **kwargs) -> None:
        raise OSError("gdb executable not found")


class _BrokenStderr:
    """A stderr pipe whose reads fail: exercises the drain thread's exception guard."""

    def read(self, _n):
        raise OSError("stderr pipe burst")

    def close(self) -> None:
        return


def _patch_popen(monkeypatch, fake_cls) -> None:
    monkeypatch.setattr(tracer, "subprocess", types.SimpleNamespace(Popen=fake_cls, PIPE=subprocess.PIPE))


def _copied_binary(tmp_path: Path) -> Path:
    dst = tmp_path / "memflag"
    shutil.copyfile(SAMPLES / "memflag", dst)
    return dst


def _stop_raw_line(i: int) -> bytes:
    ev = {
        "ts": 1000.0 + i * 0.01,
        "event": "stop",
        "pid": 4242,
        "regs": {"rax": 4096 + i, "rsp": 8192},
        "sp": 8192,
        "stack_frames": [{"lo": 4194304, "hi": 4210688, "name": "main", "vars": []}],
        "regions": [{"lo": 4194304, "hi": 4210688, "path": "/x/memflag"}],
        "stack_mem_hex": "ab" * 8,
        "stack_words": [4096, 4097],
        "data_words": [4096],
    }
    return ("@@TRACE@@" + json.dumps(ev)).encode("utf-8")


# ---------------------------------------------------------------------------
# Fixture replay (no gdb needed)
# ---------------------------------------------------------------------------


def test_fixture_replays_through_the_adapter_pipeline(monkeypatch, tmp_path):
    binary = _copied_binary(tmp_path)
    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "r.jsonl"))
    _patch_popen(monkeypatch, lambda cmd, **kw: _FakePopen(cmd, stdout_lines=_fixture_with_chatter()))
    callback_events: list[dict] = []
    result = tracer.TraceAdapter().run(binary, on_event=callback_events.append)
    assert result.reason == "completed"
    assert result.event_count >= 3
    kinds = [e["event"] for e in result.events]
    assert "alloc" in kinds and kinds[-1] == "exit"
    assert kinds[0] == "stop"
    allocs = [e for e in result.events if e["event"] == "alloc"]
    assert any(e["heap"] and "malloc:64" in e["heap"][-1]["tag"] for e in allocs), [e["heap"] for e in allocs]
    # every forwarded event carries the schema contract field set
    assert all(e["schema"] == "triage-trace/1" for e in result.events)
    first = result.events[0]
    assert "stack_frames" in first and "heap" in first and "highlight" in first and "regs" in first
    # gdb chatter is absent from the events (the sentinel filter held against real chatter)
    assert all("@@" not in json.dumps(e) for e in result.events)
    # on_event received every forwarded event, in order
    assert callback_events == result.events
    # monotonic contiguous seq
    assert [e["seq"] for e in result.events] == list(range(len(result.events)))


def test_capture_fixture_writes_exactly_the_sentinel_lines(monkeypatch, tmp_path):
    binary = _copied_binary(tmp_path)
    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "r.jsonl"))
    _patch_popen(monkeypatch, lambda cmd, **kw: _FakePopen(cmd, stdout_lines=_fixture_with_chatter()))
    out = tmp_path / "cap.jsonl"
    result = capture_fixture(binary, out)
    written = out.read_text(encoding="utf-8").splitlines()
    assert all(line.startswith("@@TRACE@@") for line in written)
    assert len(written) == len(_fixture_lines())
    assert result.event_count == len(written)
    assert len(result.raw_lines) == len(written)


# ---------------------------------------------------------------------------
# Driver template pins
# ---------------------------------------------------------------------------


def test_driver_template_pins():
    t = tracer.GDB_DRIVER_TEMPLATE
    for literal in (
        "@@TRACE@@",
        "set pagination off",
        "break main",
        "break malloc",
        "break free",
        "break calloc",
        "break realloc",
        "stepi",
        "/proc/",
        "events.stop",
        "events.exited",
        "selected_inferior().pid",
    ):
        assert literal in t, literal
    assert ".pids" not in t  # the pid accessor trap: the Inferior-level API is .pid
    # post-main allocator install: the malloc break must come after break main
    assert t.index("break main") < t.index("break malloc")


def test_driver_template_renders_with_only_the_four_constant_slots():
    rendered = tracer.GDB_DRIVER_TEMPLATE.format(sentinel="@@TRACE@@", pump_n=1200, stack_words=64, data_bytes=65536)
    assert '"@@TRACE@@"' in rendered
    assert "PUMP_N = 1200" in rendered
    assert "STACK_WORDS = 64" in rendered
    assert "DATA_BYTES = 65536" in rendered
    import ast

    ast.parse(rendered)  # the rendered driver is valid Python (runs inside gdb)


def test_driver_template_renders_every_pinned_literal_into_the_driver():
    rendered = tracer.GDB_DRIVER_TEMPLATE.format(sentinel="@@TRACE@@", pump_n=1200, stack_words=64, data_bytes=65536)
    # the pins hold on the RENDERED driver too (the artifact gdb actually executes)
    assert "break main" in rendered and "break malloc" in rendered
    assert rendered.index("break main") < rendered.index("break malloc")


# ---------------------------------------------------------------------------
# Command shape: the sandbox prohibition enforcement
# ---------------------------------------------------------------------------


def _sandbox_tool() -> bool:
    return shutil.which("bwrap") is not None or shutil.which("unshare") is not None


@pytest.mark.skipif(not _sandbox_tool(), reason="no bwrap/unshare available")
def test_build_trace_command_is_sandbox_wrapped_with_the_verified_flag_shape(tmp_path):
    binary = _copied_binary(tmp_path)
    cmd, staged, note = tracer.build_trace_command(binary, tmp_path)
    assert ("sandbox: bwrap" in note) or ("sandbox: unshare" in note), note
    assert "-nx" in cmd and "-batch" in cmd
    assert '-iex "set debuginfod enabled off"' in cmd
    assert "--args" in cmd
    assert '-ex "source driver.py"' in cmd
    # the driver is staged INSIDE the passed (sandbox-bound) workdir, never /tmp
    assert staged == tmp_path / "driver.py"
    assert staged.parent.resolve() == tmp_path.resolve()
    assert staged.exists()
    # the target reaches gdb only via --args
    assert "--args ./memflag" in cmd


def test_trace_code_never_references_triage_sandbox():
    for module_path in (Path(tracer.__file__), Path(trace_snapshots.__file__)):
        text = module_path.read_text(encoding="utf-8")
        assert "TRIAGE_SANDBOX" not in text, module_path


def test_build_trace_command_net_true_uses_the_unshare_island(tmp_path, monkeypatch):
    from triage_web.autopwn import runner as autopwn_runner

    # Force the sandbox-tool probe: CI runners (ubuntu-24.04) block unprivileged
    # user namespaces, so the real probe falls back unsandboxed there.
    monkeypatch.setattr(autopwn_runner, "_sh_probe", lambda _prefix: {"unshare"})
    binary = _copied_binary(tmp_path)
    _cmd_off, _staged, note_off = tracer.build_trace_command(binary, tmp_path, net=False)
    cmd_on, _staged2, note_on = tracer.build_trace_command(binary, tmp_path, net=True)
    assert note_on != note_off
    assert "unshare" in note_on  # the bwrap branch requires NOT net
    assert cmd_on.startswith("unshare")
    assert "ip link set lo up" in cmd_on  # the net=True loopback island


def test_build_trace_command_loader_branch_carries_library_path(tmp_path):
    binary = _copied_binary(tmp_path)
    cmd, _staged, _note = tracer.build_trace_command(binary, tmp_path, loader="ld-linux-x86-64.so.2")
    assert "--library-path" in cmd
    assert "./ld-linux-x86-64.so.2" in cmd


def test_build_trace_command_argv_follows_the_binary(tmp_path):
    binary = _copied_binary(tmp_path)
    cmd, _staged, _note = tracer.build_trace_command(binary, tmp_path, argv=("18765",))
    assert cmd.index("--args") < cmd.index("18765")


def test_build_trace_command_detaches_stdin_so_interactive_targets_reach_eof(tmp_path):
    binary = _copied_binary(tmp_path)
    cmd, _staged, _note = tracer.build_trace_command(binary, tmp_path)
    assert " < /dev/null" in cmd


def test_build_uaf_demo_command_shape(tmp_path):
    cmd = tracer.build_uaf_demo_command(tmp_path, port=18765)
    assert '-batch -nx -iex "set debuginfod enabled off"' in cmd
    assert "18765" in cmd
    assert "WATCH" in cmd and "BID" in cmd
    assert "--args ./uaf_service_g" in cmd


def test_adapter_maps_a_strict_sandbox_refusal_to_error_not_an_unsandboxed_fallback(monkeypatch, tmp_path):
    binary = _copied_binary(tmp_path)
    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "r.jsonl"))
    monkeypatch.setattr(runner, "_SANDBOX_MODE", "strict")
    monkeypatch.setattr(runner, "_sh_probe", lambda bash_prefix: set())
    result = trace_path(binary)
    assert result.reason == "error"
    assert "no bwrap/unshare" in result.note
    assert result.event_count == 0


def test_build_trace_command_auto_mode_falls_back_unsandboxed(monkeypatch, tmp_path):
    monkeypatch.setattr(runner, "_SANDBOX_MODE", "auto")
    monkeypatch.setattr(runner, "_sh_probe", lambda bash_prefix: set())
    cmd, _staged, note = tracer.build_trace_command(_copied_binary(tmp_path), tmp_path)
    assert "./" in cmd
    assert "unsandboxed" in note


# ---------------------------------------------------------------------------
# Adapter behaviors with a scripted fake Popen
# ---------------------------------------------------------------------------


def test_adapter_caps_at_max_snapshots(monkeypatch, tmp_path):
    binary = _copied_binary(tmp_path)
    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "r.jsonl"))
    lines = [_stop_raw_line(i) for i in range(12)]
    fake = _FakePopen([], stdout_lines=lines)
    _patch_popen(monkeypatch, lambda cmd, **kw: fake)
    result = tracer.TraceAdapter().run(binary, max_snapshots=5)
    assert result.reason == "capped"
    assert result.event_count == 5
    assert fake.kill_called


def test_adapter_cancel_kills_the_child(monkeypatch, tmp_path):
    import threading

    binary = _copied_binary(tmp_path)
    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "r.jsonl"))
    cancel_event = threading.Event()
    stream = _CancelAfterStream(cancel_event, after=3)
    fake = _FakePopen([])
    fake.stdout = stream
    _patch_popen(monkeypatch, lambda cmd, **kw: fake)
    result = tracer.TraceAdapter().run(binary, cancel_event=cancel_event)
    assert result.reason == "cancelled"
    assert fake.kill_called
    assert result.event_count == 0


def test_adapter_popen_failure_maps_to_error(monkeypatch, tmp_path):
    binary = _copied_binary(tmp_path)
    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "r.jsonl"))
    _patch_popen(monkeypatch, _ExplodingPopen)
    result = trace_path(binary)
    assert result.reason == "error"
    assert "gdb executable not found" in result.note
    assert result.event_count == 0


def test_adapter_gdb_fatal_death_maps_to_error_with_stderr_tail(monkeypatch, tmp_path):
    binary = _copied_binary(tmp_path)
    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "r.jsonl"))
    fatal_stdout = b"gdb: fatal error: dwarf2 die corruption"
    _patch_popen(
        monkeypatch,
        lambda cmd, **kw: _FakePopen(
            cmd, stdout_lines=[fatal_stdout], stderr=b"gdb: internal error: dwarf2 die corruption"
        ),
    )
    result = trace_path(binary)
    assert result.reason == "error"
    assert "dwarf2 die corruption" in result.note
    assert result.event_count == 0


def test_adapter_zero_events_with_empty_stderr_uses_the_fallback_message(monkeypatch, tmp_path):
    binary = _copied_binary(tmp_path)
    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "r.jsonl"))
    _patch_popen(monkeypatch, lambda cmd, **kw: _FakePopen(cmd, stdout_lines=[b"chatter only", b"more chatter"]))
    result = trace_path(binary)
    assert result.reason == "error"
    assert result.note == "gdb produced no trace events"


def test_adapter_timeout_kills_a_never_ending_stream(monkeypatch, tmp_path):
    binary = _copied_binary(tmp_path)
    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "r.jsonl"))
    fake = _FakePopen([])
    fake.stdout = _InfiniteStream()
    _patch_popen(monkeypatch, lambda cmd, **kw: fake)
    result = tracer.TraceAdapter().run(binary, max_seconds=0.05)
    assert result.reason == "timeout"
    assert fake.kill_called


def test_adapter_wait_timeout_after_kill_is_swallowed(monkeypatch, tmp_path):
    binary = _copied_binary(tmp_path)
    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "r.jsonl"))

    class _StubbornPopen(_FakePopen):
        def wait(self, timeout=None):
            raise subprocess.TimeoutExpired(cmd="/bin/bash", timeout=timeout or 5)

    fake = _StubbornPopen([], stdout_lines=_fixture_with_chatter())
    _patch_popen(monkeypatch, lambda cmd, **kw: fake)
    result = tracer.TraceAdapter().run(binary)  # must not raise on the wait timeout
    assert result.reason == "completed"
    assert result.event_count >= 3


def test_driver_staging_failure_maps_to_error(monkeypatch, tmp_path):
    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "r.jsonl"))
    ghost = tmp_path / "missing-dir" / "bin"
    result = trace_path(ghost)
    assert result.reason == "error"
    assert "driver staging failed" in result.note


def test_forward_skips_malformed_and_unknown_rows_but_keeps_valid_ones(monkeypatch, tmp_path):
    binary = _copied_binary(tmp_path)
    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "r.jsonl"))
    junk = [
        b"@@TRACE@@not-json-at-all",  # malformed JSON → skipped
        b"@@TRACE@@[1, 2, 3]",  # non-dict → skipped
        ("@@TRACE@@" + json.dumps({"ts": 1.0, "event": "bogus"})).encode("utf-8"),  # unknown event → None
        # alloc with a garbage addr: the EVENT forwards but the tracker is untouched
        ("@@TRACE@@" + json.dumps({"ts": 3.0, "event": "alloc", "addr": "nope", "size": 8, "tag": "malloc:8"})).encode(
            "utf-8"
        ),
        # a valid alloc + a stop with junk word lists (non-int values filtered out)
        ("@@TRACE@@" + json.dumps({"ts": 4.0, "event": "alloc", "addr": 4096, "size": 64, "tag": "malloc:64"})).encode(
            "utf-8"
        ),
        (
            "@@TRACE@@"
            + json.dumps(
                {
                    "ts": 5.0,
                    "event": "stop",
                    "pid": "x",
                    "regs": "junk",
                    "stack_frames": "junk",
                    "regions": "junk",
                    "stack_mem_hex": 42,
                    "stack_words": ["x", 4096, True],
                    "data_words": [None, 4096],
                }
            )
        ).encode("utf-8"),
    ]
    _patch_popen(monkeypatch, lambda cmd, **kw: _FakePopen([], stdout_lines=junk))
    result = tracer.TraceAdapter().run(binary)
    kinds = [e["event"] for e in result.events]
    assert kinds == ["alloc", "alloc", "stop"]
    # the garbage-addr alloc forwarded with an EMPTY heap table (no tracker row)
    assert result.events[0]["heap"] == []
    # the valid alloc's tracker row landed
    assert result.events[1]["heap"] == [{"lo": "0x1000", "hi": "0x1040", "state": "live", "tag": "malloc:64"}]
    # the stop's junk reg/frames/regions types were tolerated with empty containers
    assert result.events[2]["regs"] == {}
    assert result.events[2]["pid"] is None
    assert result.events[2]["stack_mem_hex"] is None


def test_adapter_collects_evidence_rows_beside_trace_rows(monkeypatch, tmp_path):
    # Phase 36: @@EVIDENCE@@ lines flow beside @@TRACE@@ lines; they feed the
    # collector (normalized + capped) and never enter the snapshot pipeline,
    # the verbatim raw_lines capture, or the on_event stream.
    binary = _copied_binary(tmp_path)
    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "r.jsonl"))
    lines = [
        (
            tracer.EVIDENCE_SENTINEL
            + json.dumps(
                {
                    "kind": "cmp_value",
                    "addr": 0x4011E8,
                    "value": {"a": "crackme", "b": "FLAG{ok}", "result": 29},
                    "note": "strncmp",
                }
            )
        ).encode("utf-8"),
        ("@@TRACE@@" + json.dumps({"ts": 1.0, "event": "stop", "regs": {}, "sp": 8192})).encode("utf-8"),
        tracer.EVIDENCE_SENTINEL.encode("utf-8") + b"not-json",  # malformed → skipped
        (
            tracer.EVIDENCE_SENTINEL
            + json.dumps({"kind": "syscall", "addr": "0x7FFFF7D1C802", "value": {"fd": 1, "count": 8}, "note": "write"})
        ).encode("utf-8"),
        (tracer.EVIDENCE_SENTINEL + json.dumps({"kind": "nope", "addr": "0x1", "value": 1})).encode(
            "utf-8"
        ),  # unknown kind → normalize None
        (tracer.EVIDENCE_SENTINEL + json.dumps([1, 2])).encode("utf-8"),  # non-dict → skipped
        ("@@TRACE@@" + json.dumps({"ts": 2.0, "event": "exit"})).encode("utf-8"),
    ]
    _patch_popen(monkeypatch, lambda cmd, **kw: _FakePopen([], stdout_lines=lines))
    result = tracer.TraceAdapter().run(binary)
    assert [e["event"] for e in result.events] == ["stop", "exit"]
    assert len(result.evidence) == 2
    row = result.evidence[0]
    assert row["schema"] == "triage-evidence/1"
    assert row["kind"] == "cmp_value"
    assert row["addr"] == "0x4011e8"
    assert row["value"] == {"a": "crackme", "b": "FLAG{ok}", "result": 29}
    assert result.evidence[1]["note"] == "write"
    assert all(line.startswith("@@TRACE@@") for line in result.raw_lines)


def test_adapter_dangling_join_and_free_path_end_to_end(monkeypatch, tmp_path):
    binary = _copied_binary(tmp_path)
    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "r.jsonl"))
    lines = [
        ("@@TRACE@@" + json.dumps({"ts": 1.0, "event": "alloc", "addr": 4096, "size": 40, "tag": "malloc:40"})).encode(
            "utf-8"
        ),
        (
            "@@TRACE@@"
            + json.dumps({"ts": 2.0, "event": "stop", "regs": {"rax": 4096}, "sp": 8192, "stack_words": [4096]})
        ).encode("utf-8"),
        ("@@TRACE@@" + json.dumps({"ts": 3.0, "event": "free", "addr": 4096})).encode("utf-8"),
        # uaf_service-shaped: freed-then-referenced from regs AND stack words
        (
            "@@TRACE@@"
            + json.dumps({"ts": 4.0, "event": "stop", "regs": {"rax": 4096}, "sp": 8192, "stack_words": [4096]})
        ).encode("utf-8"),
        ("@@TRACE@@" + json.dumps({"ts": 5.0, "event": "exit"})).encode("utf-8"),
    ]
    _patch_popen(monkeypatch, lambda cmd, **kw: _FakePopen([], stdout_lines=lines))
    result = tracer.TraceAdapter().run(binary)
    kinds = [e["event"] for e in result.events]
    assert kinds == ["alloc", "stop", "free", "stop", "exit"]  # order-bearing events never dropped
    live_heap = result.events[1]["heap"]
    assert live_heap == [{"lo": "0x1000", "hi": "0x1028", "state": "live", "tag": "malloc:40"}]
    assert result.events[1]["highlight"]["dangling"] == []  # still live: clean
    freed_heap = result.events[3]["heap"]
    assert freed_heap[0]["state"] == "freed" and freed_heap[0]["tag"] == "malloc:40"
    # the dangling highlight fired on the freed-then-referenced stop (host-side join)
    assert result.events[3]["highlight"]["dangling"] == ["0x1000"]


def test_adapter_survives_a_bursting_stderr_pipe(monkeypatch, tmp_path):
    binary = _copied_binary(tmp_path)
    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "r.jsonl"))
    fake = _FakePopen([], stdout_lines=_fixture_with_chatter())
    fake.stderr = _BrokenStderr()
    _patch_popen(monkeypatch, lambda cmd, **kw: fake)
    result = tracer.TraceAdapter().run(binary)  # the drain thread dies quietly
    assert result.reason == "completed"


# ---------------------------------------------------------------------------
# Telemetry
# ---------------------------------------------------------------------------


def test_telemetry_row_appended_once_per_run(monkeypatch, tmp_path):
    binary = _copied_binary(tmp_path)
    results_file = tmp_path / "r.jsonl"
    monkeypatch.setenv("TRIAGE_RESULTS", str(results_file))
    _patch_popen(monkeypatch, lambda cmd, **kw: _FakePopen(cmd, stdout_lines=_fixture_with_chatter()))
    trace_path(binary)
    rows = [json.loads(line) for line in results_file.read_text(encoding="utf-8").splitlines()]
    assert len(rows) == 1
    row = rows[0]
    assert row["context"] == "trace"
    assert row["source"] == "gdb"
    assert row["success"] is True
    assert row["event_count"] == len(_fixture_lines())
    assert row["path"] == str(binary)
    assert "ts" in row and "seconds" in row and "snapshot_bytes" in row


def test_telemetry_failure_is_swallowed(monkeypatch, tmp_path):
    binary = _copied_binary(tmp_path)
    blocker = tmp_path / "blocker.txt"
    blocker.write_text("a file, not a dir", encoding="utf-8")
    monkeypatch.setenv("TRIAGE_RESULTS", str(blocker / "sub" / "r.jsonl"))
    _patch_popen(monkeypatch, lambda cmd, **kw: _FakePopen(cmd, stdout_lines=_fixture_with_chatter()))
    result = trace_path(binary)  # must not raise
    assert result.reason == "completed"


# ---------------------------------------------------------------------------
# Live smoke (native gdb only: memflag traces in well under a second of gdb
# time plus sandbox startup; keep LAST)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not _native_gdb(), reason="native gdb unavailable")
def test_live_memflag_trace_smoke(monkeypatch, tmp_path):
    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "smoke_results.jsonl"))
    staged = SAMPLES / "driver.py"
    try:
        result = trace_path(SAMPLES / "memflag")
        assert result.reason in ("completed", "capped", "timeout")
        assert result.event_count >= 3
        assert all(e["schema"] == "triage-trace/1" for e in result.events)
        assert result.seconds < 30  # the measured full trace is ~10 s wall incl. startup
        kinds = [e["event"] for e in result.events]
        assert "alloc" in kinds and kinds[-1] == "exit"
        allocs = [e for e in result.events if e["event"] == "alloc"]
        assert any(any("malloc:64" in row["tag"] for row in e["heap"]) for e in allocs)
        assert (tmp_path / "smoke_results.jsonl").exists()  # exactly one telemetry row
    finally:
        if staged.exists():
            staged.unlink()


# ---------------------------------------------------------------------------
# SSE endpoint: GET /api/trace/stream + POST /api/trace/cancel
# (clone of api_autopwn_stream: thread + queue + _DONE sentinel + identical
# StreamingResponse; patterns: tests/test_autopwn.py:3536-3585)
# ---------------------------------------------------------------------------


def _replayed_fixture_result(monkeypatch, tmp_path) -> TraceResult:
    """Run the REAL adapter over the committed fixture with a fake Popen (no gdb needed)."""
    binary = _copied_binary(tmp_path)
    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "r.jsonl"))
    _patch_popen(monkeypatch, lambda cmd, **kw: _FakePopen(cmd, stdout_lines=_fixture_with_chatter()))
    return tracer.TraceAdapter().run(binary)


def _parse_sse(r) -> list[dict]:
    return [json.loads(line[len("data: ") :]) for line in r.iter_lines() if line.startswith("data: ")]


def test_trace_stream_replays_the_golden_fixture_as_sse(monkeypatch, tmp_path):
    replay = _replayed_fixture_result(monkeypatch, tmp_path)
    monkeypatch.delenv("TRIAGE_RESULTS")
    # the SSE replay contract is host-independent, pin the capability probe to a
    # capable value so the 29-03 install-hint gate never fires here (the probe's own
    # matrix + gate tests cover its real behavior)
    monkeypatch.setattr(tracer, "gdb_probe", lambda: "native")

    class _FakeTraceAdapter:
        def run(self, binary, **kwargs):
            assert kwargs["net"] is False
            assert "cancel_event" in kwargs
            return TraceResult(
                events=replay.events,
                event_count=replay.event_count,
                seconds=0.1,
                reason="completed",
                note="sandbox: bwrap (no network, ro-root, private /tmp)",
                snapshot_bytes=1234,
            )

    monkeypatch.setattr(tracer, "TraceAdapter", _FakeTraceAdapter)
    c = TestClient(server.app)
    assert c.post("/api/load", data={"path": str(SAMPLES / "memflag")}).status_code == 200

    with c.stream("GET", "/api/trace/stream", params={"pump_n": 1200}) as r:
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("text/event-stream")
        events = _parse_sse(r)

    kinds = [e["kind"] for e in events]
    assert kinds[0] == "trace_started"
    assert kinds[-1] == "trace_done"
    assert events[-1]["reason"] == "completed"
    assert events[-1]["event_count"] == replay.event_count
    snapshots = [e for e in events if e["kind"] == "snapshot"]
    assert snapshots
    assert all(e["snapshot"]["schema"] == "triage-trace/1" for e in snapshots)
    first = snapshots[0]["snapshot"]
    # the D-02 field set rides the first snapshot (the 2D view's data contract)
    for field in ("ts", "event", "regs", "stack_frames", "heap", "highlight", "sp", "regions"):
        assert field in first, field
    assert "trace_started" in kinds and events[0]["path"] == str(SAMPLES / "memflag")
    assert events[0]["source"] == "gdb" and events[0]["pump_n"] == 1200


def test_trace_stream_requires_a_loaded_binary(monkeypatch):
    monkeypatch.delenv("TRIAGE_RESULTS", raising=False)
    server._session.reset()
    c = TestClient(server.app)
    r = c.get("/api/trace/stream")
    assert r.status_code == 400
    assert r.json()["detail"] == "No binary loaded. Load one first."


def test_trace_stream_forwards_snapshots_via_on_event_as_they_arrive(monkeypatch, tmp_path):
    monkeypatch.delenv("TRIAGE_RESULTS", raising=False)
    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "r.jsonl"))
    monkeypatch.setattr(tracer, "gdb_probe", lambda: "native")

    class _LiveTraceAdapter:
        def run(self, binary, **kwargs):
            assert callable(kwargs["on_event"])
            live = {
                "schema": "triage-trace/1",
                "seq": 0,
                "ts": 1.0,
                "event": "stop",
                "regs": {},
                "stack_frames": [],
                "heap": [],
                "highlight": {},
                "sp": None,
                "regions": [],
            }
            kwargs["on_event"](live)
            return TraceResult(
                events=[live], event_count=1, seconds=0.1, reason="completed", note="ok", snapshot_bytes=10
            )

    monkeypatch.setattr(tracer, "TraceAdapter", _LiveTraceAdapter)
    c = TestClient(server.app)
    assert c.post("/api/load", data={"path": str(SAMPLES / "memflag")}).status_code == 200
    with c.stream("GET", "/api/trace/stream") as r:
        events = _parse_sse(r)
    snapshots = [e for e in events if e["kind"] == "snapshot"]
    assert snapshots and snapshots[0]["snapshot"]["seq"] == 0
    assert events[-1]["kind"] == "trace_done"


def test_trace_stream_maps_an_adapter_error_reason_to_trace_error(monkeypatch):
    # the 29-01 adapter error path (reason "error", e.g. gdb died with zero events and
    # the stderr tail is the note) maps to the SAME terminal trace_error shape as a
    # raised exception; this is the phase's last uncovered server.py branch (29-03
    # closure)
    monkeypatch.delenv("TRIAGE_RESULTS", raising=False)
    monkeypatch.setattr(tracer, "gdb_probe", lambda: "native")

    class _ErrorAdapter:
        def run(self, *a, **k):
            return TraceResult(
                events=[],
                event_count=0,
                seconds=0.1,
                reason="error",
                note="gdb produced no trace events",
                snapshot_bytes=0,
            )

    monkeypatch.setattr(tracer, "TraceAdapter", _ErrorAdapter)
    c = TestClient(server.app)
    assert c.post("/api/load", data={"path": str(SAMPLES / "memflag")}).status_code == 200

    with c.stream("GET", "/api/trace/stream") as r:
        assert r.status_code == 200
        events = _parse_sse(r)
    kinds = [e["kind"] for e in events]
    assert kinds == ["trace_started", "trace_error"]  # started first, then the error terminal
    assert events[-1]["message"] == "gdb produced no trace events"


def test_trace_stream_maps_an_adapter_crash_to_trace_error(monkeypatch):
    monkeypatch.delenv("TRIAGE_RESULTS", raising=False)
    # host-independent contract (see the replay test): the probe gate must not fire here
    monkeypatch.setattr(tracer, "gdb_probe", lambda: "native")

    class _BoomAdapter:
        def run(self, *a, **k):
            raise RuntimeError("trace exploded")

    monkeypatch.setattr(tracer, "TraceAdapter", _BoomAdapter)
    c = TestClient(server.app)
    assert c.post("/api/load", data={"path": str(SAMPLES / "memflag")}).status_code == 200

    with c.stream("GET", "/api/trace/stream") as r:
        events = _parse_sse(r)
    kinds = [e["kind"] for e in events]
    assert kinds[-1] == "trace_error"
    assert "trace exploded" in events[-1]["message"]


def test_trace_stream_rejects_pe_targets_with_a_trace_error(monkeypatch):
    monkeypatch.delenv("TRIAGE_RESULTS", raising=False)
    c = TestClient(server.app)
    assert c.post("/api/load", data={"path": str(SAMPLES / "pe64_hello.exe")}).status_code == 200

    with c.stream("GET", "/api/trace/stream") as r:
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("text/event-stream")
        events = _parse_sse(r)
    kinds = [e["kind"] for e in events]
    assert kinds == ["trace_error"]
    assert "ELF only" in events[0]["message"]


def test_trace_cancel_endpoint(monkeypatch):
    monkeypatch.delenv("TRIAGE_RESULTS", raising=False)
    server._session.reset()
    c = TestClient(server.app)
    assert c.post("/api/trace/cancel").json() == {"cancelled": False, "reason": "no trace run in flight"}

    event = threading.Event()
    monkeypatch.setattr(server._session, "trace_cancel", event)
    assert c.post("/api/trace/cancel").json() == {"cancelled": True}
    assert event.is_set()


# ---------------------------------------------------------------------------
# Capability probe + /api/status gdb row + endpoint install-hint gate (29-03)
# The probe is lru_cached on the REAL function, every matrix test clears the
# cache before AND after (finally) so no patched result ever leaks into later
# tests that exercise the real probe.
# ---------------------------------------------------------------------------


def _reset_probe_cache() -> None:
    tracer.gdb_probe.cache_clear()


def test_gdb_probe_native_when_gdb_is_on_path(monkeypatch):
    monkeypatch.setattr(tracer.shutil, "which", lambda name: "/usr/bin/gdb" if name == "gdb" else None)
    _reset_probe_cache()
    try:
        assert tracer.gdb_probe() == "native"
    finally:
        _reset_probe_cache()


def test_gdb_probe_missing_when_gdb_absent(monkeypatch):
    monkeypatch.setattr(tracer.shutil, "which", lambda name: None)
    _reset_probe_cache()
    try:
        assert tracer.gdb_probe() == "missing"
    finally:
        _reset_probe_cache()


def test_api_status_gdb_row_availability_comes_straight_from_the_probe(monkeypatch):
    for probe_value in ("native", "missing"):
        monkeypatch.setattr(tracer, "gdb_probe", lambda pv=probe_value: pv)
        c = TestClient(server.app)
        engines = {e["id"]: e for e in c.get("/api/status").json()["engines"]}
        row = engines["gdb"]
        assert row["name"] == "gdb"
        assert row["role"] == "Memory trace"
        assert row["availability"] == probe_value
        assert row["installed"] == (probe_value != "missing")
        if probe_value == "missing":
            assert row["detail"] == "install gdb: sudo apt install gdb"
        else:
            assert "detail" not in row


def test_api_status_engine_ids_gain_only_gdb(monkeypatch):
    monkeypatch.setattr(tracer, "gdb_probe", lambda: "missing")
    c = TestClient(server.app)
    ids = [e["id"] for e in c.get("/api/status").json()["engines"]]
    assert ids == [
        "capstone",
        "pyelftools",
        "pefile",
        "lief",
        "capa",
        "angr",
        "z3",
        "unicorn",
        "triton",
        "pwntools",
        "py7zr",
        "gdb",
        "tshark",
        "editcap",
        "cryptography",
        "bcrypt",
    ]


def test_api_status_refresh_clears_the_gdb_probe_cache(monkeypatch):
    calls = []

    def fake_probe():
        calls.append("probe")
        return "native"

    fake_probe.cache_clear = lambda: calls.append("clear")
    monkeypatch.setattr(tracer, "gdb_probe", fake_probe)
    c = TestClient(server.app)
    c.get("/api/status")
    assert calls == ["probe"]  # no refresh, the cache is left alone
    c.get("/api/status?refresh=true")
    assert calls == ["probe", "clear", "probe"]


def test_trace_stream_missing_probe_degrades_to_the_install_hint_without_spawning(monkeypatch):
    monkeypatch.delenv("TRIAGE_RESULTS", raising=False)

    class _BoomAdapter:
        def run(self, *a, **k):
            raise AssertionError("trace spawn attempted despite a missing gdb probe")

    monkeypatch.setattr(tracer, "TraceAdapter", _BoomAdapter)
    monkeypatch.setattr(tracer, "gdb_probe", lambda: "missing")
    c = TestClient(server.app)
    assert c.post("/api/load", data={"path": str(SAMPLES / "memflag")}).status_code == 200

    with c.stream("GET", "/api/trace/stream") as r:
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("text/event-stream")
        events = _parse_sse(r)
    kinds = [e["kind"] for e in events]
    assert kinds == ["trace_error"]  # trace_started never emitted; nothing else yields
    assert events[0]["message"] == "gdb not available. Install it (sudo apt install gdb) and retry."


# ---------------------------------------------------------------------------
# 29-03 Task 4: the uaf_service dangling fixture + deterministic replay +
# native-gdb live proofs (memflag stream / THE DANGLING PROOF / secret_cmp_g)
# ---------------------------------------------------------------------------

UAF_FIXTURE = Path(__file__).resolve().parent.parent / "tests" / "golden" / "trace" / "uaf_service-trace.jsonl"

_UAF_COMMANDS: list[str] = []
_real_build_trace_command = tracer.build_trace_command


def _uaf_fixture_events() -> list[dict]:
    lines = [ln for ln in UAF_FIXTURE.read_text(encoding="utf-8").splitlines() if ln.startswith("@@TRACE@@")]
    return [json.loads(ln[len("@@TRACE@@") :]) for ln in lines]


def test_uaf_golden_fixture_carries_the_enriched_chain_shapes():
    evs = _uaf_fixture_events()
    kinds = [e["event"] for e in evs]
    # the committed fixture is REAL recorded output enriched with the host-side join
    # state (heap table + highlight.dangling at each event); an exit event is NOT
    # expected for a service target (A-29-13)
    assert evs and "exit" not in kinds
    allocs = [e for e in evs if e["event"] == "alloc" and e.get("tag") == "malloc:40"]
    frees = [e for e in evs if e["event"] == "free"]
    dang_stops = [e for e in evs if e["event"] == "stop" and e.get("highlight", {}).get("dangling")]
    assert allocs and frees and dang_stops, (len(allocs), len(frees), len(dang_stops))
    row = next(r for r in allocs[0]["heap"] if r["tag"] == "malloc:40")
    lo, hi = int(row["lo"], 16), int(row["hi"], 16)

    # a later free event whose address matches that alloc's range (the raw driver
    # field is an int; the enriched heap rows are hex strings)
    def _int_of(v):
        return int(v, 16) if isinstance(v, str) else int(v)

    freed = [f for f in frees if lo <= _int_of(f["addr"]) < hi]
    assert freed
    assert row["lo"] in dang_stops[0]["highlight"]["dangling"]
    # the watchers[] global join via the data-section scan surface (uaf_service.c:63)
    assert lo in (dang_stops[0].get("data_words") or [])
    # the ordered chain inside the FILE: alloc < free < dangling stop
    a_i = kinds.index("alloc")
    f_i = kinds.index("free", a_i)
    d_i = next(i for i, e in enumerate(evs) if e is dang_stops[0])
    assert a_i < f_i < d_i


def test_uaf_fixture_replays_the_dangling_contract_deterministically(monkeypatch, tmp_path):
    # NO gdb needed: the committed REAL fixture replays through the REAL adapter with a
    # fake Popen; the never-ending chatter tail stands in for the never-exiting service
    # (A-29-13), so the replay's terminal is the adapter's deadline ("timeout").
    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "r.jsonl"))
    # the parser path is isolated from the sandbox's own spawn cost: the builder is a
    # stub (the command shape is pinned by the build_* tests) so the replay's deadline
    # measures only the parse/forward pipeline.
    monkeypatch.setattr(
        tracer,
        "build_trace_command",
        lambda binary, workdir, **kw: (
            "echo replay",
            Path(workdir) / tracer._DRIVER_NAME,
            "sandbox: replay (fake Popen)",
        ),
    )
    fixture_lines = [
        ln.encode("utf-8") for ln in UAF_FIXTURE.read_text(encoding="utf-8").splitlines() if ln.startswith("@@TRACE@@")
    ]

    class _FixtureThenForever:
        def __init__(self) -> None:
            self._lines = list(fixture_lines)

        def readline(self) -> bytes:
            return self._lines.pop(0) if self._lines else b"Breakpoint 1, 0x0 in main ()\n"

        def close(self) -> None:
            return

    fake = _FakePopen([])
    fake.stdout = _FixtureThenForever()
    _patch_popen(monkeypatch, lambda cmd, **kw: fake)
    result = tracer.TraceAdapter().run(_copied_binary(tmp_path), max_seconds=0.5)
    assert result.reason == "timeout"
    assert result.event_count >= 3
    kinds = [e["event"] for e in result.events]
    assert "exit" not in kinds  # A-29-13: the service target never exits
    assert all(e["schema"] == "triage-trace/1" for e in result.events)
    alloc_i = next(i for i, e in enumerate(result.events) if any(r["tag"] == "malloc:40" for r in e["heap"]))
    lo = next(r["lo"] for r in result.events[alloc_i]["heap"] if r["tag"] == "malloc:40")
    free_i = next(
        i
        for i, e in enumerate(result.events)
        if e["event"] == "free" and any(r["tag"] == "malloc:40" and r["state"] == "freed" for r in e["heap"])
    )
    # the ordered dangling contract: alloc malloc:40 -> free of that range -> a
    # dangling-highlighted snapshot AFTER the free (the replay's instant feed trips the
    # coalescer's 20/s window, so the terminal pending stop is not flushed, but every
    # post-free event's data-scan join carries the highlight deterministically)
    dang_i = next(i for i, e in enumerate(result.events) if i > free_i and lo in e["highlight"]["dangling"])
    assert alloc_i < free_i < dang_i, (alloc_i, free_i, dang_i)
    assert lo in result.events[dang_i]["highlight"]["dangling"]
    freed_row = next(r for r in result.events[free_i]["heap"] if r["tag"] == "malloc:40" and r["state"] == "freed")
    assert int(freed_row["lo"], 16) == int(lo, 16)


def _uaf_choreo_command(binary, workdir, **kwargs):
    """Test wiring for the designed dangling demo: build_uaf_demo_command's socat
    choreography becomes the sandboxed trace's inner command (the unshare loopback
    island, net=True). The spawned chain is otherwise the 29-01 one, verbatim."""
    workdir = Path(workdir).resolve()
    staged = workdir / tracer._DRIVER_NAME
    staged.write_text(
        tracer.GDB_DRIVER_TEMPLATE.format(
            sentinel=tracer.SENTINEL,
            pump_n=int(kwargs.get("pump_n", tracer.PUMP_N_DEFAULT)),
            stack_words=int(tracer.STACK_SCAN_WORDS),
            data_bytes=int(tracer.DATA_SCAN_BYTES),
        ),
        encoding="utf-8",
    )
    inner = tracer.build_uaf_demo_command(workdir)
    cmd, note = runner._sandbox_wrap(inner, str(workdir), net=True, bash_prefix=tracer.BASH_PREFIX)
    _UAF_COMMANDS.append(cmd)
    return cmd, staged, note


def _sse_events(lines) -> list[dict]:
    return [json.loads(line[len("data: ") :]) for line in lines if line.startswith("data: ")]


def _chain_complete(events: list[dict]) -> bool:
    """alloc malloc:40 + a free of that range + a snapshot highlighting the address.

    The highlighting snapshot is ANY forwarded event: the free event's own snapshot
    carries highlight.dangling deterministically the moment the free fires (its $rdi AND
    the data-section scan both land in the join), independent of the sampling pump's
    cadence: the queued churn clients' breakpoint stops otherwise consume every
    main-thread step budget, so a post-free sampling stop is cadence-dependent (the
    committed fixture's stop with the watchers[] data-words join carries that half of
    the proof deterministically instead).
    """
    seen_alloc = False
    lo = None
    seen_free = False
    for ev in events:
        if ev.get("kind") != "snapshot":
            continue
        snap = ev["snapshot"]
        if snap["event"] == "alloc":
            for row in snap["heap"]:
                if row["tag"] == "malloc:40":
                    seen_alloc, lo = True, row["lo"]
        if snap["event"] == "free" and lo is not None:
            for row in snap["heap"]:
                if row["tag"] == "malloc:40" and row["state"] == "freed" and int(lo, 16) <= int(row["lo"], 16):
                    seen_free = True
        if seen_alloc and seen_free and lo is not None and lo in snap["highlight"]["dangling"]:
            return True
    return False


@pytest.mark.skipif(not _native_gdb(), reason="native gdb unavailable")
def test_live_memflag_stream_through_the_endpoint(monkeypatch, tmp_path):
    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "results.jsonl"))
    staged = SAMPLES / "driver.py"  # the tracer stages its driver into binary.parent
    try:
        _memflag_stream_body(monkeypatch, tmp_path)
    finally:
        if staged.exists():
            staged.unlink()


def _memflag_stream_body(monkeypatch, tmp_path):
    c = TestClient(server.app)
    assert c.post("/api/load", data={"path": str(SAMPLES / "memflag")}).status_code == 200

    started = time.monotonic()
    with c.stream("GET", "/api/trace/stream", params={"max_seconds": "60"}) as r:
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("text/event-stream")
        events = _sse_events(r.iter_lines())
    assert time.monotonic() - started < 60
    kinds = [e["kind"] for e in events]
    assert kinds[0] == "trace_started" and kinds[-1] == "trace_done"
    assert events[-1]["reason"] == "completed"
    snapshots = [e["snapshot"] for e in events if e["kind"] == "snapshot"]
    assert len(snapshots) >= 3
    assert all(s["schema"] == "triage-trace/1" for s in snapshots)
    # the terminal exit snapshot legitimately carries empty regs (29-02's
    # data-faithful latest-state semantics): every other snapshot streams real regs
    assert all(s["regs"] for s in snapshots if s["event"] != "exit")
    # the malloc:64 heap row from the recorded contract lands in the live stream too
    assert any(any("malloc:64" in row["tag"] for row in s["heap"]) for s in snapshots)


@pytest.mark.skipif(not _native_gdb(), reason="native gdb unavailable")
def test_live_uaf_service_dangling_proof_with_live_cancel(monkeypatch, tmp_path):
    """THE DANGLING PROOF (MEMVIZ-02 backend half, criterion 2): uaf_service_g traced
    inside the unshare loopback island (build_uaf_demo_command's WATCH -> free ->
    churn choreography) streams alloc malloc:40 -> free of that range -> a stop
    snapshot with the dangling highlight; then POST /api/trace/cancel terminates the
    stream with trace_done reason 'cancelled' and the sandboxed gdb child is killed."""
    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "results.jsonl"))
    _UAF_COMMANDS.clear()
    monkeypatch.setattr(tracer, "build_trace_command", _uaf_choreo_command)
    staged = SAMPLES / "driver.py"
    try:
        c = TestClient(server.app)
        assert c.post("/api/load", data={"path": str(SAMPLES / "uaf_service_g")}).status_code == 200

        collected: list[dict] = []
        terminal = threading.Event()

        def _reader():
            try:
                with c.stream("GET", "/api/trace/stream", params={"max_seconds": "120", "pump_n": "600"}) as r:
                    assert r.status_code == 200
                    assert r.headers["content-type"].startswith("text/event-stream")
                    for line in r.iter_lines():
                        if not line.startswith("data: "):
                            continue
                        ev = json.loads(line[len("data: ") :])
                        collected.append(ev)
                        if ev.get("kind") in ("trace_done", "trace_error"):
                            terminal.set()
                            break
            except Exception:
                terminal.set()

        reader = threading.Thread(target=_reader, daemon=True)
        reader.start()

        # THE LIVE CANCEL PATH kills the sandboxed gdb child. The TestClient transport
        # buffers the SSE body until the response completes (measured live: the whole
        # 674-event stream flushed at the terminal), so the cancel cannot be driven by
        # the stream's own events: a fixed 38s timer lands it reliably BETWEEN the
        # free (measured at trace+10s: WATCH retry -> malloc -> disconnect) and the
        # BID at churn iteration 40 (trace+~57s, whose r->cb fault terminates the
        # inferior: the designed freed-then-called moment, recorded in the summary).
        cancel_timer = threading.Timer(38.0, lambda: c.post("/api/trace/cancel"))
        cancel_timer.start()
        assert terminal.wait(timeout=130), [e.get("kind") for e in collected[-8:]]
        cancel_timer.join(timeout=10)
        reader.join(timeout=10)

        # the buffered flush carries the FULL stream: the ordered chain holds
        assert _chain_complete(collected), [e.get("kind") for e in collected[-8:]]
        # the traced launch carries the EXACT 29-01 flag shape inside the unshare island
        assert _UAF_COMMANDS and _UAF_COMMANDS[0].startswith("unshare")
        cmd = _UAF_COMMANDS[0]
        for literal in (
            "-batch -nx",
            '-iex "set debuginfod enabled off"',
            '-ex "source driver.py"',
            "--args ./uaf_service_g 18765",
        ):
            assert literal in cmd, literal
        assert collected[-1]["kind"] == "trace_done"
        assert collected[-1]["reason"] == "cancelled"
        snapshots = [e["snapshot"] for e in collected if e["kind"] == "snapshot"]
        assert all(s["schema"] == "triage-trace/1" for s in snapshots)
    finally:
        if staged.exists():
            staged.unlink()


def _secret_stdin_command(binary, workdir, **kwargs):
    """secret_cmp gates on fgets(stdin) (secret_cmp.c:15) - without an input line it
    exits before its free(). Feed one line by prefixing the WRAPPED sandbox command
    with a printf pipe: the sandbox chain (bwrap/unshare -> bash -c -> exec gdb) is
    byte-identical, only its stdin now carries the line the target reads. stdin=None
    keeps the default < /dev/null detach out of the inner command so the pipe survives."""
    kwargs.pop("stdin", None)
    cmd, staged, note = _real_build_trace_command(binary, workdir, stdin=None, **kwargs)
    return "printf 'guess\n' | " + cmd, staged, note


@pytest.mark.skipif(not _native_gdb(), reason="native gdb unavailable")
def test_live_secret_cmp_g_free_event_stream(monkeypatch, tmp_path):
    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "results.jsonl"))
    monkeypatch.setattr(tracer, "build_trace_command", _secret_stdin_command)
    staged = SAMPLES / "driver.py"
    try:
        _secret_stream_body(monkeypatch, tmp_path)
    finally:
        if staged.exists():
            staged.unlink()


def _secret_stream_body(monkeypatch, tmp_path):
    c = TestClient(server.app)
    assert c.post("/api/load", data={"path": str(SAMPLES / "secret_cmp_g")}).status_code == 200

    with c.stream("GET", "/api/trace/stream", params={"max_seconds": "60"}) as r:
        assert r.status_code == 200
        events = _sse_events(r.iter_lines())
    kinds = [e["kind"] for e in events]
    assert kinds[0] == "trace_started" and kinds[-1] == "trace_done"
    assert events[-1]["reason"] == "completed"  # secret_cmp runs to exit
    snapshots = [e["snapshot"] for e in events if e["kind"] == "snapshot"]
    assert all(s["schema"] == "triage-trace/1" for s in snapshots)
    # the malloc(9)/loop/free choreography (secret_cmp.c:6-24) yields a free event
    assert any(s["event"] == "free" for s in snapshots), [s["event"] for s in snapshots]


def test_driver_template_pins_scripted_gdb_support():
    t = tracer.GDB_DRIVER_TEMPLATE
    assert "trace_cmds.json" in t
    assert "def load_script" in t
    assert "def run_script_cmds" in t
    rendered = tracer.GDB_DRIVER_TEMPLATE.format(sentinel="@@TRACE@@", pump_n=1200, stack_words=64, data_bytes=65536)
    import ast

    ast.parse(rendered)
    assert rendered.count("run_script_cmds()") >= 2
    assert 'elif kind == "user":' in rendered
    assert 'snapshot("stop")' in rendered


def test_build_trace_command_stages_user_gdb_cmds(tmp_path):
    binary = _copied_binary(tmp_path)
    cmds = ("break *main+0x25", "set {unsigned long}0x404038 = 0xdeadc0debadc0ffe")
    _cmd, _staged, _note = tracer.build_trace_command(binary, tmp_path, gdb_cmds=cmds)
    staged = tmp_path / "trace_cmds.json"
    assert staged.exists()
    assert json.loads(staged.read_text(encoding="utf-8")) == list(cmds)


def test_build_trace_command_defaults_to_an_empty_script(tmp_path):
    binary = _copied_binary(tmp_path)
    tracer.build_trace_command(binary, tmp_path)
    assert json.loads((tmp_path / "trace_cmds.json").read_text(encoding="utf-8")) == []


def test_adapter_forwards_gdb_cmds_to_build_trace_command(monkeypatch, tmp_path):
    binary = _copied_binary(tmp_path)
    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "r.jsonl"))
    captured = {}
    real_build = tracer.build_trace_command

    def _spy(binary_arg, workdir, **kwargs):
        captured["gdb_cmds"] = kwargs.get("gdb_cmds")
        return real_build(binary_arg, workdir, **kwargs)

    monkeypatch.setattr(tracer, "build_trace_command", _spy)
    _patch_popen(monkeypatch, lambda cmd, **kw: _FakePopen(cmd, stdout_lines=[]))
    tracer.TraceAdapter().run(binary, gdb_cmds=("break *main",))
    assert captured["gdb_cmds"] == ("break *main",)


def _answer_raw_line() -> bytes:
    ev = {
        "ts": 2000.0,
        "event": "stop",
        "pid": 4242,
        "regs": {"rax": 0x15AF56, "rbx": 0xF2F429, "rcx": 0x5E9D38, "rsp": 8192},
        "sp": 8192,
        "stack_frames": [{"lo": 4194304, "hi": 4210688, "name": "main", "vars": []}],
        "regions": [{"lo": 4194304, "hi": 4210688, "path": "/x/fixture"}],
        "stack_mem_hex": "00" * 8,
    }
    return ("@@TRACE@@" + json.dumps(ev)).encode("utf-8")


def _raw_lines(*events) -> list[bytes]:
    return [("@@TRACE@@" + json.dumps(e)).encode("utf-8") for e in events]


def test_adapter_collects_answer_candidates_for_stop_events(monkeypatch, tmp_path):
    binary = _copied_binary(tmp_path)
    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "r.jsonl"))
    _patch_popen(monkeypatch, lambda cmd, **kw: _FakePopen(cmd, stdout_lines=[_answer_raw_line()]))
    result = tracer.TraceAdapter().run(binary)
    assert len(result.answers) == 1
    assert result.answers[0]["seq"] == 0
    assert "15af56f2f4295e9d38" in result.answers[0]["candidates"]


def test_adapter_skips_answers_for_non_stop_and_junk_events(monkeypatch, tmp_path):
    alloc = json.loads(_answer_raw_line().decode("utf-8")[len("@@TRACE@@") :])
    alloc["event"] = "alloc"
    junk_stop = json.loads(_answer_raw_line().decode("utf-8")[len("@@TRACE@@") :])
    junk_stop["regs"] = {"rsp": 8192}
    binary = _copied_binary(tmp_path)
    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "r.jsonl"))
    _patch_popen(monkeypatch, lambda cmd, **kw: _FakePopen(cmd, stdout_lines=_raw_lines(alloc, junk_stop)))
    result = tracer.TraceAdapter().run(binary)
    assert len(result.events) == 2
    assert result.answers == []


def test_trace_stream_emits_answers_events_for_stop_snapshots(monkeypatch, tmp_path):
    replay = _replayed_fixture_result(monkeypatch, tmp_path)
    monkeypatch.delenv("TRIAGE_RESULTS")
    monkeypatch.setattr(tracer, "gdb_probe", lambda: "native")

    class _FakeTraceAdapter:
        def run(self, binary, **kwargs):
            assert kwargs["net"] is False
            assert "cancel_event" in kwargs
            assert kwargs["gdb_cmds"] == ()
            return TraceResult(
                events=replay.events,
                event_count=replay.event_count,
                seconds=0.1,
                reason="completed",
                note="sandbox: bwrap (no network, ro-root, private /tmp)",
                snapshot_bytes=1234,
                answers=[{"seq": replay.events[0]["seq"], "candidates": ["15af56f2f4295e9d38"]}],
            )

    monkeypatch.setattr(tracer, "TraceAdapter", _FakeTraceAdapter)
    c = TestClient(server.app)
    assert c.post("/api/load", data={"path": str(SAMPLES / "memflag")}).status_code == 200
    with c.stream("GET", "/api/trace/stream") as r:
        assert r.status_code == 200
        events = _parse_sse(r)
    kinds = [e["kind"] for e in events]
    assert "answers" in kinds
    first_snapshot = next(e for e in events if e["kind"] == "snapshot")
    answer = next(e for e in events if e["kind"] == "answers")
    assert answer["seq"] == first_snapshot["snapshot"]["seq"]
    assert answer["candidates"] == ["15af56f2f4295e9d38"]


def test_trace_stream_parses_the_gdb_cmds_parameter(monkeypatch, tmp_path):
    monkeypatch.delenv("TRIAGE_RESULTS", raising=False)
    monkeypatch.setattr(tracer, "gdb_probe", lambda: "native")
    captured = {}

    class _FakeTraceAdapter:
        def run(self, binary, **kwargs):
            captured["gdb_cmds"] = kwargs["gdb_cmds"]
            return TraceResult(events=[], event_count=0, seconds=0.1, reason="completed", note="", snapshot_bytes=0)

    monkeypatch.setattr(tracer, "TraceAdapter", _FakeTraceAdapter)
    server._session.reset()
    c = TestClient(server.app)
    assert c.post("/api/load", data={"path": str(SAMPLES / "memflag")}).status_code == 200
    with c.stream("GET", "/api/trace/stream", params={"gdb_cmds": "break *main+0x25\n\n  set x=1  "}) as r:
        assert r.status_code == 200
        list(r.iter_lines())
    assert captured["gdb_cmds"] == ("break *main+0x25", "set x=1")


@pytest.mark.skipif(not _native_gdb(), reason="native gcc/gdb unavailable")
def test_live_e2e_compiled_fixture_decodes_register_and_stack_candidates(monkeypatch, tmp_path):
    src = tmp_path / "regs_fixture.c"
    src.write_text(
        "void marker(void) {\n"
        '    __asm__ volatile("int3");\n'
        "}\n"
        "int main(void) {\n"
        '    __asm__ volatile("movl $0x46f4d244, -4(%%rbp)\\n\\t"\n'
        '                     "mov $0x15af56,%%rax\\n\\tmov $0xf2f429,%%rbx\\n\\tmov $0x5e9d38,%%rcx"\n'
        '                     ::: "rax", "rbx", "rcx");\n'
        "    marker();\n"
        "    return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    elf = tmp_path / "regs_fixture"
    compiled = subprocess.run(
        ["gcc", "-O0", "-g", "-o", str(elf), str(src)], capture_output=True, timeout=60, cwd=tmp_path
    )
    assert compiled.returncode == 0, compiled.stderr.decode("utf-8", "replace")
    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "r.jsonl"))
    result = tracer.TraceAdapter().run(elf, gdb_cmds=("break *marker",))
    assert result.events
    candidates = [c for a in result.answers for c in a["candidates"]]
    assert "15af56f2f4295e9d38" in candidates
    assert "31337" in candidates
