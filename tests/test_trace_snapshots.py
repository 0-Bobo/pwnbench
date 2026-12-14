"""tests/test_trace_snapshots.py: the fail_under=100 gate for the trace schema module.

Sections: normalizer matrix → dangling scenarios (uaf_service-shaped) → coalescer
caps/ordering → source parity → telemetry row → env overrides. All events are plain
dict literals; the coalescer is driven by an injected fake clock (sleep-free).
"""

from __future__ import annotations

import importlib

import pytest

from triage_web.autopwn import trace_snapshots as ts

# ---------------------------------------------------------------------------
# Normalizer matrix
# ---------------------------------------------------------------------------


def _full_raw_stop() -> dict:
    return {
        "ts": 12.34,
        "event": "stop",
        "pid": 4242,
        "regs": {"rax": 0x7F0000000000, "rsp": "0x7FFFF000", "rip": "deadbeef"},
        "sp": 0x7FFFF000,
        "stack_frames": [
            {
                "lo": 0x7F0000000000,
                "hi": "0x7F0000010000",
                "name": "main",
                "vars": [
                    {"name": "b", "addr": 0x7FFFF000, "size": 64},
                    {"name": None, "addr": None, "size": True},
                    "junk-vars-entry",
                ],
            }
        ],
        "heap": [{"lo": 0x1000, "hi": 0x1040, "state": "live", "tag": "malloc:64"}],
        "regions": [{"lo": 0x7F0000000000, "hi": 0x7F0000100000, "path": "/usr/lib/x86_64-linux-gnu/libc.so.6"}],
        "stack_mem_hex": "aa" * 300,
        "highlight": {"dangling": ["0xFF00"]},
        "evil": "must-be-dropped",
        "seq": "caller-owns-seq",
    }


def test_normalize_round_trips_a_fully_populated_event_with_hex_string_addresses():
    out = ts.normalize(_full_raw_stop(), source="gdb", seq=7)
    assert out is not None
    assert out["schema"] == "triage-trace/1"
    assert out["seq"] == 7
    assert out["source"] == "gdb"
    assert out["event"] == "stop"
    assert out["ts"] == 12.34
    assert out["pid"] == 4242
    # JS-precision rule: every address survives as a lowercase hex STRING, including
    # values beyond 2^53 fed as ints.
    assert out["regs"]["rax"] == "0x7f0000000000"
    assert out["regs"]["rsp"] == "0x7ffff000"
    assert out["regs"]["rip"] == "0xdeadbeef"
    assert out["sp"] == "0x7ffff000"
    assert out["stack_frames"][0]["lo"] == "0x7f0000000000"
    assert out["stack_frames"][0]["hi"] == "0x7f0000010000"
    assert out["stack_frames"][0]["name"] == "main"
    assert out["stack_frames"][0]["vars"][0] == {"name": "b", "addr": "0x7ffff000", "size": 64}
    # non-str name / absent addr / bool size are tolerated without raising
    assert out["stack_frames"][0]["vars"][1] == {"name": None}
    # the non-dict vars entry was skipped
    assert len(out["stack_frames"][0]["vars"]) == 2
    assert out["heap"] == [{"lo": "0x1000", "hi": "0x1040", "state": "live", "tag": "malloc:64"}]
    assert out["regions"] == [
        {"lo": "0x7f0000000000", "hi": "0x7f0000100000", "path": "/usr/lib/x86_64-linux-gnu/libc.so.6"}
    ]
    # additive stack_mem_hex is capped at STACK_MEM_BYTES (256 B = 512 hex chars)
    assert out["stack_mem_hex"] == "aa" * 256
    assert out["highlight"] == {"dangling": ["0xff00"]}
    # unknown fields are dropped (forward-compat); caller-provided seq is not read
    assert "evil" not in out


def test_normalize_defaults_the_full_key_set_for_a_minimal_row():
    out = ts.normalize({"event": "exit"}, source="gdb", seq=0)
    assert out is not None
    assert set(out) == {
        "schema",
        "seq",
        "source",
        "event",
        "ts",
        "pid",
        "sp",
        "regs",
        "stack_frames",
        "heap",
        "regions",
        "stack_mem_hex",
        "highlight",
    }
    assert out["ts"] == 0.0
    assert out["pid"] is None
    assert out["sp"] is None
    assert out["regs"] == {}
    assert out["stack_frames"] == []
    assert out["heap"] == []
    assert out["regions"] == []
    assert out["stack_mem_hex"] is None
    assert out["highlight"] == {"dangling": []}


def test_normalize_rejects_malformed_rows_with_none_never_raising():
    assert ts.normalize(None, source="gdb", seq=0) is None
    assert ts.normalize("junk", source="gdb", seq=0) is None
    assert ts.normalize(12345, source="gdb", seq=0) is None
    assert ts.normalize([], source="gdb", seq=0) is None
    # unknown event (not in EVENTS)
    assert ts.normalize({"event": "heap"}, source="gdb", seq=0) is None
    assert ts.normalize({}, source="gdb", seq=0) is None
    assert ts.normalize({"event": None}, source="gdb", seq=0) is None
    # source outside SOURCES
    assert ts.normalize({"event": "stop"}, source="windbg", seq=0) is None
    # garbage address values: present but unparseable
    assert ts.normalize({"event": "stop", "regs": {"rax": "not-an-addr"}}, source="gdb", seq=0) is None
    assert ts.normalize({"event": "stop", "sp": -1}, source="gdb", seq=0) is None
    assert ts.normalize({"event": "stop", "regs": {"rax": 1.5}}, source="gdb", seq=0) is None
    assert ts.normalize({"event": "stop", "sp": True}, source="gdb", seq=0) is None
    assert ts.normalize({"event": "stop", "regs": {"rax": "0x"}}, source="gdb", seq=0) is None
    # garbage inside nested structures rejects the row too
    assert ts.normalize({"event": "stop", "stack_frames": [{"lo": "zzz"}]}, source="gdb", seq=0) is None
    assert ts.normalize({"event": "stop", "stack_frames": [{"vars": [{"addr": "nope"}]}]}, source="gdb", seq=0) is None
    assert ts.normalize({"event": "stop", "heap": ["junk"]}, source="gdb", seq=0) is None
    assert ts.normalize({"event": "stop", "heap": [{"lo": "junk", "hi": 5}]}, source="gdb", seq=0) is None
    assert ts.normalize({"event": "stop", "regions": [42]}, source="gdb", seq=0) is None
    assert ts.normalize({"event": "stop", "regions": [{"lo": "0x1", "hi": None}]}, source="gdb", seq=0) is None
    assert ts.normalize({"event": "stop", "highlight": {"dangling": ["oops"]}}, source="gdb", seq=0) is None


def test_normalize_tolerates_structural_junk_without_raising():
    out = ts.normalize(
        {
            "event": "stop",
            "regs": "junk",
            "stack_frames": "junk",
            "heap": "junk",
            "regions": "junk",
            "stack_mem_hex": 42,
            "highlight": "junk",
            "sp": None,
        },
        source="unicorn",
        seq=3,
    )
    assert out is not None
    assert out["source"] == "unicorn"
    assert out["regs"] == {}
    assert out["stack_frames"] == []
    assert out["heap"] == []
    assert out["regions"] == []
    assert out["stack_mem_hex"] is None
    assert out["highlight"] == {"dangling": []}
    # empty highlight dict (no dangling key) is fine
    out2 = ts.normalize({"event": "stop", "highlight": {}}, source="gdb", seq=0)
    assert out2 is not None
    assert out2["highlight"] == {"dangling": []}
    # highlight.dangling of a non-list type is ignored
    out3 = ts.normalize({"event": "stop", "highlight": {"dangling": 7}}, source="gdb", seq=0)
    assert out3 is not None
    assert out3["highlight"] == {"dangling": []}
    # a non-numeric pid is omitted, not rejected; region/heap lo/hi stay REQUIRED
    # (the tracker and driver always emit them), absent bounds reject the row
    out4 = ts.normalize(
        {"event": "stop", "pid": "4242", "heap": [{"lo": 5, "hi": 9, "state": "bogus", "tag": 7}]},
        source="gdb",
        seq=0,
    )
    assert out4 is not None
    assert out4["pid"] is None
    assert out4["regions"] == []
    assert out4["heap"] == [{"lo": "0x5", "hi": "0x9", "state": "live", "tag": ""}]
    # non-dict stack_frames entries are skipped, not fatal
    out5 = ts.normalize({"event": "stop", "stack_frames": [42, None]}, source="gdb", seq=0)
    assert out5 is not None
    assert out5["stack_frames"] == []


# ---------------------------------------------------------------------------
# Dangling scenarios (uaf_service-shaped): see samples/src/uaf_service.c:59-87:
# WATCH mallocs rec_t (RSIZE=40) stored in watchers[]; thread exit frees mine while
# watchers[] still holds it and the BID path calls r->cb through it.
# ---------------------------------------------------------------------------


def test_uaf_service_shaped_freed_then_referenced_from_all_three_surfaces():
    tracker = ts.DanglingTracker()
    tracker.on_alloc(0x1000, 0x1028, "malloc:40")
    assert tracker.on_free(0x1000) is True
    # the freed-then-referenced chunk is flagged from registers, stack words AND data words
    assert tracker.scan({"rax": 0x1000}, [0x1000], [0x1000]) == ["0x1000"]
    # the range is retained in the table, flipped to freed
    assert tracker.heap() == [{"lo": "0x1000", "hi": "0x1028", "state": "freed", "tag": "malloc:40"}]


def test_free_of_a_never_allocated_address_is_a_no_op():
    tracker = ts.DanglingTracker()
    assert tracker.on_free(0x5000) is False
    assert tracker.scan({"rax": 0x5000}, [0x5000], [0x5000]) == []
    assert tracker.heap() == []


def test_alloc_with_no_free_and_a_stop_carrying_the_pointer_is_clean():
    # memflag shape: malloc(64) never freed: live memory is never dangling
    tracker = ts.DanglingTracker()
    tracker.on_alloc(0x2000, 0x2040, "malloc:64")
    assert tracker.scan({"rax": 0x2000}, [0x2000], []) == []
    assert tracker.heap() == [{"lo": "0x2000", "hi": "0x2040", "state": "live", "tag": "malloc:64"}]


def test_values_outside_any_heap_range_are_never_flagged():
    tracker = ts.DanglingTracker()
    tracker.on_alloc(0x1000, 0x1028, "malloc:40")
    tracker.on_free(0x1000)
    assert tracker.scan({}, [0x7FFFF000, 0x1000 - 1, 0x1028 + 1], []) == []


def test_realloc_of_the_exact_freed_range_flips_it_live_and_unflags_it():
    tracker = ts.DanglingTracker()
    tracker.on_alloc(0x1000, 0x1028, "malloc:40")
    tracker.on_free(0x1000)
    assert tracker.scan({"rax": 0x1000}, [], []) == ["0x1000"]
    tracker.on_alloc(0x1000, 0x1028, "malloc:40")
    assert tracker.scan({"rax": 0x1000}, [], []) == []
    assert len(tracker.heap()) == 1
    assert tracker.heap()[0]["state"] == "live"


def test_repeated_on_free_of_the_same_range_is_idempotent():
    tracker = ts.DanglingTracker()
    tracker.on_alloc(0x1000, 0x1028, "malloc:40")
    assert tracker.on_free(0x1000) is True
    assert tracker.on_free(0x1000) is False
    assert tracker.on_free(0x1004) is False
    assert len(tracker.heap()) == 1
    assert tracker.heap()[0]["state"] == "freed"


def test_scan_dedupes_and_ignores_non_int_values():
    tracker = ts.DanglingTracker()
    tracker.on_alloc(0x1000, 0x1028, "malloc:40")
    tracker.on_free(0x1000)
    got = tracker.scan({"rax": 0x1000}, ["junk", True, None, 0x1000], [0x1000])
    assert got == ["0x1000"]
    # two freed ranges → two entries in first-seen order
    tracker.on_alloc(0x2000, 0x2020, "malloc:32")
    tracker.on_free(0x2000)
    got2 = tracker.scan({}, [0x2000, 0x1000], [])
    assert got2 == ["0x2000", "0x1000"]


def test_heap_table_is_sorted_by_lo():
    tracker = ts.DanglingTracker()
    tracker.on_alloc(0x3000, 0x3010, "malloc:16")
    tracker.on_alloc(0x1000, 0x1040, "malloc:64")
    rows = tracker.heap()
    assert [row["lo"] for row in rows] == ["0x1000", "0x3000"]


# ---------------------------------------------------------------------------
# Coalescer caps / ordering
# ---------------------------------------------------------------------------


def _fake_clock(start: float = 0.0):
    state = {"t": start}

    def clock() -> float:
        return state["t"]

    def advance(dt: float) -> None:
        state["t"] += dt

    return clock, advance


def _stop(i: int) -> dict:
    return {"event": "stop", "ts": float(i)}


def test_1000_consecutive_stops_coalesce_to_the_latest_with_the_skipped_counter():
    clock, _advance = _fake_clock()
    c = ts.Coalescer(rate_cap=20, clock=clock)
    out: list[dict] = []
    for i in range(1000):
        out.extend(c.feed(_stop(i)))
    assert c.forwarded == 20  # one 1-second window at the 20/s rate cap
    assert c.skipped == 1000 - c.forwarded
    assert c.capped is False
    # the latest forwarded stop carries the skipped counter
    assert out[-1]["skipped"] == 980
    assert all(e["event"] == "stop" for e in out)


def test_interleaved_alloc_free_exit_events_are_never_dropped_or_reordered():
    clock, _advance = _fake_clock()
    c = ts.Coalescer(rate_cap=3, clock=clock)
    fed: list[dict] = []
    for i in range(10):
        fed.append(_stop(i))
    fed.append({"event": "alloc", "ts": 0.0})
    for i in range(10, 40):
        fed.append(_stop(i))
    fed.append({"event": "free", "ts": 0.0})
    fed.append({"event": "exit", "ts": 0.0})
    out: list[dict] = []
    for ev in fed:
        out.extend(c.feed(ev))
    kinds = [e["event"] for e in out]
    # the order-bearing events all survive in fed order
    assert [k for k in kinds if k != "stop"] == ["alloc", "free", "exit"]
    assert c.forwarded == len(out)
    # some stops were dropped but the totals stay consistent
    assert c.skipped == len(fed) - len(out)


def test_coalescer_caps_at_max_snapshots_exactly_at_the_boundary():
    clock, _advance = _fake_clock()
    c = ts.Coalescer(max_snapshots=5, rate_cap=10**9, clock=clock)
    for i in range(5):
        assert c.feed(_stop(i)) != []
    assert c.forwarded == 5
    assert c.capped is False  # the 5000th... here 5th snapshot forwards
    assert c.feed(_stop(99)) == []  # the 5001st... 6th sets the cap
    assert c.capped is True
    assert c.feed({"event": "alloc"}) == []  # already capped: everything drops
    assert c.capped is True


def test_coalescer_window_prunes_after_one_second():
    clock, advance = _fake_clock()
    c = ts.Coalescer(rate_cap=2, clock=clock)
    assert c.feed(_stop(0)) != []
    assert c.feed(_stop(1)) != []
    assert c.feed(_stop(2)) == []  # window full at t=0
    advance(2.0)
    assert c.feed(_stop(3)) != []  # window pruned, forwards again


def test_rate_drop_before_any_forwarded_stop_does_not_crash():
    clock, _advance = _fake_clock()
    c = ts.Coalescer(rate_cap=0, clock=clock)
    assert c.feed(_stop(0)) == []
    assert c.skipped == 1
    assert c.capped is False


def test_coalescer_defaults_follow_the_module_consts():
    monkeypatch_defaults = pytest.MonkeyPatch()
    monkeypatch_defaults.setattr(ts, "MAX_SNAPSHOTS", 3)
    monkeypatch_defaults.setattr(ts, "SNAPSHOT_RATE_CAP", 4)
    try:
        c = ts.Coalescer()
        assert c.max_snapshots == 3
        assert c.rate_cap == 4
    finally:
        monkeypatch_defaults.undo()


# ---------------------------------------------------------------------------
# Source parity (D-01): both builders normalize to the identical key set / types
# ---------------------------------------------------------------------------


def test_gdb_and_unicorn_builders_normalize_to_identical_key_sets_and_types():
    gdb_raw = ts.build_gdb_snapshot(
        ts=1.0,
        pid=None,
        regs={"rax": 0x7F0000000000},
        sp=0x7FFFF000,
        stack_frames=[
            {
                "lo": 0x7F0000000000,
                "hi": 0x7F0000100000,
                "name": "main",
                "vars": [{"name": "b", "addr": 0x7FFFF000, "size": 64}],
            }
        ],
        heap_rows=[{"lo": "0x1000", "hi": "0x1040", "state": "live", "tag": "malloc:64"}],
        regions=[{"lo": 0x7F0000000000, "hi": 0x7F0000100000, "path": "/usr/lib/x86_64-linux-gnu/libc.so.6"}],
        stack_mem_hex=None,
        dangling=["0x1000"],
    )
    uc_raw = ts.build_unicorn_snapshot(
        ts=1.0,
        regs={"rax": 0x7F0000000000},
        sp=0x7FFFF000,
        stack_top=0x7F000000,
        entry_name="main",
        heap_rows=[{"lo": "0x1000", "hi": "0x1040", "state": "live", "tag": "malloc:64"}],
        regions=[{"lo": 0x11000000, "hi": 0x11400000, "path": "[heap]"}],
        dangling=["0x1000"],
    )
    g = ts.normalize(gdb_raw, source="gdb", seq=0)
    u = ts.normalize(uc_raw, source="unicorn", seq=0)
    assert g is not None and u is not None
    assert set(g) == set(u)
    for key in g:
        assert type(g[key]) is type(u[key]), key
    # both normalize unchanged-in-kind: schema stamped, addresses hex strings
    assert g["schema"] == u["schema"] == "triage-trace/1"
    assert all(isinstance(v, str) and v.startswith("0x") for v in g["regs"].values())
    assert all(isinstance(v, str) and v.startswith("0x") for v in u["regs"].values())
    assert u["stack_frames"] == [{"lo": "0x7f000000", "hi": "0x7ffff000", "name": "main", "vars": []}]
    # the unicorn frame extent is [stack_top, sp] per the R1 honesty table (no DWARF → vars: [])
    assert u["stack_frames"][0]["vars"] == []
    assert g["stack_mem_hex"] is None and u["stack_mem_hex"] is None


def test_builders_default_optional_fields_and_reject_nothing_on_normalize():
    raw = ts.build_gdb_snapshot(
        ts=2.5,
        pid=None,
        regs={},
        sp=None,
        stack_frames=[{"name": "exit_frame"}],
        heap_rows=[],
        regions=[],
        dangling=[],
    )
    out = ts.normalize(raw, source="gdb", seq=1)
    assert out is not None
    assert out["stack_mem_hex"] is None
    assert out["pid"] is None
    assert out["sp"] is None
    assert out["stack_frames"] == [{"name": "exit_frame", "vars": []}]


# ---------------------------------------------------------------------------
# Telemetry row
# ---------------------------------------------------------------------------


def test_telemetry_row_exact_key_set_with_trace_context():
    row = ts.telemetry_row(
        path="/x/memflag", source="gdb", success=True, event_count=9, seconds=0.14, snapshot_bytes=1234
    )
    assert set(row) == {"ts", "path", "context", "success", "event_count", "source", "seconds", "snapshot_bytes"}
    assert row["context"] == "trace"
    assert row["path"] == "/x/memflag"
    assert row["source"] == "gdb"
    assert row["success"] is True
    assert row["event_count"] == 9
    assert row["seconds"] == 0.14
    assert row["snapshot_bytes"] == 1234
    assert isinstance(row["ts"], float)


# ---------------------------------------------------------------------------
# Env overrides
# ---------------------------------------------------------------------------


def test_env_overrides_rebind_the_cap_consts_at_import(monkeypatch):
    monkeypatch.setenv("TRIAGE_TRACE_PUMP_N", "777")
    monkeypatch.setenv("TRIAGE_TRACE_RATE_CAP", "5")
    monkeypatch.setenv("TRIAGE_TRACE_MAX_SNAPSHOTS", "55")
    monkeypatch.setenv("TRIAGE_TRACE_STACK_MEM", "128")
    monkeypatch.setenv("TRIAGE_TRACE_STACK_WORDS", "8")
    monkeypatch.setenv("TRIAGE_TRACE_DATA_SCAN", "1024")
    monkeypatch.setenv("TRIAGE_TRACE_MAX_SECONDS", "33.5")
    importlib.reload(ts)
    try:
        assert ts.PUMP_N_DEFAULT == 777
        assert ts.SNAPSHOT_RATE_CAP == 5
        assert ts.MAX_SNAPSHOTS == 55
        assert ts.STACK_MEM_BYTES == 128
        assert ts.STACK_SCAN_WORDS == 8
        assert ts.DATA_SCAN_BYTES == 1024
        assert ts.TRACE_MAX_SECONDS == 33.5
    finally:
        monkeypatch.delenv("TRIAGE_TRACE_PUMP_N")
        monkeypatch.delenv("TRIAGE_TRACE_RATE_CAP")
        monkeypatch.delenv("TRIAGE_TRACE_MAX_SNAPSHOTS")
        monkeypatch.delenv("TRIAGE_TRACE_STACK_MEM")
        monkeypatch.delenv("TRIAGE_TRACE_STACK_WORDS")
        monkeypatch.delenv("TRIAGE_TRACE_DATA_SCAN")
        monkeypatch.delenv("TRIAGE_TRACE_MAX_SECONDS")
        importlib.reload(ts)
    assert ts.PUMP_N_DEFAULT == 1200
    assert ts.TRACE_MAX_SECONDS == 120.0


def _rbp_window_hex(qword=None, dword=None):
    buf = bytearray(72)
    if qword is not None:
        buf[56:64] = qword.to_bytes(8, "little")
    if dword is not None:
        buf[60:64] = dword.to_bytes(4, "little")
    return buf.hex()


def _flag_mem_hex(text):
    return text.encode("utf-8").hex()


def test_decode_concat_of_first_three_registers():
    snap = {"regs": {"rax": 0x15AF56, "rbx": 0xF2F429, "rcx": 0x5E9D38}}
    candidates = ts.decode_flag_candidates(snap)
    assert candidates[0] == "15af56f2f4295e9d38"
    assert candidates[-1] == "000000000015af560000000000f2f42900000000005e9d38"


def test_decode_accepts_register_values_as_hex_strings():
    snap = {"regs": {"rax": "0x15af56", "rbx": "0xf2f429", "rcx": "0x5e9d38"}}
    assert ts.decode_flag_candidates(snap)[0] == "15af56f2f4295e9d38"


def test_decode_signed_decimal_of_rax():
    assert ts.decode_flag_candidates({"regs": {"rax": 0xFA3B194730D04F94}}) == ["-415710747049308268"]


def test_decode_signed_decimal_accepts_negative_python_ints():
    assert ts.decode_flag_candidates({"regs": {"rax": -415710747049308268}}) == ["-415710747049308268"]


def test_decode_float_at_negative_rbp_offset():
    snap = {"rbp": 0x7FFFFFFFE3D0, "rbp_mem_hex": _rbp_window_hex(dword=0x46F4D244)}
    assert ts.decode_flag_candidates(snap) == ["31337", "31337.1328125", "46f4d24400000000"]


def test_decode_rbp8_slot_hex_strips_excess_leading_zeros():
    snap = {"rbp": 0x7FFFFFFFE3D0, "rbp_mem_hex": _rbp_window_hex(qword=0x0000002823A0C041)}
    assert ts.decode_flag_candidates(snap) == ["2823a0c041"]


def test_decode_rbp8_slot_keeps_full_value_when_no_leading_zeros():
    snap = {"rbp": 0x7FFFFFFFE3D0, "rbp_mem_hex": _rbp_window_hex(qword=0xDEADBEEFDEADBEEF)}
    assert ts.decode_flag_candidates(snap) == ["deadbeefdeadbeef"]


def test_decode_raw_flag_string_in_memory_ranks_first():
    snap = {
        "regs": {"rax": 0x15AF56, "rbx": 0xF2F429, "rcx": 0x5E9D38},
        "stack_mem_hex": _flag_mem_hex("flag{synthetic_1234}"),
    }
    candidates = ts.decode_flag_candidates(snap)
    assert candidates[0] == "flag{synthetic_1234}"
    assert "15af56f2f4295e9d38" in candidates


def test_decode_reads_flag_strings_from_packed_word_surfaces():
    blob = b"flag{from_words_99}"
    words = [int.from_bytes(blob[i : i + 8].ljust(8, b"\x00"), "little") for i in range(0, len(blob), 8)]
    assert ts.decode_flag_candidates({"stack_words": words, "data_words": []}) == ["flag{from_words_99}"]


def test_decode_merges_multiple_snapshots_latest_regs_win_and_flags_dedup():
    first = {"regs": {"rax": 0x1}, "stack_mem_hex": _flag_mem_hex("flag{synthetic_1234}")}
    second = {
        "regs": {"rax": 0x2, "rbx": 0x3, "rcx": 0x4},
        "stack_mem_hex": _flag_mem_hex("flag{synthetic_1234}"),
    }
    candidates = ts.decode_flag_candidates(first, second)
    assert candidates[0] == "flag{synthetic_1234}"
    assert candidates.count("flag{synthetic_1234}") == 1
    assert candidates[1] == "234"


def test_decode_accepts_a_list_of_snapshots():
    assert ts.decode_flag_candidates([{"regs": {"rax": 7}}]) == ["7"]


def test_decode_skips_missing_and_junk_registers():
    assert ts.decode_flag_candidates({}) == []
    assert ts.decode_flag_candidates({"regs": {"rax": "not-a-number"}}) == []
    assert ts.decode_flag_candidates({"regs": {"rax": 4096}}) == ["4096"]
    assert ts.decode_flag_candidates(None) == []
    assert ts.decode_flag_candidates("junk", 42, {"regs": {}}) == []


def test_decode_ignores_boolean_register_values():
    assert ts.decode_flag_candidates({"regs": {"rax": True, "rbx": 1, "rcx": 1}}) == []


def test_decode_skips_malformed_or_short_rbp_surfaces():
    assert ts.decode_flag_candidates({"rbp": 0x7FFFFFFFE3D0, "rbp_mem_hex": "zz-not-hex"}) == []
    assert ts.decode_flag_candidates({"rbp": None, "rbp_mem_hex": _rbp_window_hex(qword=1)}) == []
    assert ts.decode_flag_candidates({"rbp": 0x7FFFFFFFE3D0, "rbp_mem_hex": "00" * 4}) == []


def test_decode_skips_non_finite_floats():
    snap = {"rbp": 0x7FFFFFFFE3D0, "rbp_mem_hex": _rbp_window_hex(dword=0x7FC00000)}
    assert ts.decode_flag_candidates(snap) == ["7fc0000000000000"]


def test_decode_accepts_normalized_event_dicts():
    event = {
        "schema": "triage-trace/1",
        "seq": 3,
        "event": "stop",
        "regs": {"rax": "0x15af56", "rbx": "0xf2f429", "rcx": "0x5e9d38"},
        "sp": "0x7fffffffe3d8",
    }
    assert ts.decode_flag_candidates(event)[0] == "15af56f2f4295e9d38"


def test_decode_full_rank_order_is_stable():
    snap = {
        "regs": {"rax": 0x15AF56, "rbx": 0xF2F429, "rcx": 0x5E9D38},
        "rbp": 0x7FFFFFFFE3D0,
        "rbp_mem_hex": _rbp_window_hex(qword=0x46F4D24400000000),
    }
    assert ts.decode_flag_candidates(snap) == [
        "15af56f2f4295e9d38",
        "1421142",
        "31337",
        "31337.1328125",
        "46f4d24400000000",
        "000000000015af560000000000f2f42900000000005e9d38",
    ]


def test_decode_is_deterministic():
    snap = {
        "regs": {"rax": 0x15AF56, "rbx": 0xF2F429, "rcx": 0x5E9D38},
        "stack_mem_hex": _flag_mem_hex("flag{synthetic_1234}"),
    }
    assert ts.decode_flag_candidates(snap) == ts.decode_flag_candidates(snap)
