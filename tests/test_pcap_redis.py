from __future__ import annotations

import base64
import os
import random

import pytest
from _pcap_helpers import _client_hello, eth_frame, ipv4_packet, make_pcap, tcp_segment
from fastapi.testclient import TestClient

from triage_web import pcap, pcap_redis, server

FLAG = "flag{fr4gm3nt3dk3ys_3v3rywh3r3}"


def cmd(*parts: bytes | str) -> bytes:
    out = b"*%d\r\n" % len(parts)
    for part in parts:
        raw = part.encode() if isinstance(part, str) else part
        out += b"$%d\r\n%s\r\n" % (len(raw), raw)
    return out


OK = b"+OK\r\n"
ERR = b"-ERR syntax error\r\n"


def session(
    steps: list[tuple[float, bytes, bytes]],
    sport: int = 40000,
    dport: int = 6379,
    client: str = "10.0.0.1",
    server_ip: str = "10.0.0.2",
) -> list[tuple[float, bytes]]:
    frames: list[tuple[float, bytes]] = []
    c_seq = s_seq = 1
    for ts, request, reply in steps:
        frames.append(
            (
                ts,
                eth_frame(0x0800, ipv4_packet(6, tcp_segment(sport, dport, c_seq, request), src=client, dst=server_ip)),
            )
        )
        c_seq += len(request)
        if reply:
            frames.append(
                (
                    ts + 0.0001,
                    eth_frame(
                        0x0800, ipv4_packet(6, tcp_segment(dport, sport, s_seq, reply), src=server_ip, dst=client)
                    ),
                )
            )
            s_seq += len(reply)
    return frames


def capture_of(*sessions: list[tuple[float, bytes]]) -> tuple[pcap.Capture, list[dict]]:
    frames = sorted((f for s in sessions for f in s), key=lambda item: item[0])
    packets = [(int(ts), int((ts % 1) * 1_000_000), frame) for ts, frame in frames]
    capture = pcap.read_capture(make_pcap(packets))
    return capture, pcap.build_streams(capture)


def run(*sessions: list[tuple[float, bytes]], pattern: str | None = None) -> tuple[list[dict], pcap.Capture]:
    capture, streams = capture_of(*sessions)
    findings, _objects = pcap.run_strategies(capture, streams, pattern)
    return findings, capture


def char_steps(text: str, order: list[int] | None = None, start: float = 1.0) -> list[tuple[float, bytes, bytes]]:
    indices = order if order is not None else list(range(len(text)))
    return [(start + i * 0.01, cmd("SET", f"char_{n}", text[n]), OK) for i, n in enumerate(indices)]


def redis_rows(findings: list[dict]) -> list[dict]:
    return [f for f in findings if f["strategy"] in ("redis_fragments", "redis_state")]


def test_parse_array_of_bulk_strings_is_one_command() -> None:
    items, status = pcap_redis.parse_resp(cmd("SET", "k", "v"))
    assert status == "complete"
    assert items == [(0, ("array", [("bulk", b"SET"), ("bulk", b"k"), ("bulk", b"v")]))]


def test_parse_scalar_types() -> None:
    data = b"+OK\r\n-ERR boom\r\n:42\r\n$3\r\nabc\r\n$-1\r\n"
    items, status = pcap_redis.parse_resp(data)
    assert status == "complete"
    assert [value for _off, value in items] == [
        ("simple", b"OK"),
        ("error", b"ERR boom"),
        ("int", 42),
        ("bulk", b"abc"),
        ("bulk", None),
    ]
    assert [off for off, _value in items] == [0, 5, 16, 21, 30]


def test_parse_nested_array_and_null_array() -> None:
    items, status = pcap_redis.parse_resp(b"*2\r\n*1\r\n:1\r\n$1\r\nx\r\n*-1\r\n")
    assert status == "complete"
    assert items[0][1] == ("array", [("array", [("int", 1)]), ("bulk", b"x")])
    assert items[1][1] == ("array", None)


def test_parse_inline_command() -> None:
    items, status = pcap_redis.parse_resp(b"SET foo bar\r\nGET foo\n")
    assert status == "complete"
    assert [value for _off, value in items] == [("inline", [b"SET", b"foo", b"bar"]), ("inline", [b"GET", b"foo"])]


def test_parse_pipelined_commands_with_partial_tail() -> None:
    data = cmd("SET", "a", "1") + cmd("SET", "b", "2") + cmd("SET", "c", "3")[:-7]
    items, status = pcap_redis.parse_resp(data)
    assert status == "partial"
    assert len(items) == 2


@pytest.mark.parametrize(
    "data",
    [
        b"$abc\r\nxx\r\n",
        b"$3\r\nabcde\r\n",
        b"*x\r\n",
        b":12a\r\n",
        b"$-2\r\n",
        b"*2\r\n$1\r\na\r\nQ\r\n",
    ],
)
def test_parse_malformed_fails_closed(data: bytes) -> None:
    _items, status = pcap_redis.parse_resp(data)
    assert status == "malformed"


def test_parse_keeps_items_before_malformed_input() -> None:
    items, status = pcap_redis.parse_resp(cmd("SET", "a", "1") + b"$zz\r\n")
    assert status == "malformed"
    assert len(items) == 1


def test_parse_depth_cap_fails_closed() -> None:
    data = b"*1\r\n" * 64 + b":1\r\n"
    items, status = pcap_redis.parse_resp(data)
    assert status == "malformed" and items == []


def test_parse_element_cap_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_redis, "MAX_ELEMENTS", 8)
    items, status = pcap_redis.parse_resp(b"*9\r\n" + b":1\r\n" * 9)
    assert status == "malformed" and items == []


def test_parse_bulk_size_cap_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_redis, "MAX_BULK_BYTES", 16)
    items, status = pcap_redis.parse_resp(b"$17\r\n" + b"A" * 17 + b"\r\n")
    assert status == "malformed" and items == []


def test_parse_item_cap_stops(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_redis, "MAX_ITEMS", 3)
    items, status = pcap_redis.parse_resp(b":1\r\n" * 10)
    assert len(items) == 3 and status == "malformed"


def test_parse_random_bytes_never_raise() -> None:
    rng = random.Random(7)
    alphabet = b"*$+-:\r\n0123456789abc "
    for _ in range(400):
        blob = bytes(rng.choice(alphabet) for _ in range(rng.randint(0, 60)))
        _items, status = pcap_redis.parse_resp(blob)
        assert status in ("complete", "partial", "malformed")


def test_suffix_ordered_fragments_assemble_the_flag() -> None:
    order = list(range(len(FLAG)))
    random.Random(3).shuffle(order)
    findings, _capture = run(session(char_steps(FLAG, order)))
    rows = [f for f in findings if f["strategy"] == "redis_fragments"]
    assert [r["value"] for r in rows] == [FLAG]
    assert rows[0]["location"]["stream"] == 0
    assert "char_" in rows[0]["detail"]
    assert not [f for f in findings if f["strategy"] == "redis_state"]


def test_plain_arrival_order_fragments() -> None:
    steps = [
        (1.0 + i * 0.01, cmd("SET", f"k{n}", part), OK) for i, (n, part) in enumerate(enumerate(["fla", "g{ab", "c}"]))
    ]
    findings, _capture = run(session(steps))
    assert [f["value"] for f in findings if f["strategy"] == "redis_fragments"] == ["flag{abc}"]


def test_reversed_suffix_order_fragments() -> None:
    parts = list("}cba{galf")
    steps = [(1.0 + i * 0.01, cmd("SET", f"p{i}", ch), OK) for i, ch in enumerate(parts)]
    findings, _capture = run(session(steps))
    assert "flag{abc}" in [f["value"] for f in findings if f["strategy"] == "redis_fragments"]


def test_overwritten_key_uses_the_final_value() -> None:
    text = "flag{abc}"
    steps = char_steps(text)
    steps.insert(3, (1.015, cmd("SET", "char_3", "X"), OK))
    findings, _capture = run(session(steps))
    assert "flag{abc}" in [f["value"] for f in findings if f["strategy"] == "redis_fragments"]
    steps2 = char_steps(text)
    steps2.append((9.0, cmd("SET", "char_3", "Z"), OK))
    findings2, _capture = run(session(steps2))
    assert "flag{abc}" not in [f["value"] for f in findings2 if f["strategy"] == "redis_fragments"]
    assert "flaZ{abc}" not in [f["value"] for f in findings2 if f["strategy"] == "redis_fragments"]


def test_rejected_write_is_ignored() -> None:
    text = "flag{abc}"
    steps = char_steps(text)
    steps.append((9.0, cmd("SET", "char_4", "Q"), b"-ERR OOM command not allowed\r\n"))
    findings, _capture = run(session(steps))
    assert "flag{abc}" in [f["value"] for f in findings if f["strategy"] == "redis_fragments"]


def test_error_reply_hides_a_fragment_so_no_flag() -> None:
    steps = char_steps("flag{abc}")
    steps[2] = (steps[2][0], steps[2][1], ERR)
    findings, _capture = run(session(steps))
    assert not [f for f in findings if f["strategy"] == "redis_fragments"]
    assert [f for f in findings if f["strategy"] == "redis_state"]


def test_multi_connection_streams_merge_by_time() -> None:
    text = "flag{abc}"
    first = [(1.0 + n * 0.02, cmd("SET", f"char_{n}", text[n]), OK) for n in range(0, len(text), 2)]
    second = [(1.01 + n * 0.02, cmd("SET", f"char_{n}", text[n]), OK) for n in range(1, len(text), 2)]
    findings, _capture = run(session(first, sport=40001), session(second, sport=40002))
    rows = [f for f in findings if f["strategy"] == "redis_fragments"]
    assert [r["value"] for r in rows] == [text]


def test_multi_connection_later_connection_overwrites() -> None:
    a = [(1.0, cmd("SET", "k", "old"), OK)]
    b = [(2.0, cmd("SET", "k", "new"), OK)]
    _findings, capture = run(session(a, sport=40001), session(b, sport=40002))
    keyspace = capture.stats["_redis"][0]["keyspace"]
    assert keyspace == [{"key": "k", "type": "string", "value": "new"}]


def test_append_and_setrange_writes() -> None:
    steps = [
        (1.0, cmd("SET", "m", "flag{"), OK),
        (1.1, cmd("APPEND", "m", "abc"), b":8\r\n"),
        (1.2, cmd("APPEND", "m", "}"), b":9\r\n"),
        (1.3, cmd("SETRANGE", "n", "2", "ZZ"), b":4\r\n"),
        (1.4, cmd("SETRANGE", "m", "5", "xyz"), b":9\r\n"),
    ]
    findings, capture = run(session(steps))
    keyspace = {row["key"]: row["value"] for row in capture.stats["_redis"][0]["keyspace"]}
    assert keyspace["m"] == "flag{xyz}"
    assert keyspace["n"] == "\\x00\\x00ZZ"
    assert "flag{xyz}" in [f["value"] for f in findings if f["strategy"] == "redis_fragments"]


def test_list_hash_set_writes_assemble() -> None:
    steps = [
        (1.0, cmd("RPUSH", "L", "fl", "ag"), b":2\r\n"),
        (1.1, cmd("RPUSH", "L", "{a", "bc}"), b":4\r\n"),
        (2.0, cmd("LPUSH", "R", "}", "c", "b"), b":3\r\n"),
        (2.1, cmd("HSET", "H", "f1", "fla", "f2", "g{x"), b":2\r\n"),
        (2.2, cmd("HSET", "H", "f3", "yz}"), b":1\r\n"),
        (3.0, cmd("SADD", "S", "one", "two", "one"), b":2\r\n"),
    ]
    findings, capture = run(session(steps))
    values = [f["value"] for f in findings if f["strategy"] == "redis_fragments"]
    assert "flag{abc}" in values
    assert "flag{xyz}" in values
    kinds = {row["key"]: row["type"] for row in capture.stats["_redis"][0]["keyspace"]}
    assert kinds == {"L": "list", "R": "list", "H": "hash", "S": "set"}
    assert next(r for r in capture.stats["_redis"][0]["keyspace"] if r["key"] == "S")["value"] == "one, two"


def test_mset_setnx_and_nx_failure() -> None:
    steps = [
        (1.0, cmd("MSET", "a", "1", "b", "2"), OK),
        (1.1, cmd("SETNX", "a", "9"), b":0\r\n"),
        (1.2, cmd("SET", "b", "8", "NX"), b"$-1\r\n"),
        (1.3, cmd("SETNX", "c", "3"), b":1\r\n"),
        (1.4, cmd("DEL", "a"), b":1\r\n"),
    ]
    _findings, capture = run(session(steps))
    keyspace = {row["key"]: row["value"] for row in capture.stats["_redis"][0]["keyspace"]}
    assert keyspace == {"b": "2", "c": "3"}


def test_per_value_hex_and_base64_are_decoded_before_joining() -> None:
    text = "flag{abc}"
    hex_steps = [(1.0 + i * 0.01, cmd("SET", f"h{i}", ch.encode().hex()), OK) for i, ch in enumerate(text)]
    b64_steps = [
        (2.0 + i * 0.01, cmd("SET", f"b{i}", base64.b64encode(ch.encode()).decode()), OK)
        for i, ch in enumerate("flag{xyz}")
    ]
    findings, _capture = run(session(hex_steps, sport=40001), session(b64_steps, sport=40002, server_ip="10.0.0.3"))
    rows = [f for f in findings if f["strategy"] == "redis_fragments"]
    assert sorted(r["value"] for r in rows) == ["flag{abc}", "flag{xyz}"]
    assert any("hex" in r["detail"] for r in rows)
    assert any("base64" in r["detail"] for r in rows)


def test_whole_message_encoded_in_one_value() -> None:
    token = base64.b64encode(b"flag{encoded_in_one_value}").decode()
    findings, _capture = run(session([(1.0, cmd("SET", "blob", token), OK)]))
    values = [f["value"] for f in findings if f["strategy"] in ("redis_fragments", "base64", "plaintext")]
    assert "flag{encoded_in_one_value}" in values


def test_without_a_flag_a_redis_state_row_lists_the_final_table() -> None:
    steps = [
        (1.0, cmd("SET", "user", "alice"), OK),
        (1.1, cmd("SET", "role", "admin"), OK),
        (1.2, cmd("SET", "user", "bob"), OK),
    ]
    findings, _capture = run(session(steps))
    rows = [f for f in findings if f["strategy"] == "redis_state"]
    assert len(rows) == 1
    assert "user=bob" in rows[0]["value"] and "role=admin" in rows[0]["value"]
    assert "alice" not in rows[0]["value"]
    assert rows[0]["confidence"] == "shape-only"
    assert not [f for f in findings if f["strategy"] == "redis_fragments"]


def test_flag_row_outranks_state_row_and_plain_scan_rows() -> None:
    plain = session([(0.5, b"GET /\r\n", b"")], sport=50000, dport=80)
    findings, _capture = run(
        plain,
        session(char_steps(FLAG), sport=40001),
        session([(9.0, cmd("SET", "x", "y"), OK)], sport=40002, server_ip="10.0.0.9"),
    )
    order = [f["strategy"] for f in findings]
    assert order.index("redis_fragments") < order.index("redis_state")


def test_pattern_marks_the_assembled_flag_verified() -> None:
    findings, _capture = run(session(char_steps(FLAG)), pattern="^flag\\{[a-z0-9_]+\\}$")
    row = next(f for f in findings if f["strategy"] == "redis_fragments")
    assert row["confidence"] == "verified"
    assert findings[0] is row or findings[0]["confidence"] == "verified"


def test_redis_detected_by_resp_shape_on_any_port() -> None:
    findings, capture = run(session(char_steps("flag{abc}"), dport=7777))
    assert [f["value"] for f in findings if f["strategy"] == "redis_fragments"] == ["flag{abc}"]
    assert capture.stats["_redis"][0]["server"] == "10.0.0.2:7777"


def test_non_resp_traffic_on_6379_is_not_redis() -> None:
    findings, capture = run(session([(1.0, b"\x00\x01binary-blob\xff" * 4, b"\x02\x03")]))
    assert not redis_rows(findings)
    assert capture.stats["_redis"] == []


def test_non_redis_text_on_other_ports_is_not_redis() -> None:
    findings, capture = run(session([(1.0, b"GET /index HTTP/1.1\r\nHost: x\r\n\r\n", b"")], dport=80))
    assert not redis_rows(findings)
    assert capture.stats["_redis"] == []


def test_tls_streams_are_not_parsed_as_redis() -> None:
    hello = _client_hello("example.com")
    blob = hello + cmd("SET", "char_0", "f") + cmd("SET", "char_1", "l")
    frames = session([(1.0, blob, OK)], dport=443)
    findings, capture = run(frames)
    assert not redis_rows(findings)
    assert capture.stats["_redis"] == []


def test_partial_tail_and_missing_replies_are_tolerated() -> None:
    steps = [(1.0, cmd("SET", "a", "1") + cmd("SET", "b", "2"), OK + OK), (1.1, cmd("SET", "c", "3")[:-5], b"")]
    _findings, capture = run(session(steps))
    keyspace = {row["key"]: row["value"] for row in capture.stats["_redis"][0]["keyspace"]}
    assert keyspace == {"a": "1", "b": "2"}


def test_commands_listing_carries_reply_and_stream() -> None:
    steps = [(1.0, cmd("SET", "a", "1"), OK), (1.1, cmd("SET", "b", "2"), ERR)]
    _findings, capture = run(session(steps))
    commands = capture.stats["_redis"][0]["commands"]
    assert [c["command"] for c in commands] == ["SET a 1", "SET b 2"]
    assert [c["reply"] for c in commands] == ["+OK", "-ERR syntax error"]
    assert commands[0]["stream"] == 0 and commands[0]["accepted"] is True and commands[1]["accepted"] is False


def test_caps_bound_commands_and_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_redis, "MAX_COMMANDS", 5)
    monkeypatch.setattr(pcap_redis, "MAX_KEYS", 3)
    steps = [(1.0 + i * 0.01, cmd("SET", f"k{i}", "v"), OK) for i in range(20)]
    _findings, capture = run(session(steps))
    sess = capture.stats["_redis"][0]
    assert len(sess["commands"]) <= 5
    assert len(sess["keyspace"]) <= 3


def test_analyze_route_exposes_redis_section_and_findings(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap, "_CAPTURES", {})
    steps = [*char_steps("flag{abc}"), (5.0, cmd("SET", "<img src=x>", "<b>&"), OK)]
    frames = sorted(session(steps), key=lambda item: item[0])
    payload = make_pcap([(int(ts), int((ts % 1) * 1_000_000), frame) for ts, frame in frames])
    r = TestClient(server.app).post(
        "/api/pcap/analyze", files={"file": ("r.pcap", payload, "application/octet-stream")}
    )
    assert r.status_code == 200
    body = r.json()
    assert any(f["strategy"] == "redis_fragments" for f in body["findings"])
    assert body["redis"][0]["server"] == "10.0.0.2:6379"
    assert len(body["redis"][0]["commands"]) == 10
    assert any(row["key"] == "<img src=x>" for row in body["redis"][0]["keyspace"])
    assert any("Redis" in line for line in body["summary"])


def test_index_redis_view_is_wired_and_escaped() -> None:
    text = TestClient(server.app).get("/").text
    assert "function pcapRedisHtml(" in text
    start = text.index("function pcapRedisHtml(")
    body = text[start : text.index("function ", start + 10)]
    assert "esc(" in body
    for field in ("s.server", "c.command", "c.reply", "row.key", "row.type", "row.value"):
        assert f"esc({field})" in body
    assert "pcapRedisHtml(d)" in text


@pytest.mark.skipif(
    not os.environ.get("TRIAGE_REAL_PCAP"), reason="set TRIAGE_REAL_PCAP to a local capture path to exercise it"
)
def test_real_capture_roundtrip() -> None:
    with open(os.environ["TRIAGE_REAL_PCAP"], "rb") as handle:
        capture = pcap.read_capture(handle.read())
    streams = pcap.build_streams(capture)
    findings, _objects = pcap.run_strategies(capture, streams, None)
    assert FLAG in [f["value"] for f in findings if f["strategy"] == "redis_fragments"]


def direction_of(data: bytes, dport: int = 6379) -> list[dict] | None:
    entry = {"data": data}
    meta = {"start": 0, "length": len(data), "dport": dport, "sport": 40000}
    return pcap_redis._direction_commands(entry, meta)


def test_line_and_inline_length_caps_fail_closed() -> None:
    oversized = b"$" + b"A" * (pcap_redis.MAX_LINE_BYTES + 1)
    assert pcap_redis.parse_resp(oversized)[1] == "malformed"
    assert pcap_redis.parse_resp(oversized + b"\r\n")[1] == "malformed"
    inline = b"SET " + b"A" * (pcap_redis.MAX_LINE_BYTES + 1)
    assert pcap_redis.parse_resp(inline)[1] == "malformed"
    assert pcap_redis.parse_resp(inline + b"\n")[1] == "malformed"


def test_node_budget_exhaustion_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_redis, "MAX_NODES", 3)
    items, status = pcap_redis.parse_resp(b"*4\r\n" + b":1\r\n" * 4)
    assert items == [] and status == "malformed"


def test_resp3_null_type_parses_as_nil_bulk() -> None:
    items, status = pcap_redis.parse_resp(b"_\r\n")
    assert items == [(0, ("bulk", None))] and status == "complete"


@pytest.mark.parametrize("data", [b"$1\r\nx", b"$1\r\nxZ"])
def test_truncated_bulk_tail_is_partial_or_malformed(data: bytes) -> None:
    assert pcap_redis.parse_resp(data)[1] in ("partial", "malformed")


def test_command_parts_shapes() -> None:
    assert pcap_redis._command_parts(("inline", [b"SET", b"x"])) == [b"SET", b"x"]
    assert pcap_redis._command_parts(("array", [("bulk", None)])) is None
    assert pcap_redis._command_parts(("array", [("bulk", b"1x")])) is None
    assert pcap_redis._command_parts(("array", [])) is None


def test_show_reply_covers_every_shape() -> None:
    assert pcap_redis._show_reply(None) == ""
    assert pcap_redis._show_reply(("array", None)) == "(nil)"
    assert pcap_redis._show_reply(("array", [1])) == "[1 elements]"
    assert pcap_redis._show_reply(("weird", 1)) == ""


def test_position_before_the_first_segment() -> None:
    assert pcap_redis._position([], [], 5) == (None, 0.0)


def test_direction_commands_filter_shapes() -> None:
    assert direction_of(b"") is None
    mixed = direction_of(b":1\r\n" + cmd("SET", "a", "1"))
    assert mixed is not None and [c["name"] for c in mixed] == ["SET"]
    assert direction_of(cmd("FOO", "bar") + b"Q\r\n") is None
    assert direction_of(cmd("FOO", "bar"), dport=7777) is None


def test_as_int_rejects_garbage() -> None:
    assert pcap_redis._as_int(b"nope") is None


def test_slot_type_mismatch_blocks() -> None:
    state = pcap_redis._State()
    state.apply({"name": "RPUSH", "args": [b"k", b"v"], "reply": None})
    assert state._slot(b"k", "string") is None
    assert state.entries[b"k"]["type"] == "list"


def test_put_string_restores_the_old_entry_when_the_key_budget_is_full(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_redis, "MAX_KEYS", 1)
    state = pcap_redis._State()
    state.apply({"name": "RPUSH", "args": [b"k", b"v"], "reply": None})
    state.entries[b"z"] = {"type": "string", "value": b"s", "order": 1}
    state.put_string(b"k", b"x")
    assert state.entries[b"k"]["type"] == "list"
    assert state.entries[b"k"]["value"] == [b"v"]


def test_setex_stores_the_third_argument() -> None:
    state = pcap_redis._State()
    state.apply({"name": "SETEX", "args": [b"k", b"100", b"v"], "reply": None})
    assert state.entries[b"k"]["value"] == b"v"


@pytest.mark.parametrize(
    "args",
    [[b"k", b"0"], [b"k", b"x", b"v"], [b"k", b"0", b"zz"]],
)
def test_setrange_guard_shapes(args: list[bytes]) -> None:
    state = pcap_redis._State()
    if len(args) == 3:
        state.apply({"name": "RPUSH", "args": [b"k", b"v"], "reply": None})
    state.apply({"name": "SETRANGE", "args": args, "reply": None})
    if len(args) == 3:
        assert state.entries[b"k"]["type"] == "list"


def test_push_guards_and_member_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    state = pcap_redis._State()
    state.apply({"name": "LPUSHX", "args": [b"gone", b"v"], "reply": None})
    assert state.entries == {}
    state.apply({"name": "SET", "args": [b"k", b"s"], "reply": None})
    state.apply({"name": "LPUSH", "args": [b"k", b"v"], "reply": None})
    assert state.entries[b"k"]["type"] == "string"
    monkeypatch.setattr(pcap_redis, "MAX_MEMBERS", 2)
    state.apply({"name": "RPUSH", "args": [b"l", b"1", b"2", b"3"], "reply": None})
    assert state.entries[b"l"]["value"] == [b"1", b"2"]


@pytest.mark.parametrize(
    "args",
    [[], [b"k", b"v"], [b"k", b"1", b"m"]],
)
def test_hset_guard_shapes(args: list[bytes]) -> None:
    state = pcap_redis._State()
    if len(args) == 3:
        state.apply({"name": "SET", "args": [b"k", b"s"], "reply": None})
    state.apply({"name": "HSET", "args": args, "reply": None})
    if len(args) == 3:
        assert state.entries[b"k"]["type"] == "string"


@pytest.mark.parametrize(
    "args",
    [[b"k"], [b"k", b"m"]],
)
def test_sadd_guard_shapes(args: list[bytes]) -> None:
    state = pcap_redis._State()
    if len(args) == 2:
        state.apply({"name": "SET", "args": [b"k", b"s"], "reply": None})
    state.apply({"name": "SADD", "args": args, "reply": None})
    if len(args) == 2:
        assert state.entries[b"k"]["type"] == "string"


def test_zadd_strips_flags_and_fills_the_zset() -> None:
    state = pcap_redis._State()
    state.apply({"name": "ZADD", "args": [], "reply": None})
    assert state.entries == {}
    state.apply({"name": "ZADD", "args": [b"z", b"NX", b"1", b"one", b"2", b"two"], "reply": None})
    assert state.entries[b"z"]["value"] == {b"one": b"1", b"two": b"2"}
    state.apply({"name": "SET", "args": [b"s", b"x"], "reply": None})
    state.apply({"name": "ZADD", "args": [b"s", b"1", b"m"], "reply": None})
    assert state.entries[b"s"]["type"] == "string"


def test_flush_and_rename_handlers() -> None:
    state = pcap_redis._State()
    state.apply({"name": "SET", "args": [b"a", b"1"], "reply": None})
    state.apply({"name": "RENAME", "args": [b"a", b"b"], "reply": None})
    assert set(state.entries) == {b"b"}
    state.apply({"name": "FLUSHALL", "args": [], "reply": None})
    assert state.entries == {}


def test_members_and_display_value_shapes() -> None:
    assert pcap_redis._members({"type": "string", "value": b"x"}) == [b"x"]
    zset = {"type": "zset", "value": {b"m": b"1.5"}}
    assert pcap_redis._members(zset) == [b"m"]
    assert pcap_redis._display_value(zset) == "m:1.5"


def test_groups_skip_single_member_prefixes_and_sort_zsets_by_score() -> None:
    state = pcap_redis._State()
    state.apply({"name": "SET", "args": [b"solo1", b"x"], "reply": None})
    state.apply({"name": "SET", "args": [b"z", b"y"], "reply": None})
    labels = [label for label, _orders in pcap_redis._groups(state)]
    assert not any("keys" in label and label.startswith("1 ") for label in labels)
    state = pcap_redis._State()
    state.apply({"name": "ZADD", "args": [b"z", b"2", b"m", b"bad", b"a", b"1", b"b"], "reply": None})
    assert pcap_redis._as_float(b"nope") == 0.0
    groups = dict(pcap_redis._groups(state))
    assert groups["zset z"][0][1] == [b"a", b"b", b"m"]


def test_assemble_caps_candidates(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_redis, "MAX_CANDIDATES", 2)
    state = pcap_redis._State()
    state.apply({"name": "SET", "args": [b"a", b"1111"], "reply": None})
    state.apply({"name": "SET", "args": [b"b", b"2222"], "reply": None})
    candidates = pcap_redis.assemble(state)
    assert len(candidates) == 2


def test_build_sessions_caps_sessions(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_redis, "MAX_SESSIONS", 1)
    capture, _streams = capture_of(
        session([(1.0, cmd("SET", "a", "1"), OK)]),
        session([(2.0, cmd("SET", "b", "2"), OK)], sport=40001, server_ip="10.0.0.3"),
    )
    sessions = pcap_redis.build_sessions(capture.stats["_stream_material"])
    assert len(sessions) == 1
