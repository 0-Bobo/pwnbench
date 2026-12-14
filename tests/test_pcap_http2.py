from __future__ import annotations

import struct

import pytest
from test_pcap_tlsdec import FLAG, Tls13, pipeline, plain_values

from triage_web import pcap_files, pcap_http2


def frame(ftype: int, flags: int, stream: int, payload: bytes) -> bytes:
    return len(payload).to_bytes(3, "big") + bytes([ftype, flags]) + struct.pack(">I", stream) + payload


def literal(name: str, value: str) -> bytes:
    return b"\x00" + bytes([len(name)]) + name.encode() + bytes([len(value)]) + value.encode()


def request_block(path: str = "/secret", extra: list[tuple[str, str]] | None = None) -> bytes:
    block = b"\x82\x87" + literal(":path", path) + literal(":authority", "olicyber.it")
    for name, value in extra or []:
        block += literal(name, value)
    return block


def test_huffman_decodes_the_rfc_7541_example() -> None:
    assert pcap_http2.huffman_decode(bytes.fromhex("f1e3c2e5f23a6ba0ab90f4ff")) == b"www.example.com"
    assert pcap_http2.huffman_decode(bytes.fromhex("a8eb10649cbf")) == b"no-cache"


@pytest.mark.parametrize("data", [bytes.fromhex("ffffffff"), bytes.fromhex("f1e3c2e5f23a6ba0ab90f400")])
def test_huffman_rejects_bad_padding_and_eos(data: bytes) -> None:
    with pytest.raises(ValueError):
        pcap_http2.huffman_decode(data)


def test_hpack_rfc_7541_request_sequence_with_dynamic_table() -> None:
    decoder = pcap_http2.HpackDecoder()
    first = decoder.decode(bytes.fromhex("828684418cf1e3c2e5f23a6ba0ab90f4ff"))
    assert first == [(":method", "GET"), (":scheme", "http"), (":path", "/"), (":authority", "www.example.com")]
    second = decoder.decode(bytes.fromhex("828684be5886a8eb10649cbf"))
    assert second == [*first, ("cache-control", "no-cache")]
    third = decoder.decode(bytes.fromhex("828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf"))
    assert third == [
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/index.html"),
        (":authority", "www.example.com"),
        ("custom-key", "custom-value"),
    ]


@pytest.mark.parametrize(
    "block",
    [
        b"\x80",
        b"\xff",
        b"\xbf\xff\xff\xff\xff\xff\xff",
        b"\x40\x05ab",
        b"\x40\x85\xff\xff\xff\xff\xff",
        b"\x3f\xff\xff\xff\xff\x7f",
    ],
)
def test_hpack_malformed_blocks_raise_value_error(block: bytes) -> None:
    with pytest.raises(ValueError):
        pcap_http2.HpackDecoder().decode(block)


def test_hpack_header_count_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_http2, "MAX_HEADERS", 3)
    with pytest.raises(ValueError):
        pcap_http2.HpackDecoder().decode(b"\x82" * 4)


def test_table_size_update_evicts_entries() -> None:
    decoder = pcap_http2.HpackDecoder()
    decoder.decode(b"\x40\x01a\x01b")
    assert decoder.dynamic == [("a", "b")]
    decoder.decode(b"\x20")
    assert decoder.dynamic == []


def test_client_frames_become_an_http1_request() -> None:
    data = pcap_http2.PREFACE + frame(4, 0, 0, b"") + frame(1, 0x05, 1, request_block(extra=[("x-flag", FLAG)]))
    messages, note = pcap_http2.convert_direction(data, True)
    assert note is None and len(messages) == 1
    text = messages[0][1].decode("latin-1")
    assert text.startswith("GET /secret HTTP/1.1\r\nhost: olicyber.it\r\n")
    assert f"x-flag: {FLAG}\r\n\r\n" in text


def test_server_frames_become_a_response_with_body() -> None:
    block = b"\x88" + literal("content-type", "text/plain")
    data = frame(4, 0, 0, b"") + frame(1, 0x04, 1, block) + frame(0, 0, 1, b"hel") + frame(0, 1, 1, b"lo")
    messages, _note = pcap_http2.convert_direction(data, False)
    text = messages[0][1]
    assert text.startswith(b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: 5\r\n\r\n")
    assert text.endswith(b"hello")


def test_continuation_padding_priority_and_trailers() -> None:
    block = request_block()
    padded = bytes([3]) + block[:4] + b"\x00\x00\x00"
    data = (
        pcap_http2.PREFACE
        + frame(1, 0x08 | 0x20, 1, bytes([3]) + b"\x00\x00\x00\x00\x10" + block[:4] + b"\x00\x00\x00")
        + frame(9, 0x04, 1, block[4:])
        + frame(1, 0x05, 1, b"\x82")
    )
    messages, note = pcap_http2.convert_direction(data, True)
    assert note is None and len(messages) == 1
    assert messages[0][1].startswith(b"GET /secret HTTP/1.1")
    assert padded


def test_two_streams_keep_their_order_and_offsets() -> None:
    first = frame(1, 0x05, 1, request_block("/one"))
    second = frame(1, 0x05, 3, request_block("/two"))
    data = pcap_http2.PREFACE + first + second
    messages, _note = pcap_http2.convert_direction(data, True)
    assert [m[1].split(b" ")[1] for m in messages] == [b"/one", b"/two"]
    assert messages[0][0] == len(pcap_http2.PREFACE)
    assert messages[1][0] == len(pcap_http2.PREFACE) + len(first)


def test_hpack_failure_keeps_earlier_messages_and_notes() -> None:
    data = (
        pcap_http2.PREFACE
        + frame(1, 0x05, 1, request_block("/ok"))
        + frame(1, 0x05, 3, b"\xff\xff\xff\xff\xff\xff\xff")
    )
    messages, note = pcap_http2.convert_direction(data, True)
    assert len(messages) == 1 and "HPACK" in note


def test_truncated_and_hostile_frames_do_not_raise() -> None:
    good = pcap_http2.PREFACE + frame(1, 0x05, 1, request_block())
    for cut in range(len(good)):
        pcap_http2.convert_direction(good[:cut], True)
    pcap_http2.convert_direction(b"\xff" * 64, False)
    pcap_http2.convert_direction(frame(1, 0x08, 1, b"\xff"), False)


def test_stream_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_http2, "MAX_STREAMS", 2)
    data = pcap_http2.PREFACE + b"".join(frame(1, 0x05, 1 + 2 * i, request_block()) for i in range(5))
    messages, note = pcap_http2.convert_direction(data, True)
    assert len(messages) == 2 and "limit" in note


def test_decrypted_http2_session_feeds_flag_scan_and_files() -> None:
    session = Tls13()
    request = pcap_http2.PREFACE + frame(4, 0, 0, b"") + frame(1, 0x05, 1, request_block(extra=[("x-flag", FLAG)]))
    response = frame(4, 0, 0, b"") + frame(1, 0x04, 1, b"\x88") + frame(0, 1, 1, b"hello")
    client, server = session.flows(client_app=[request], server_app=[response])
    capture, streams, summary, findings = pipeline(client, server, session.keylog())
    assert summary["decrypted"] == 1 and "HTTP/2" in summary["streams"][0]["note"]
    assert any(FLAG in value for value in plain_values(findings))
    assert streams[0]["proto"] == "http"
    rows = pcap_files.build_files(capture, streams)
    assert any(row["source"] == "http_body" and row["size"] == 5 for row in rows)


def test_huffman_rejects_an_overlong_code(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_http2, "_HUFFMAN", {})
    with pytest.raises(ValueError, match="invalid Huffman code"):
        pcap_http2.huffman_decode(b"\xff\xff\xff\xff")


@pytest.mark.parametrize(
    "block",
    [
        b"\x00\x01a\x7f",
        b"\x3f\xff\xff\xff\xff\xff\xff",
    ],
)
def test_hpack_integer_and_string_guards_raise(block: bytes) -> None:
    with pytest.raises(ValueError):
        pcap_http2.HpackDecoder().decode(block)


def test_headers_frame_with_oversized_block_stops_the_walk(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_http2, "MAX_HEADER_BLOCK_BYTES", 8)
    data = frame(1, 0, 1, b"x" * 32)
    frames, note = pcap_http2.convert_direction(data, True)
    assert frames == [] and note == "HTTP/2 header block too large"


def test_headers_on_unknown_stream_creates_a_new_entry() -> None:
    body = frame(1, 0x4, 7, b"\x82\x87") + frame(0, 0, 7, b"hi")
    frames, note = pcap_http2.convert_direction(body, True)
    assert note is None
    assert any(b"HTTP" in f[1] or b"hi" in f[1] for f in frames)


def test_headers_stream_limit_stops_the_walk(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_http2, "MAX_STREAMS", 1)
    data = frame(1, 0x4, 1, b"\x82\x87") + frame(1, 0x4, 3, b"\x82\x87")
    _frames, note = pcap_http2.convert_direction(data, True)
    assert note == "HTTP/2 stream limit reached"


def test_data_frame_padding_and_body_appends() -> None:
    body = frame(1, 0x4, 5, b"\x82\x87")
    data = body + frame(0, 0x8, 5, bytes([2]) + b"hi\x00\x00")
    frames, note = pcap_http2.convert_direction(data, True)
    assert note is None
    assert any(b"hi" in f[1] for f in frames)


def test_data_frame_with_bad_padding_is_skipped() -> None:
    body = frame(1, 0x4, 5, b"\x82\x87")
    data = body + frame(0, 0x8, 5, bytes([9]) + b"hi")
    frames, note = pcap_http2.convert_direction(data, True)
    assert note is None
    assert all(b"hi" not in f[1] for f in frames)


def test_data_frame_bad_padding_on_empty_payload_is_ignored() -> None:
    body = frame(1, 0x4, 5, b"\x82\x87")
    data = body + frame(0, 0x8, 5, b"")
    _frames, note = pcap_http2.convert_direction(data, True)
    assert note is None


def test_oversized_frame_declared_length_stops_the_walk(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_http2, "MAX_FRAME_BYTES", 8)
    data = frame(1, 0, 1, b"x" * 32)
    frames, note = pcap_http2.convert_direction(data, True)
    assert frames == [] and note == "oversized HTTP/2 frame"


def test_continuation_without_pending_headers_is_skipped() -> None:
    frames, note = pcap_http2.convert_direction(frame(9, 0, 1, b""), True)
    assert frames == [] and note is None


def test_data_frame_on_an_unknown_stream_is_skipped() -> None:
    frames, note = pcap_http2.convert_direction(frame(0, 0, 9, b"hi"), True)
    assert frames == [] and note is None


def test_literal_missing_value_string_raises_truncated_string() -> None:
    with pytest.raises(ValueError, match="truncated string"):
        pcap_http2.HpackDecoder().decode(b"\x00\x01a")
