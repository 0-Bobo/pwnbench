"""HTTP and DNS row extraction from raw frames."""

from __future__ import annotations

import struct

import pytest

from triage_web import pcap

# ---------------------------------------------------------------------------
# HTTP parsing: Content-Length / multipart / chunked honesty
# ---------------------------------------------------------------------------


def test_parse_http_request_content_length_exact_round_trip() -> None:
    request = b"POST /upload HTTP/1.1\r\nHost: ctf.example\r\nContent-Length: 10\r\n\r\nflag{body}"
    parsed = pcap.parse_http(request)
    assert parsed is not None
    assert parsed["direction"] == "request"
    assert parsed["method"] == "POST"
    assert parsed["path"] == "/upload"
    assert parsed["version"] == "HTTP/1.1"
    assert parsed["headers"]["host"] == "ctf.example"
    assert parsed["content_length"] == 10
    assert parsed["body"] == b"flag{body}"  # the proven exact round-trip
    assert parsed["body_truncated"] is False
    assert parsed["multipart_boundary"] is None
    assert parsed["filenames"] == []
    assert parsed["chunked"] is False


def test_parse_http_response_status_line() -> None:
    response = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhello"
    parsed = pcap.parse_http(response)
    assert parsed is not None
    assert parsed["direction"] == "response"
    assert parsed["version"] == "HTTP/1.1"
    assert parsed["status"] == 200
    assert parsed["reason"] == "OK"
    assert parsed["body"] == b"hello"


def test_parse_http_lying_content_length_clamped_to_actual_bytes() -> None:
    request = b"POST /x HTTP/1.1\r\nContent-Length: 100\r\n\r\nshort"
    parsed = pcap.parse_http(request)
    assert parsed is not None
    assert parsed["body"] == b"short"  # clamped, never over-read
    assert parsed["body_truncated"] is True


def test_parse_http_multipart_boundary_and_filename_sniffed() -> None:
    boundary = "X-CTF-BOUNDARY"
    body = (
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="file"; filename="treasure.zip"\r\n'
        "Content-Type: application/zip\r\n\r\n"
        "PK\x03\x04zipbytes\r\n"
        f"--{boundary}--\r\n"
    ).encode("latin-1")
    request = (
        b"POST /upload HTTP/1.1\r\n"
        + b"Content-Type: multipart/form-data; boundary="
        + boundary.encode("latin-1")
        + b"\r\nContent-Length: "
        + str(len(body)).encode("latin-1")
        + b"\r\n\r\n"
        + body
    )
    parsed = pcap.parse_http(request)
    assert parsed is not None
    assert parsed["multipart_boundary"] == boundary
    assert parsed["filenames"] == ["treasure.zip"]


def test_parse_http_chunked_transfer_encoding_left_raw() -> None:
    request = b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nflag\r\n0\r\n\r\n"
    parsed = pcap.parse_http(request)
    assert parsed is not None
    assert parsed["chunked"] is True
    assert any("chunked" in note for note in parsed["notes"])
    # The raw chunked bytes stay in the body, strategies never lose bytes.
    assert b"4\r\nflag\r\n" in parsed["body"]


def test_parse_http_returns_none_for_non_http_heads() -> None:
    assert pcap.parse_http(b"not http at all\r\n\r\n") is None
    assert pcap.parse_http(b"short") is None


# ---------------------------------------------------------------------------
# DNS parsing: compression pointers, end-offset, jump cap, TXT
# ---------------------------------------------------------------------------


def _dns_name_bytes(name: str) -> bytes:
    out = b""
    for label in name.split("."):
        out += bytes([len(label)]) + label.encode("latin-1")
    return out + b"\x00"


def test_row16_dns_compressed_name_resolves_and_next_record_parses() -> None:
    qname = _dns_name_bytes("flag123.example.com")
    payload = (
        struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 2, 0, 0)
        + qname
        + struct.pack(">HH", 1, 1)  # question: flag123.example.com A IN
        + b"\xc0\x0c"
        + struct.pack(">HHIH", 16, 1, 60, 5)
        + b"\x04flag"  # TXT answer
        + b"\xc0\x0c"
        + struct.pack(">HHIH", 1, 1, 30, 4)
        + b"\x0a\x00\x00\x01"  # A answer
    )
    message = pcap.parse_dns_message(payload)
    assert message is not None
    assert message["id"] == 0x1234
    assert message["questions"][0]["name"] == "flag123.example.com"
    assert message["answers"][0]["name"] == "flag123.example.com"  # the 0xC00C pointer resolved
    assert message["answers"][0]["type"] == 16
    assert message["answers"][0]["txt"] == ["flag"]
    # The second record parses ONLY if the pointer's end stayed in the
    # original stream: the end-offset trap the research experiment caught.
    assert message["answers"][1]["name"] == "flag123.example.com"
    assert message["answers"][1]["type"] == 1
    assert message["answers"][1]["rdata"] == b"\x0a\x00\x00\x01"
    # The helper's own return contract, asserted directly at answer 1 (offset
    # 37): end = right after the 2 pointer bytes (39), NOT the followed
    # chain's end (34).
    name, end = pcap.parse_dns_name(payload, 37)
    assert name == "flag123.example.com"
    assert end == 39


def test_dns_name_edge_cases_bail_without_raising() -> None:
    assert pcap.parse_dns_name(b"\x05ab", 0) == ("", 0)  # label runs past the buffer
    assert pcap.parse_dns_name(b"\x03abc", 5) == ("", 5)  # offset at/after the end
    assert pcap.parse_dns_name(b"\xc0", 0) == ("", 0)  # pointer cut at the buffer edge


def test_dns_name_pointer_cycle_bails_after_the_jump_cap() -> None:
    buf = b"\xc0\x00" * 30  # a pointer at 0 pointing at itself
    name, end = pcap.parse_dns_name(buf, 0)
    assert name == ""  # partial/empty, never a hang
    assert end == 2


def test_malformed_dns_returns_none_never_raises() -> None:
    # Header only; ancount claims 1 answer that is not there.
    assert pcap.parse_dns_message(struct.pack(">HHHHHH", 1, 0x0100, 0, 1, 0, 0)) is None
    # Header only; qdcount claims 1 question that is not there.
    assert pcap.parse_dns_message(struct.pack(">HHHHHH", 1, 0x0100, 1, 0, 0, 0)) is None
    # Question whose qtype/qclass tail is truncated.
    question_truncated = struct.pack(">HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\x02ab\x00\x00\x00"
    assert pcap.parse_dns_message(question_truncated) is None
    # Answer whose fixed 10-byte fields are cut to 8.
    answer_truncated = (
        struct.pack(">HHHHHH", 1, 0x0100, 1, 1, 0, 0)
        + b"\x02ab\x00"
        + struct.pack(">HH", 1, 1)
        + b"\x02ab\x00"
        + struct.pack(">HHI", 16, 1, 60)[:8]
    )
    assert pcap.parse_dns_message(answer_truncated) is None
    # Fewer than the 12-byte header.
    assert pcap.parse_dns_message(b"\x00" * 8) is None


def test_dns_parsing_never_opens_a_socket(monkeypatch: pytest.MonkeyPatch) -> None:
    import socket

    def _no_sockets(*args: object, **kwargs: object) -> None:
        raise AssertionError("DNS parsing must not open sockets")

    monkeypatch.setattr(socket, "socket", _no_sockets)
    payload = (
        struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
        + _dns_name_bytes("e99a18c428b8.dfa2279a.upd4te.example.com")
        + struct.pack(">HH", 16, 1)
        + b"\xc0\x0c"
        + struct.pack(">HHIH", 16, 1, 0, 5)
        + b"\x04data"
    )
    message = pcap.parse_dns_message(payload)
    assert message is not None
    assert message["answers"][0]["txt"] == ["data"]
