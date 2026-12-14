"""Flag scanners: base64/hex tokens, split and anchored patterns."""

from __future__ import annotations

import struct

from _pcap_helpers import _ANCHOR_PATTERN, _B64_FLAG_DECODED, _B64_FLAG_TOKEN, _HEX_FLAG_DECODED, _HEX_FLAG_TOKEN

from triage_web import pcap


def test_flag_matches_literal_anchored_and_or_semantics() -> None:
    # The ported oracle's proven semantics (the oracle lives at
    # scripts/flag_oracle.py:8-19; the parity matrix importing BOTH sides is
    # test_attack_end_to_end.py's suite).
    assert pcap.flag_matches("flag{plain_in_stream_77}", _ANCHOR_PATTERN) is True
    assert pcap.flag_matches("flag{ and a fake{brace}", _ANCHOR_PATTERN) is False
    assert pcap.flag_matches("flag{plain_in_stream_77}", "flag{plain_in_stream_77}") is True
    assert pcap.flag_matches("flag{plain_in_stream_77}", "flag{different}") is False
    # OR across lines: the literal miss falls through to the anchored hit.
    assert pcap.flag_matches("flag{plain_in_stream_77}", "flag{other}\n^flag\\{[a-z0-9_]+\\}$") is True
    # Whitespace-strip on both sides.
    assert pcap.flag_matches("  flag{plain_in_stream_77}  ", "  flag{plain_in_stream_77}  \n") is True
    assert pcap.flag_matches("anything", "") is False
    assert pcap.flag_matches("anything", "\n\n  \n") is False


def test_scan_plaintext_finds_the_flag_and_the_near_miss() -> None:
    data = b"noise flag{plain_in_stream_77} more flag{ and a fake{brace} tail"
    rows = pcap.scan_plaintext(data, {"stream": 0, "packet": 0})
    assert [row["value"] for row in rows] == ["flag{plain_in_stream_77}", "flag{ and a fake{brace}"]
    assert all(row["strategy"] == "plaintext" for row in rows)
    assert all(row["confidence"] == "shape-only" for row in rows)
    assert all(row["location"] == {"stream": 0, "packet": 0} for row in rows)


def test_scan_base64_decodes_and_rescans_row17() -> None:
    payload = b"blob:" + _B64_FLAG_TOKEN + b";end"
    rows = pcap.scan_base64(payload, {"stream": 1, "packet": 2})
    assert len(rows) == 1
    row = rows[0]
    assert row["strategy"] == "base64"
    assert row["value"] == _B64_FLAG_DECODED.decode()
    assert row["decoded_from"] == _B64_FLAG_TOKEN.decode()
    assert row["location"] == {"stream": 1, "packet": 2}


def test_scan_hex_decodes_and_rescans_row17() -> None:
    payload = b"HEX=" + _HEX_FLAG_TOKEN + b";"
    rows = pcap.scan_hex(payload, {"stream": 2, "packet": 3})
    assert len(rows) == 1
    row = rows[0]
    assert row["strategy"] == "hex"
    assert row["value"] == _HEX_FLAG_DECODED.decode()
    assert row["decoded_from"] == _HEX_FLAG_TOKEN.decode()


def test_b64_gate_rejects_a_length_not_multiple_of_four() -> None:
    # 18 alphabet chars: matches the token regex, fails the % 4 gate BEFORE decode.
    assert pcap._decode_b64_token(b"abcdefghijklmnopqr") is None
    assert pcap.scan_base64(b"\x00abcdefghijklmnopqr\x00", {"stream": 0}) == []


def test_b64_gate_rejects_short_decodes() -> None:
    # AbCd1234 decodes to 6 noise bytes, below the 8-byte floor.
    assert pcap._decode_b64_token(b"AbCd1234") is None


def test_b64_gate_rejects_non_alphabet_with_binascii_error() -> None:
    # 20 bytes so the % 4 gate passes, then validate=True raises binascii.Error.
    assert pcap._decode_b64_token(b"AAAA*AAAA*AAAA*AAAAA") is None


def test_b64_gate_accepts_the_proven_token() -> None:
    assert pcap._decode_b64_token(_B64_FLAG_TOKEN) == _B64_FLAG_DECODED


def test_hex_gate_rejects_odd_length_and_unprintable_decodes() -> None:
    assert pcap._decode_hex_token(b"a" * 21) is None  # odd length
    assert pcap._decode_hex_token(b"deadbeef00112233") is None  # 8 unprintable bytes
    # The same noise above the 20-char regex floor never surfaces via the scan.
    noisy = b"deadbeef00112233" * 2 + b"deadbeef0011"
    assert pcap.scan_hex(b"\x00" + noisy + b"\x00", {"stream": 0}) == []


def test_hex_gate_accepts_printable_decodes() -> None:
    assert pcap._decode_hex_token(_HEX_FLAG_TOKEN) == _HEX_FLAG_DECODED


def test_http_objects_strategy_reports_bodies_and_filenames() -> None:
    response = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nflag{plain_in_stream_77}"
    rows = pcap.http_objects(response, {"stream": 0, "packet": 0})
    assert len(rows) == 1
    assert rows[0]["strategy"] == "http_objects"
    assert rows[0]["value"] == "flag{plain_in_stream_77}"

    body = (
        b"--X-CTF-BOUNDARY\r\n"
        b'Content-Disposition: form-data; name="file"; filename="treasure.zip"\r\n'
        b"Content-Type: application/zip\r\n\r\n"
        b"zipbytes\r\n"
        b"--X-CTF-BOUNDARY--\r\n"
    )
    request = (
        b"POST /upload HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=X-CTF-BOUNDARY\r\n"
        b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body
    )
    rows = pcap.http_objects(request, {"stream": 1, "packet": 1})
    values = [row["value"] for row in rows]
    assert "treasure.zip" in values
    assert any(row["value"].startswith("--X-CTF-BOUNDARY") for row in rows)  # the raw body row


def test_http_objects_strategy_skips_non_http_streams_and_empty_bodies() -> None:
    assert pcap.http_objects(b"\x00\x01\x02\x03", {"stream": 0}) == []  # parse None
    assert pcap.http_objects(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", {"stream": 0}) == []  # empty body


def _dns_query(name_bytes: bytes) -> bytes:
    return struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + name_bytes + struct.pack(">HH", 1, 1)


def test_dns_exfil_strategy_flags_the_long_hex_label() -> None:
    name = b"\x0ce99a18c428b8\x08dfa2279a\x06upd4te\x07example\x03com\x00"
    # A duplicated question (query + re-query in one message) reports once:
    # the reported-set dedup.
    qtail = struct.pack(">HH", 1, 1)
    query = struct.pack(">HHHHHH", 0x1234, 0x0100, 2, 0, 0, 0) + name + qtail + name + qtail
    rows = pcap.dns_exfil(query, {"stream": 0, "packet": 0})
    assert len(rows) == 1
    assert rows[0]["strategy"] == "dns_exfil"
    assert rows[0]["value"] == "e99a18c428b8.dfa2279a.upd4te.example.com"


def test_dns_exfil_strategy_flags_txt_rdata() -> None:
    rdata = bytes([16]) + b"cafebabe12345678"
    answer = b"\x03abc\x00" + struct.pack(">HHIH", 16, 1, 60, len(rdata)) + rdata
    message = (
        struct.pack(">HHHHHH", 0x1234, 0x8180, 0, 2, 0, 0) + answer + answer  # duplicated TXT, reported once
    )
    rows = pcap.dns_exfil(message, {"stream": 0})
    assert len(rows) == 1
    assert rows[0]["value"] == "cafebabe12345678"


def test_dns_exfil_strategy_ignores_benign_and_malformed_payloads() -> None:
    benign = _dns_query(b"\x03www\x07example\x03com\x00")
    assert pcap.dns_exfil(benign, {"stream": 0}) == []
    assert pcap.dns_exfil(b"\x00\x01\x02", {"stream": 0}) == []  # parse None, never raises
