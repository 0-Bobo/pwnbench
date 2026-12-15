"""Findings table composition and plain-language summaries."""

from __future__ import annotations

import pytest
from _pcap_helpers import (
    _client_hello,
    _dns_ask,
    _dns_reply,
    _findings_for,
    _post,
    _streams_for,
    _tcp_stream_frames,
    _udp_dns_frames,
    _valid_bmp,
    _valid_pe,
    eth_frame,
    make_pcap,
)
from fastapi.testclient import TestClient

from triage_web import pcap


def test_finding_values_never_render_binary_as_text(app_client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap, "_CAPTURES", {})
    body_bytes = bytes(range(1, 80)) + b"\x00" * 10
    request = b"POST / HTTP/1.1\r\nHost: ocsp.example\r\nContent-Length: " + str(len(body_bytes)).encode() + b"\r\n\r\n"
    frames = _tcp_stream_frames(40000, 80, request + body_bytes)
    body = _post(app_client, "o.pcap", make_pcap([(i, 0, f) for i, f in enumerate(frames)]))
    http_rows = [f for f in body["findings"] if f["strategy"] == "http_objects"]
    assert http_rows and http_rows[0]["binary"] is True
    assert http_rows[0]["value"].startswith(f"[binary {len(body_bytes)} B] 01 02 03")
    assert http_rows[0]["value"].endswith(" ...")
    assert "\x01" not in http_rows[0]["value"]


def test_short_binary_value_has_no_ellipsis_and_printable_values_stay_text() -> None:
    assert pcap._binary_label("\x01\x02") == "[binary 2 B] 01 02"
    assert pcap._is_printable_text("flag{café}") is True
    assert pcap._is_printable_text("a\tb\r\nc") is True
    assert pcap._is_printable_text("a\x00b") is False
    assert pcap._is_printable_text("a\x85b") is False


def test_printable_http_body_rows_carry_no_binary_key() -> None:
    request = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello"
    capture, rows = _streams_for(_tcp_stream_frames(40000, 80, request))
    findings, _objects = pcap.run_strategies(capture, rows, None)
    http_rows = [f for f in findings if f["strategy"] == "http_objects"]
    assert http_rows and http_rows[0]["value"] == "hello" and "binary" not in http_rows[0]


def test_tls_streams_skip_http_dns_and_carve_strategies() -> None:
    payload = _valid_bmp() + _valid_pe() + b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\nbody"
    hello = _client_hello("gmail.it") + payload
    for sport, dport, data in ((40000, 443, hello), (40001, 443, payload), (40002, 8443, hello)):
        capture, rows = _streams_for(_tcp_stream_frames(sport, dport, data))
        findings, objects = pcap.run_strategies(capture, rows, None)
        assert objects == []
        assert not [f for f in findings if f["strategy"] in ("carve_files", "http_objects", "dns_exfil")]


def test_non_tls_stream_still_carves_validated_objects() -> None:
    capture, rows = _streams_for(_tcp_stream_frames(40000, 9000, b"xx" + _valid_bmp()))
    _findings, objects = pcap.run_strategies(capture, rows, None)
    assert [o["kind"] for o in objects] == ["bmp"]


def test_dns_exfil_skips_binary_names_and_binary_txt() -> None:
    binary_name = _dns_ask("ab\x01c.0123456789ab.example.com")
    assert pcap.dns_exfil(binary_name, {"stream": 0}) == []
    binary_txt = _dns_reply("a.example.com", 1, [(16, b"\x0a\x01abcdef0123")])
    assert pcap.dns_exfil(binary_txt, {"stream": 0}) == []
    text_txt = _dns_reply("a.example.com", 1, [(16, b"\x0aabcdef0123")])
    assert len(pcap.dns_exfil(text_txt, {"stream": 0})) == 1


def test_summary_describes_tls_http_and_dns_in_plain_words(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pcap, "_CAPTURES", {})
    request = b"GET / HTTP/1.1\r\nHost: gmail.it\r\n\r\n"
    response = b"HTTP/1.1 301 Moved Permanently\r\nLocation: https://gmail.it/\r\n\r\n"
    frames = (
        _tcp_stream_frames(40000, 443, _client_hello("gmail.it"), b"\x16\x03\x03\x00\x04abcd")
        + _tcp_stream_frames(40001, 80, request, response, src="10.0.0.3")
        + _tcp_stream_frames(40002, 80, request, src="10.0.0.4")
        + _tcp_stream_frames(40003, 80, b"HTTP/1.1 200 OK\r\n\r\n", src="10.0.0.5")
        + _tcp_stream_frames(40004, 80, b"not http at all", src="10.0.0.6")
        + _udp_dns_frames([_dns_ask("gmail.it")])
    )
    body = _post(app_client, "s.pcap", make_pcap([(i, 0, f) for i, f in enumerate(frames)]))
    summary = body["summary"]
    assert "1 encrypted TLS conversations; server names: gmail.it." in summary
    assert any("cannot be read here" in line for line in summary)
    http_line = next(line for line in summary if "cleartext HTTP" in line)
    assert "2 cleartext HTTP exchanges" in http_line
    assert "GET gmail.it/ answered 301 Moved Permanently" in http_line
    assert any("1 distinct DNS names looked up: gmail.it." in line for line in summary)


def test_summary_names_unknown_sni_and_handles_an_empty_capture() -> None:
    app_data = b"\x17\x03\x03\x00\x04abcd"
    capture, rows = _streams_for(_tcp_stream_frames(40000, 443, app_data))
    assert "no server name (SNI) was visible" in pcap.build_summary(capture, rows)[0]
    empty, rows = _streams_for([b"junk"])
    assert pcap.build_summary(empty, rows) == [
        "No TLS, cleartext HTTP or DNS conversations were found in this capture."
    ]


def test_flag_spelled_one_byte_per_odd_ethertype_frame_is_found() -> None:
    frames: list[bytes] = []
    for char in b"flag{0n3_byt3_p3r_fr4m3}":
        frames.append(eth_frame(0x0800, bytes(40)))
        frames.append(bytes([char]) + bytes(11) + b"\xff\xff" + bytes(30))
    found = [f for f in _findings_for(frames) if f["strategy"] == "header_bytes"]
    assert [f["value"] for f in found] == ["flag{0n3_byt3_p3r_fr4m3}"]
    assert found[0]["location"] == {"packet": 1}
    assert found[0]["detail"] == "byte 0 of each frame with ethertype 0xffff"


def test_flag_spelled_through_one_header_field_of_every_frame_is_found() -> None:
    frames = [eth_frame(0x0800, bytes(5) + bytes([char]) + bytes(34)) for char in b"flag{1p_1d_ch4nn3l}"]
    found = [f for f in _findings_for(frames) if f["strategy"] == "header_bytes"]
    assert [f["value"] for f in found] == ["flag{1p_1d_ch4nn3l}"]
    assert found[0]["detail"] == "byte 19 of each frame"


def test_ordinary_frames_produce_no_header_byte_findings() -> None:
    frames = [eth_frame(0x0800, bytes([i % 251]) * 40) for i in range(200)]
    assert not [f for f in _findings_for(frames) if f["strategy"] == "header_bytes"]
