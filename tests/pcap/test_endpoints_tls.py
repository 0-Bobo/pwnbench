"""Endpoint tables and TLS SNI labeling plus DNS stream decode."""

from __future__ import annotations

import ipaddress
import struct

import pytest
from _pcap_helpers import (
    _arp_frame,
    _client_hello,
    _dns_ask,
    _dns_reply,
    _post,
    _streams_for,
    _tcp_stream_frames,
    _udp_dns_frames,
    eth_frame,
    ipv4_packet,
    make_pcap,
    tcp_segment,
    udp_segment,
)
from fastapi.testclient import TestClient

from triage_web import pcap


def _frame_between(src_mac: bytes, dst_mac: bytes, src: str, dst: str, payload: bytes = b"") -> bytes:
    return (
        dst_mac
        + src_mac
        + struct.pack(">H", 0x0800)
        + ipv4_packet(6, tcp_segment(1000, 2000, 1, payload), src=src, dst=dst)
    )


def test_endpoints_exact_counts_and_bytes_desc_order(app_client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap, "_CAPTURES", {})
    mac_a, mac_b, mac_c = b"\x0a" * 6, b"\x0b" * 6, b"\x0c" * 6
    big = _frame_between(mac_a, mac_b, "10.0.0.1", "10.0.0.2", b"X" * 100)
    small = _frame_between(mac_c, mac_b, "10.0.0.3", "10.0.0.2")
    body = _post(app_client, "e.pcap", make_pcap([(1, 0, big), (2, 0, small), (3, 0, small), (4, 0, b"junk")]))
    endpoints = body["endpoints"]
    assert endpoints["macs"] == [
        {"address": "0b:0b:0b:0b:0b:0b", "packets": 3, "bytes": len(big) + 2 * len(small)},
        {"address": "0a:0a:0a:0a:0a:0a", "packets": 1, "bytes": len(big)},
        {"address": "0c:0c:0c:0c:0c:0c", "packets": 2, "bytes": 2 * len(small)},
    ]
    assert [row["address"] for row in endpoints["ips"]] == ["10.0.0.2", "10.0.0.1", "10.0.0.3"]
    assert endpoints["ips"][0]["packets"] == 3
    assert endpoints["excess_macs"] == endpoints["excess_ips"] == 0


def test_endpoints_count_arp_sender_and_target_addresses() -> None:
    capture = pcap.read_capture(make_pcap([(1, 0, _arp_frame(b"\xaa" * 6, bytes([1, 3, 3, 7])))]))
    endpoints = pcap.build_endpoints(capture)
    assert {row["address"] for row in endpoints["ips"]} >= {"1.3.3.7"}
    assert any(row["address"] == "aa:aa:aa:aa:aa:aa" for row in endpoints["macs"])


def test_endpoint_cap_drops_later_addresses_and_notes_the_excess(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap, "MAX_ENDPOINTS", 2)
    frames = [
        _frame_between(b"\x01" * 6, b"\x02" * 6, "10.0.0.1", "10.0.0.2"),
        _frame_between(b"\x03" * 6, b"\x04" * 6, "10.0.0.3", "10.0.0.4"),
    ]
    capture = pcap.read_capture(make_pcap([(i, 0, f) for i, f in enumerate(frames)]))
    endpoints = pcap.build_endpoints(capture)
    assert len(endpoints["macs"]) == 2 and len(endpoints["ips"]) == 2
    assert endpoints["excess_macs"] == 2 and endpoints["excess_ips"] == 2
    assert capture.stats["excess_endpoints"] == {"macs": 2, "ips": 2}


def test_endpoints_of_garbage_frames_are_empty() -> None:
    capture = pcap.read_capture(make_pcap([(1, 0, b"x"), (2, 0, b"yy")]))
    assert pcap.build_endpoints(capture) == {"macs": [], "ips": [], "excess_macs": 0, "excess_ips": 0}


def test_client_hello_sni_is_found_by_the_walk_not_an_offset() -> None:
    plain = _client_hello("challs.example.com")
    with_session = _client_hello("challs.example.com", session_id=b"S" * 32, leading_extension=True)
    assert pcap._client_hello_sni(plain) == "challs.example.com"
    assert pcap._client_hello_sni(with_session) == "challs.example.com"
    assert plain.find(b"challs") != with_session.find(b"challs")


def test_443_client_hello_row_is_tls_with_sni() -> None:
    _capture, rows = _streams_for(_tcp_stream_frames(40000, 443, _client_hello("challs.example.com")))
    assert rows[0]["tls"] is True and rows[0]["sni"] == "challs.example.com"


def test_app_data_only_head_on_443_is_tls_without_sni_and_off_443_is_unlabeled() -> None:
    app_data = b"\x17\x03\x03" + struct.pack(">H", 4) + b"abcd"
    _c, rows = _streams_for(_tcp_stream_frames(40000, 443, app_data))
    assert rows[0]["tls"] is True and rows[0]["sni"] is None
    _c, rows = _streams_for(_tcp_stream_frames(40000, 8443, app_data))
    assert rows[0]["tls"] is False and rows[0]["sni"] is None


def test_client_hello_on_8443_is_labeled_by_the_walk_and_http_is_not_tls() -> None:
    _c, rows = _streams_for(_tcp_stream_frames(40000, 8443, _client_hello("alt.example.org")))
    assert rows[0]["tls"] is True and rows[0]["sni"] == "alt.example.org"
    _c, rows = _streams_for(_tcp_stream_frames(40000, 80, b"GET / HTTP/1.1\r\n\r\n"))
    assert rows[0]["tls"] is False and rows[0]["sni"] is None


def test_udp_flows_are_never_tls_labeled() -> None:
    frame = eth_frame(0x0800, ipv4_packet(17, udp_segment(40000, 443, _client_hello("quic.example"))))
    _c, rows = _streams_for([frame])
    assert rows[0]["tls"] is False


def test_hostile_client_hello_prefixes_never_raise() -> None:
    hello = _client_hello("challs.example.com", session_id=b"S" * 8)
    for length in range(len(hello)):
        result = pcap._client_hello_sni(hello[:length])
        assert result is None or result == "challs.example.com"
    assert pcap._client_hello_sni(_client_hello(None)) is None
    assert pcap._client_hello_sni(_client_hello("x.example", name_type=1)) is None
    assert pcap._client_hello_sni(b"\x16\x03\x01" * 40) is None


def test_tls_labels_do_not_change_findings() -> None:
    frames = _tcp_stream_frames(40000, 443, _client_hello("challs.example.com") + b"flag{tls_visible}")
    capture, rows = _streams_for(frames)
    findings, _objects = pcap.run_strategies(capture, rows, None)
    assert [f["value"] for f in findings if f["strategy"] == "plaintext"] == ["flag{tls_visible}"]


def test_decode_dns_stream_renders_queries_and_typed_answers() -> None:
    ptr_rdata = b"\x03ptr\xc0\x0c"
    messages = _dns_ask("pwn.flag.org", 1) + _dns_reply(
        "pwn.flag.org",
        2,
        [
            (1, bytes([1, 2, 3, 4])),
            (28, ipaddress.IPv6Address("fd00::1").packed),
            (5, ptr_rdata),
            (16, b"\x03abc\x02de"),
            (99, b"\x01\x02"),
            (1, b"\x01"),
        ],
    )
    decoded = pcap.decode_dns_stream(messages)
    assert decoded["truncated"] is False
    assert decoded["messages"][0] == {"id": 1, "queries": ["pwn.flag.org"], "answers": []}
    answers = decoded["messages"][1]["answers"]
    assert [(a["type_name"], a["rdata"]) for a in answers] == [
        ("A", "1.2.3.4"),
        ("AAAA", "fd00::1"),
        ("CNAME", "ptr.pwn.flag.org"),
        ("TXT", "abc de"),
        ("type 99", "0102"),
        ("A", "01"),
    ]
    assert decoded["names"][0] == "pwn.flag.org"


def test_decode_dns_stream_stays_in_sync_across_edns_and_authority_records() -> None:
    flag_name = "flag{L3aRn1N9_4b0uT_F1lter5_1P_DN5_f1lt3r}"
    stream = (
        _dns_ask("a.example.com", 1, extra_additional=True)
        + _dns_reply("a.example.com", 2, [(1, bytes([9, 9, 9, 9]))], authority=True)
        + _dns_ask(flag_name, 3)
    )
    decoded = pcap.decode_dns_stream(stream)
    assert [m["id"] for m in decoded["messages"]] == [1, 2, 3]
    assert flag_name in decoded["names"]


def test_decode_dns_stream_garbage_and_truncated_authority_do_not_raise() -> None:
    assert pcap.decode_dns_stream(b"\x16\x03\x01" * 20) is None
    cut = _dns_reply("a.example.com", 2, [(1, bytes([9, 9, 9, 9]))], authority=True)
    assert pcap.decode_dns_stream(cut[:-14]) is not None
    assert pcap.decode_dns_stream(cut[:-3]) is not None
    no_records = struct.pack(">HHHHHH", 1, 0, 0, 0, 5, 0)
    assert pcap.decode_dns_stream(no_records) is not None


def test_decode_dns_stream_caps_messages(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap, "MAX_DNS_MESSAGES", 3)
    decoded = pcap.decode_dns_stream(b"".join(_dns_ask(f"h{i}.example.com", i) for i in range(5)))
    assert len(decoded["messages"]) == 3 and decoded["truncated"] is True


def test_dns_stream_route_returns_decode_alongside_raw_text(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pcap, "_CAPTURES", {})
    flag_name = "flag{L3aRn1N9_4b0uT_F1lter5_1P_DN5_f1lt3r}"
    frames = _udp_dns_frames([_dns_ask("pwn.flag.org", 1), _dns_ask(flag_name, 2)])
    body = _post(app_client, "d.pcap", make_pcap([(i, 0, f) for i, f in enumerate(frames)]))
    stream = app_client.get(f"/api/pcap/stream/{body['capture_id']}/0").json()
    assert stream["dns"]["names"] == ["pwn.flag.org", flag_name]
    assert "pwn" in stream["text"]


def test_non_dns_port_and_garbage_on_53_yield_no_dns() -> None:
    capture, _rows = _streams_for(_udp_dns_frames([_dns_ask("a.example.com")], dport=5353))
    assert capture.stats["_stream_material"][0]["dns"] is None
    capture, _rows = _streams_for(_udp_dns_frames([b"\x16\x03\x01" * 30]))
    assert capture.stats["_stream_material"][0]["dns"] is None


def test_flag_split_across_labels_surfaces_via_the_decoded_names(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pcap, "_CAPTURES", {})
    name = "flag{ab.cdefghijk}"
    frames = _udp_dns_frames([_dns_ask(name)])
    capture, rows = _streams_for(frames)
    findings, _objects = pcap.run_strategies(capture, rows, None)
    plaintext = [f for f in findings if f["strategy"] == "plaintext"]
    assert [f["value"] for f in plaintext] == [name]
    verified, _objects = pcap.run_strategies(capture, rows, "^flag{.*}$")
    assert len([f for f in verified if f["strategy"] == "plaintext"]) == 1
    assert verified[0]["confidence"] == "verified"


def test_single_label_flag_name_is_not_double_counted() -> None:
    name = "flag{L3aRn1N9_4b0uT_F1lter5_1P_DN5_f1lt3r}"
    capture, rows = _streams_for(_udp_dns_frames([_dns_ask(name)]))
    findings, _objects = pcap.run_strategies(capture, rows, None)
    plaintext = [f for f in findings if f["strategy"] == "plaintext"]
    assert len(plaintext) == 1 and plaintext[0]["count"] == 1
