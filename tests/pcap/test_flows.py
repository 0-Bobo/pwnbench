"""TCP/UDP flow reassembly, stream pairing and ordering."""

from __future__ import annotations

import pytest
from _pcap_helpers import eth_frame, ipv4_packet, make_pcap, tcp_segment, udp_segment

from triage_web import pcap

# ---------------------------------------------------------------------------
# Stream reassembly: SYN+1, UDP flows, caps
# ---------------------------------------------------------------------------


def test_row14_shuffled_three_segment_http_post_reassembles_byte_exact() -> None:
    def _seg_frame(seg: bytes, seq: int) -> bytes:
        return eth_frame(
            0x0800,
            ipv4_packet(6, tcp_segment(50000, 80, seq, seg), src="10.0.0.1", dst="10.0.0.2"),
        )

    seg0 = b"POST /upload HTTP/1.1\r\nHost: ctf.example\r\nContent-Length: 38\r\n\r\nflag{tcp"
    seg1 = b"_reassembly_wins_0x42}"
    seg2 = b"12345678"
    expected = seg0 + seg1 + seg2
    # seq covers the WHOLE segment (HTTP head + payload): seg0 is 72 bytes,
    # so seg1 continues at 1072 and seg2 at 1094.
    # Arrives SHUFFLED: the tail chunk first, then the head, then the middle.
    data = make_pcap(
        [
            (1, 0, _seg_frame(seg2, 1094)),
            (2, 0, _seg_frame(seg0, 1000)),
            (3, 0, _seg_frame(seg1, 1072)),
        ]
    )
    capture = pcap.read_capture(data)
    rows = pcap.build_streams(capture)
    assert len(rows) == 1
    row = rows[0]
    assert row["index"] == 0
    assert row["proto"] == "http"  # labeled by dport 80
    assert row["src"] == "10.0.0.1"
    assert row["dst"] == "10.0.0.2"
    assert row["sport"] == 50000
    assert row["dport"] == 80
    assert row["bytes"] == len(expected)
    assert row["packets"] == 3
    assert row["truncated"] is False
    material = capture.stats["_stream_material"][0]
    assert material["data"] == expected  # byte-exact through the shuffled arrival
    assert b"flag{tcp_reassembly_wins_0x42}" in expected
    assert material["endpoints"] == [["10.0.0.1", 50000, "10.0.0.2", 80]]


def test_row15_retransmitted_segments_dedup_without_duplicated_bytes() -> None:
    def _seg_frame(seg: bytes, seq: int) -> bytes:
        return eth_frame(
            0x0800,
            ipv4_packet(6, tcp_segment(51000, 21, seq, seg), src="10.0.0.5", dst="10.0.0.6"),
        )

    data = make_pcap(
        [
            (1, 0, _seg_frame(b"flag{dup", 100)),
            (2, 0, _seg_frame(b"flag{dup", 100)),  # retransmission: same offsets
            (3, 0, _seg_frame(b"_test}", 108)),
        ]
    )
    capture = pcap.read_capture(data)
    rows = pcap.build_streams(capture)
    assert len(rows) == 1
    assert rows[0]["proto"] == "ftp"  # dport 21
    assert rows[0]["bytes"] == 14  # 14, not 22, the dict merge IS the dedup
    assert rows[0]["packets"] == 3
    assert capture.stats["_stream_material"][0]["data"] == b"flag{dup_test}"


def test_syn_then_data_seeds_from_the_first_data_segment_not_the_syn_seq() -> None:
    syn = eth_frame(0x0800, ipv4_packet(6, tcp_segment(40000, 80, 1000, b"", flags=0x02)))
    payload = b"flag{syn_plus_one}"
    data_seg = eth_frame(0x0800, ipv4_packet(6, tcp_segment(40000, 80, 1001, payload)))
    capture = pcap.read_capture(make_pcap([(1, 0, syn), (2, 0, data_seg)]))
    rows = pcap.build_streams(capture)
    assert len(rows) == 1
    # Seeding from the SYN's own seq (1000) would shift everything one byte.
    assert capture.stats["_stream_material"][0]["data"] == payload
    assert rows[0]["packets"] == 2


def test_syn_only_direction_anchors_base_at_syn_plus_one() -> None:
    syn = eth_frame(0x0800, ipv4_packet(6, tcp_segment(40001, 22, 5000, b"", flags=0x02)))
    capture = pcap.read_capture(make_pcap([(1, 0, syn)]))
    rows = pcap.build_streams(capture)
    assert len(rows) == 1
    assert rows[0]["bytes"] == 0
    assert capture.stats["_stream_material"][0]["data"] == b""


def test_pure_ack_fin_direction_yields_empty_bytes() -> None:
    finack = eth_frame(0x0800, ipv4_packet(6, tcp_segment(40002, 23, 7000, b"", flags=0x11)))
    capture = pcap.read_capture(make_pcap([(1, 0, finack)]))
    rows = pcap.build_streams(capture)
    assert rows[0]["bytes"] == 0


def test_udp_flows_group_across_both_directions_and_label_ports() -> None:
    dns_q = udp_segment(5353, 53, b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00")
    dns_r = udp_segment(53, 5353, b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00")
    echo_a = udp_segment(7777, 8888, b"ping")
    echo_b = udp_segment(8888, 7777, b"pong")
    frames = [
        eth_frame(0x0800, ipv4_packet(17, dns_q, src="10.1.0.1", dst="10.1.0.2")),
        eth_frame(0x0800, ipv4_packet(17, dns_r, src="10.1.0.2", dst="10.1.0.1")),
        eth_frame(0x0800, ipv4_packet(17, echo_a, src="10.2.0.1", dst="10.2.0.2")),
        eth_frame(0x0800, ipv4_packet(17, echo_b, src="10.2.0.2", dst="10.2.0.1")),
    ]
    data = make_pcap([(i + 1, 0, f) for i, f in enumerate(frames)])
    capture = pcap.read_capture(data)
    rows = pcap.build_streams(capture)
    assert len(rows) == 2  # 4 packets -> 2 conversations, each listing both endpoints
    assert rows[0]["proto"] == "dns"  # labeled by the well-known port
    assert rows[0]["packets"] == 2
    assert rows[1]["proto"] == "udp"
    assert rows[1]["packets"] == 2
    assert rows[1]["bytes"] == 8  # ping + pong
    material = capture.stats["_stream_material"]
    assert material[0]["data"] == dns_q[8:] + dns_r[8:]  # first-seen direction first
    assert [tuple(e) for e in material[0]["endpoints"]] == [
        ("10.1.0.1", 5353, "10.1.0.2", 53),
        ("10.1.0.2", 53, "10.1.0.1", 5353),
    ]


def test_max_stream_bytes_cap_wins_over_data(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap, "MAX_STREAM_BYTES", 8)
    payload = b"flag{stream_cap_wins_over_data_0x33}"
    seg = eth_frame(0x0800, ipv4_packet(6, tcp_segment(40000, 9000, 100, payload)))
    capture = pcap.read_capture(make_pcap([(1, 0, seg)]))
    rows = pcap.build_streams(capture)
    assert rows[0]["bytes"] == 8
    assert rows[0]["truncated"] is True
    material = capture.stats["_stream_material"][0]
    assert material["truncated_by_cap"] is True
    assert material["data"] == payload[:8]


def test_http_flow_ended_mid_body_flags_truncated() -> None:
    request = b"POST /x HTTP/1.1\r\nContent-Length: 100\r\n\r\nonly-ten"
    seg = eth_frame(0x0800, ipv4_packet(6, tcp_segment(5000, 80, 1, request)))
    capture = pcap.read_capture(make_pcap([(1, 0, seg)]))
    rows = pcap.build_streams(capture)
    assert rows[0]["truncated"] is True  # Content-Length 100 > the 8 received
    assert rows[0]["bytes"] == len(request)
    assert capture.stats["_stream_material"][0]["truncated_by_cap"] is False


def test_max_streams_bounds_the_flow_table(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap, "MAX_STREAMS", 1)
    frames = [
        eth_frame(0x0800, ipv4_packet(6, tcp_segment(50000, 80, 1, b"hi"), src="10.0.0.1", dst="10.0.0.2")),
        eth_frame(0x0800, ipv4_packet(6, tcp_segment(50001, 8080, 1, b"ho"), src="10.0.0.3", dst="10.0.0.4")),
    ]
    data = make_pcap([(i + 1, 0, f) for i, f in enumerate(frames)])
    capture = pcap.read_capture(data)
    rows = pcap.build_streams(capture)
    assert len(rows) == 1  # the second conversation is counted, not stored
    assert capture.stats["excess_streams"] == 1
    assert rows[0]["dport"] == 80
