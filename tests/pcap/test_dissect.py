"""Protocol dissectors: link/IPv4/IPv6/TCP/UDP walks, sync and bounds behavior."""

from __future__ import annotations

import struct

import pytest
from _pcap_helpers import eth_frame, ipv4_packet, ipv6_packet, make_pcap, tcp_segment, udp_segment

from triage_web import pcap

# ---------------------------------------------------------------------------
# Dissection suite: the clamp/label/unwrap contracts
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("proto", "port", "expected"),
    [
        ("tcp", 53, "dns"),
        ("udp", 53, "dns"),
        ("tcp", 80, "http"),
        ("tcp", 8080, "http"),
        ("tcp", 21, "ftp"),
        ("tcp", 20, "ftp"),
        ("tcp", 23, "telnet"),
        ("tcp", 445, "smb"),
        ("tcp", 443, "tls"),
        ("tcp", 9999, "tcp"),
        ("udp", 9999, "udp"),
    ],
)
def test_port_label_matrix(proto: str, port: int, expected: str) -> None:
    assert pcap.label_port(proto, port) == expected


def test_row12_bogus_proto_bytes_count_as_other_and_never_raise() -> None:
    frames = [
        eth_frame(0x0800, ipv4_packet(137, b"\x87\x88")),  # unknown IP protocol
        eth_frame(0x0800, ipv4_packet(6, b"tooshort")),  # TCP header < 20 bytes
        eth_frame(0x0800, ipv4_packet(17, b"\x00" * 4)),  # UDP header < 8 bytes
        eth_frame(0x0806, b"arp-body"),  # non-IP ethertype
    ]
    data = make_pcap([(i, 0, f) for i, f in enumerate(frames)])
    capture = pcap.read_capture(data)  # must not raise
    assert capture.stats["dissected"] == 1  # only the l3-parsed proto-137 packet
    assert capture.stats["by_protocol"] == {"other-ip-proto": 1, "unparsed": 2, "other-l3": 1}
    d = pcap.dissect_packet(capture.packets[0], 1)
    assert d["l3"] == "ipv4"
    assert d["l4"] == "other"
    assert d["proto_note"] == "ip proto 137"
    assert d["payload"] == b"\x87\x88"
    assert pcap.dissect_packet(capture.packets[1], 1) is None
    assert pcap.dissect_packet(capture.packets[2], 1) is None
    arp = pcap.dissect_packet(capture.packets[3], 1)
    assert arp["l3"] == "other"
    assert arp["l4"] == "none"
    assert arp["proto_note"] == "ethertype 0x0806"
    assert arp["payload"] == b"arp-body"


def test_tcp_header_fields_parsed() -> None:
    seg = tcp_segment(443, 52341, 0xDEADBEEF, b"body", flags=0x12)  # SYN|ACK
    frame = eth_frame(0x0800, ipv4_packet(6, seg, src="1.2.3.4", dst="5.6.7.8"))
    capture = pcap.read_capture(make_pcap([(1, 0, frame)]))
    d = pcap.dissect_packet(capture.packets[0], 1)
    assert d["l3"] == "ipv4"
    assert d["l4"] == "tcp"
    assert d["sport"] == 443
    assert d["dport"] == 52341
    assert d["seq"] == 0xDEADBEEF
    assert d["flags_syn"] is True
    assert d["flags_fin"] is False
    assert d["payload"] == b"body"
    assert d["src"] == "1.2.3.4"
    assert d["dst"] == "5.6.7.8"


def test_tcp_lying_data_offset_clamped_to_the_segment() -> None:
    seg = tcp_segment(1234, 80, 1, b"body", data_offset=60)
    frame = eth_frame(0x0800, ipv4_packet(6, seg))
    capture = pcap.read_capture(make_pcap([(1, 0, frame)]))
    d = pcap.dissect_packet(capture.packets[0], 1)
    assert d["payload"] == b""  # clamped to the 24-byte segment, no raise


def test_udp_length_field_clamped_and_labeled() -> None:
    seg = udp_segment(5353, 5353, b"dns-payload", length=999)
    frame = eth_frame(0x0800, ipv4_packet(17, seg, src="10.0.0.9", dst="10.0.0.10"))
    capture = pcap.read_capture(make_pcap([(1, 0, frame)]))
    d = pcap.dissect_packet(capture.packets[0], 1)
    assert d["l4"] == "udp"
    assert d["payload"] == b"dns-payload"  # clamped to the bytes present
    assert pcap._labeled_proto("udp", 5353, 5353) == "udp"


def test_ipv4_lying_total_len_clamped_to_wire_bytes() -> None:
    # The header claims 30 total, the wire carries 25 → payload length 5
    # (the proven live clamp: the header is untrusted, the buffer is truth),
    # carried intact by the passthrough path.
    frame = eth_frame(0x0800, ipv4_packet(137, b"12345", total_len=30))
    capture = pcap.read_capture(make_pcap([(1, 0, frame)]))
    d = pcap.dissect_packet(capture.packets[0], 1)
    assert d is not None
    assert d["l4"] == "other"
    assert d["payload"] == b"12345"


def test_ipv4_short_and_lying_ihl_frames_return_none() -> None:
    short = eth_frame(0x0800, b"\x45\x00\x00")  # IP header < 20 bytes
    lying_ihl = eth_frame(0x0800, ipv4_packet(6, b"\xaa\xbb", ihl_byte=0x46)[:22])
    data = make_pcap([(1, 0, short), (2, 0, lying_ihl)])
    capture = pcap.read_capture(data)
    assert pcap.dissect_packet(capture.packets[0], 1) is None
    assert pcap.dissect_packet(capture.packets[1], 1) is None
    assert capture.stats["by_protocol"]["unparsed"] == 2


def test_ipv6_fixed_header_tcp_and_proto_137_passthrough() -> None:
    tcp6 = eth_frame(0x86DD, ipv6_packet(6, tcp_segment(8080, 50000, 7, b"sixbody")))
    other6 = eth_frame(0x86DD, ipv6_packet(137, b"\x01\x02"))
    data = make_pcap([(1, 0, tcp6), (2, 0, other6)])
    capture = pcap.read_capture(data)
    d = pcap.dissect_packet(capture.packets[0], 1)
    assert d["l3"] == "ipv6"
    assert d["l4"] == "tcp"
    assert d["src"] == "fd00::9"
    assert d["dst"] == "fd00::a"
    assert d["payload"] == b"sixbody"
    o = pcap.dissect_packet(capture.packets[1], 1)
    assert o["l4"] == "other"
    assert o["proto_note"] == "ip proto 137"
    assert o["payload"] == b"\x01\x02"
    assert capture.stats["by_protocol"]["other-ip-proto"] == 1


def test_ipv6_lying_payload_len_clamped() -> None:
    raw = ipv6_packet(137, b"abcd")
    lying = raw[:4] + struct.pack(">H", 100) + raw[6:]  # claims 100, wire has 4
    frame = eth_frame(0x86DD, lying)
    capture = pcap.read_capture(make_pcap([(1, 0, frame)]))
    d = pcap.dissect_packet(capture.packets[0], 1)
    assert d["l4"] == "other"
    assert d["payload"] == b"abcd"


def test_ipv6_header_shorter_than_40_bytes_returns_none() -> None:
    frame = eth_frame(0x86DD, b"\x60\x00\x00\x00\x00\x10")  # IPv6 header cut mid-way
    capture = pcap.read_capture(make_pcap([(1, 0, frame)]))
    assert pcap.dissect_packet(capture.packets[0], 1) is None
    assert capture.stats["by_protocol"]["unparsed"] == 1


def test_vlan_single_tag_and_qinq_unwrap_surface_the_inner_vlan_id() -> None:
    inner = ipv4_packet(6, tcp_segment(12345, 80, 1000, b"GET / HTTP/1.1\r\n\r\n"))
    vlan_frame = eth_frame(0x8100, struct.pack(">HH", 0x0064, 0x0800) + inner)  # vlan id 100
    qinq_frame = eth_frame(
        0x88A8,
        struct.pack(">HH", 0x0064, 0x88A8) + struct.pack(">HH", 0x00C8, 0x0800) + inner,
    )
    data = make_pcap([(1, 0, vlan_frame), (2, 0, qinq_frame)])
    capture = pcap.read_capture(data)
    assert capture.stats["dissected"] == 2
    assert capture.stats["by_protocol"]["http"] == 2
    single = pcap.dissect_packet(capture.packets[0], 1)
    assert single["vlan"] == 100
    assert single["l3"] == "ipv4"
    assert single["payload"] == b"GET / HTTP/1.1\r\n\r\n"
    double = pcap.dissect_packet(capture.packets[1], 1)
    assert double["vlan"] == 200  # the inner (QinQ) VLAN id surfaced
    assert double["payload"] == b"GET / HTTP/1.1\r\n\r\n"


def test_vlan_tag_shorter_than_4_bytes_returns_none() -> None:
    frame = eth_frame(0x8100, b"\x00\x64")  # TCI without the inner ethertype
    capture = pcap.read_capture(make_pcap([(1, 0, frame)]))
    assert pcap.dissect_packet(capture.packets[0], 1) is None
    assert capture.stats["by_protocol"]["unparsed"] == 1


def test_by_protocol_counts_by_port_label() -> None:
    http = eth_frame(0x0800, ipv4_packet(6, tcp_segment(5000, 80, 1, b"GET / HTTP/1.1\r\n\r\n")))
    dns = eth_frame(0x0800, ipv4_packet(17, udp_segment(5353, 53, b"\x00\x01")))
    plain_tcp = eth_frame(0x0800, ipv4_packet(6, tcp_segment(40000, 50000, 1, b"x")))
    data = make_pcap([(i + 1, 0, f) for i, f in enumerate([http, dns, plain_tcp])])
    capture = pcap.read_capture(data)
    assert capture.stats["dissected"] == 3
    assert capture.stats["by_protocol"] == {"http": 1, "dns": 1, "tcp": 1}


def test_frames_shorter_than_ethernet_count_as_unparsed() -> None:
    data = make_pcap([(1, 0, b"\x00" * 10)])
    capture = pcap.read_capture(data)
    assert capture.stats["by_protocol"] == {"unparsed": 1}
    assert capture.stats["dissected"] == 0


@pytest.mark.parametrize(
    ("linktype", "header"),
    [
        (113, struct.pack(">HHH8sH", 4, 1, 6, b"\x02\x00\x00\x00\x00\x02\x00\x00", 0x0800)),
        (276, struct.pack(">HHIHBB8s", 0x0800, 0, 1, 1, 4, 6, b"\x02\x00\x00\x00\x00\x02\x00\x00")),
    ],
)
def test_linux_cooked_captures_are_dissected(linktype: int, header: bytes) -> None:
    frame = header + ipv4_packet(6, tcp_segment(40000, 80, 1, b"flag{cooked}"))
    capture = pcap.read_capture(make_pcap([(1, 0, frame)], linktype=linktype))
    assert capture.stats["dissected"] == 1
    assert "dissect_note" not in capture.stats
    dissected = pcap.dissect_packet(capture.packets[0], linktype)
    assert (dissected["mac_src"], dissected["mac_dst"]) == ("02:00:00:00:00:02", "")
    assert len(pcap.build_streams(capture)) == 1
    assert [row["address"] for row in pcap.build_endpoints(capture)["macs"]] == ["02:00:00:00:00:02"]


@pytest.mark.parametrize("linktype", [113, 276])
def test_truncated_cooked_header_is_unparsed(linktype: int) -> None:
    capture = pcap.read_capture(make_pcap([(1, 0, b"\x00" * 10)], linktype=linktype))
    assert capture.stats["by_protocol"] == {"unparsed": 1}


def test_linktype_non_one_degrades_honestly() -> None:
    frame = eth_frame(0x0800, ipv4_packet(6, tcp_segment(1, 2, 3, b"x")))
    data = make_pcap([(1, 0, frame)], linktype=101)
    capture = pcap.read_capture(data)
    assert capture.linktype == 101
    assert capture.stats["dissected"] == 0
    assert capture.stats["by_protocol"] == {}
    assert "linktype 101" in capture.stats["dissect_note"]
    assert capture.packets[0].data != b""  # raw bytes preserved for the strategies
    assert pcap.dissect_packet(capture.packets[0], 101) is None
    assert pcap.build_streams(capture) == []  # no dissection → no flows
