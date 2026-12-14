"""pcap/pcapng byte-level readers: SHB/IDB parsing, option walking, EPB bounds, error paths."""

from __future__ import annotations

import struct

import pytest
from _pcap_helpers import epb, idb, make_pcap, make_pcapng, shb

from triage_web import pcap


def _lying_epb() -> bytes:
    """EPB declaring captured_len 0xFFFFFFFF while its body carries 8 bytes."""
    body = (
        struct.pack("<III", 0, 0, 0)  # interface_id, ts_high, ts_low
        + struct.pack("<II", 0xFFFFFFFF, 10)  # captured_len (lying), original_len
        + b"12345678"
    )
    total = 8 + len(body) + 4
    return struct.pack("<II", 0x00000006, total) + body + struct.pack("<I", total)


# ---------------------------------------------------------------------------
# detect_capture_kind: the seven-way magic matrix
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("head", "expected"),
    [
        (b"\xd4\xc3\xb2\xa1", "pcap"),  # LE, microseconds
        (b"\xa1\xb2\xc3\xd4", "pcap"),  # BE, microseconds
        (b"\x4d\x3c\xb2\xa1", "pcap"),  # LE, nanoseconds
        (b"\xa1\xb2\x3c\x4d", "pcap"),  # BE, nanoseconds
        (b"\x0a\x0d\x0d\x0a", "pcapng"),  # SHB type code (endian-neutral)
        (b"hello world", "unknown"),
        (b"\x7fELF\x02\x01\x01", "unknown"),  # an ELF is not a capture
    ],
)
def test_detect_capture_kind_matrix(head: bytes, expected: str) -> None:
    assert pcap.detect_capture_kind(head) == expected


# ---------------------------------------------------------------------------
# read_global_header: short buffers and unknown magic raise
# ---------------------------------------------------------------------------


def test_read_global_header_rejects_a_short_buffer() -> None:
    with pytest.raises(pcap.PcapFormatError):
        pcap.read_global_header(b"\xd4\xc3\xb2\xa1" + b"\x00" * 10)


def test_read_global_header_rejects_an_unknown_magic() -> None:
    with pytest.raises(pcap.PcapFormatError):
        pcap.read_global_header(b"\x12\x34\x56\x78" + b"\x00" * 20)


# ---------------------------------------------------------------------------
# Classic pcap suite
# ---------------------------------------------------------------------------


def test_row1_le_microsecond_pcap_two_packets() -> None:
    payload_a = b"GET / HTTP/1.1\r\n\r\n"
    payload_b = b"HTTP/1.1 200 OK\r\n\r\nflag{container_ok}"
    data = make_pcap([(1700000000, 500000, payload_a), (1700000001, 750000, payload_b)])
    capture = pcap.read_capture(data)
    assert capture.format == "pcap"
    assert capture.version == (2, 4)
    assert capture.endian == "<"
    assert capture.resolution == 1_000_000
    assert capture.linktype == 1
    assert capture.snaplen == 65535
    assert len(capture.packets) == 2
    assert capture.stats["packets"] == 2
    assert capture.stats["truncated_records"] == 0
    assert capture.stats["bounded_stops"] == []
    pkt = capture.packets[0]
    assert pkt.index == 0
    assert pkt.ts == 1700000000.5
    assert pkt.incl_len == pkt.orig_len == len(payload_a)
    assert pkt.truncated is False
    assert pkt.data == payload_a
    assert capture.packets[1].index == 1
    assert capture.packets[1].ts == 1700000001.75
    assert capture.packets[1].data == payload_b


def test_row2_be_written_pcap_selects_big_endian() -> None:
    # The on-disk magic a1 b2 c3 d4 drives the ">" selection, the parser
    # unpacks the global header and every record header big-endian.
    data = make_pcap([(1700000000, 1, b"be-payload")], endian=">")
    capture = pcap.read_capture(data)
    assert capture.endian == ">"
    assert capture.version == (2, 4)
    assert capture.resolution == 1_000_000
    assert len(capture.packets) == 1
    assert capture.packets[0].data == b"be-payload"


def test_row3_nanosecond_magic_selects_1e9_resolution() -> None:
    data = make_pcap([(1700000000, 123456789, b"ns-payload")], resolution="ns")
    capture = pcap.read_capture(data)
    assert capture.resolution == 1_000_000_000
    # 123456789 ns past the second: the 1e9 divisor, not 1e6.
    assert capture.packets[0].ts == pytest.approx(1700000000.1234567)


def test_row4_snaplen_cut_record_surfaces_orig_len() -> None:
    data = make_pcap([(1700000000, 0, b"\x11" * 40, 160)])
    capture = pcap.read_capture(data)
    pkt = capture.packets[0]
    assert pkt.truncated is True
    assert pkt.incl_len == 40
    assert pkt.orig_len == 160
    assert capture.stats["truncated_records"] == 1


def test_row5_file_cut_mid_record_stops_gracefully() -> None:
    full = make_pcap([(1, 0, b"\x22" * 40), (2, 0, b"\x33" * 40)])
    capture = pcap.read_capture(full[:-10])
    # Everything before the cut stays usable; the truncation is reported.
    assert len(capture.packets) == 1
    assert capture.packets[0].data == b"\x22" * 40
    assert len(capture.stats["bounded_stops"]) == 1
    assert "truncated final record" in capture.stats["bounded_stops"][0]


# ---------------------------------------------------------------------------
# pcapng suite
# ---------------------------------------------------------------------------


def test_row6_shb_idb_epb_minimal_pcapng_with_pad_to_4() -> None:
    data = make_pcapng(
        [
            shb(),
            idb(),
            epb(0, 1700000000123456, b"12345"),  # 5-byte payload -> 3 pad bytes
            epb(0, 1700000002234567, b"abcdefgh"),  # parses fine after the padded block
        ]
    )
    capture = pcap.read_capture(data)
    assert capture.format == "pcapng"
    assert capture.version == (1, 0)
    assert capture.endian == "<"
    assert capture.resolution == 1_000_000
    assert capture.linktype == 1
    assert capture.snaplen == 65535
    assert len(capture.packets) == 2
    assert capture.packets[0].data == b"12345"  # pad bytes never reach Packet.data
    assert capture.packets[1].data == b"abcdefgh"
    assert capture.packets[0].ts == pytest.approx(1700000000.123456)
    assert capture.stats["skipped_blocks"] == 0
    assert capture.stats["bounded_stops"] == []


def test_row7_be_shb_selects_big_endian_section() -> None:
    data = make_pcapng([shb(endian=">"), idb(endian=">"), epb(0, 1700000001000000, b"be", endian=">")])
    capture = pcap.read_capture(data)
    assert capture.endian == ">"
    assert capture.version == (1, 0)
    assert capture.packets[0].data == b"be"


def test_row8_pcapng_truncated_final_block_stops_gracefully() -> None:
    data = make_pcapng([shb(), idb(), epb(0, 1, b"good")])
    # A final block header declaring 1000 bytes with only 8 following.
    data += struct.pack("<II", 0x00000006, 1000) + b"\x00" * 8
    capture = pcap.read_capture(data)
    assert len(capture.packets) == 1
    assert capture.packets[0].data == b"good"
    assert "truncated final block" in capture.stats["bounded_stops"][0]


def test_row9_pcapng_two_idbs_register_both_interfaces() -> None:
    data = make_pcapng(
        [
            shb(),
            idb(linktype=1, snaplen=65535),
            idb(linktype=101, snaplen=262144),
            epb(0, 1, b"iface-zero"),
            epb(1, 2, b"iface-one"),
        ]
    )
    capture = pcap.read_capture(data)
    assert capture.linktype == 1  # the FIRST IDB drives capture-level identity
    assert capture.snaplen == 65535
    assert capture.stats["interfaces"] == [
        {"linktype": 1, "snaplen": 65535},
        {"linktype": 101, "snaplen": 262144},
    ]
    assert capture.stats["interface_packets"] == {0: 1, 1: 1}
    assert [p.data for p in capture.packets] == [b"iface-zero", b"iface-one"]


# ---------------------------------------------------------------------------
# Hostile-container suite + pcapng structure defenses
# ---------------------------------------------------------------------------


def test_row10_lying_incl_len_bounded_stops_at_the_per_packet_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap, "MAX_PACKET_BYTES", 64)
    prior = b"first-packet-payload"
    lying = struct.pack("<IIII", 2, 0, 0xFFFFFFFF, 0xFFFFFFFF) + b"A" * 10
    data = make_pcap([(1, 0, prior)]) + lying
    capture = pcap.read_capture(data)
    assert [p.data for p in capture.packets] == [prior]
    assert len(capture.stats["bounded_stops"]) == 1
    assert "MAX_PACKET_BYTES" in capture.stats["bounded_stops"][0]


def test_row11_zero_length_record_skips_cleanly() -> None:
    data = make_pcap([(1, 0, b""), (2, 0, b"real")])
    capture = pcap.read_capture(data)
    assert capture.stats["skipped_records"] == 1
    assert [p.data for p in capture.packets] == [b"real"]
    assert capture.stats["bounded_stops"] == []


def test_row13_packet_count_blowup_stops_at_max_packets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap, "MAX_PACKETS", 5)
    data = make_pcap([(i, 0, b"payload-%d" % i) for i in range(20)])
    capture = pcap.read_capture(data)
    assert len(capture.packets) == 5
    assert len(capture.stats["bounded_stops"]) == 1
    assert "MAX_PACKETS" in capture.stats["bounded_stops"][0]


def test_non_capture_magic_raises_via_read_capture() -> None:
    for head in (b"hello world", b"\x7fELF" + b"\x00" * 40):
        with pytest.raises(pcap.PcapFormatError) as exc:
            pcap.read_capture(head)
        assert "not a pcap/pcapng capture" in str(exc.value)


def test_pcapng_with_an_invalid_byte_order_magic_raises() -> None:
    garbage = b"\x0a\x0d\x0d\x0a" + struct.pack("<I", 28) + b"\xde\xad\xbe\xef" + b"\x00" * 16
    with pytest.raises(pcap.PcapFormatError):
        pcap.read_capture(garbage)


def test_pcapng_trailer_mismatch_raises() -> None:
    data = make_pcapng([shb(), idb(), epb(0, 1000, b"payload")])
    corrupted = data[:-4] + struct.pack("<I", 0x99999999)
    with pytest.raises(pcap.PcapFormatError):
        pcap.read_capture(corrupted)


def test_pcapng_block_below_the_type_minimum_bounded_stops() -> None:
    data = make_pcapng([shb(), idb(), epb(0, 1, b"ok")])
    # A trailing EPB header declaring total 20, below the EPB minimum of 32,
    # must stop the walk instead of slicing into garbage fields.
    data += struct.pack("<II", 0x00000006, 20) + b"\x00" * 32
    capture = pcap.read_capture(data)
    assert len(capture.packets) == 1
    assert "truncated final block" in capture.stats["bounded_stops"][0]


def test_pcapng_lying_captured_len_clamped_and_walk_stays_synchronized() -> None:
    data = make_pcapng([shb(), idb(), _lying_epb(), epb(0, 5, b"after")])
    capture = pcap.read_capture(data)
    assert len(capture.packets) == 2
    assert capture.packets[0].data == b"12345678"
    assert capture.packets[0].truncated is True
    assert any("captured_len" in note for note in capture.stats["bounded_stops"])
    # The walk advanced by the declared block_total, so the next block parses.
    assert capture.packets[1].data == b"after"


def test_pcapng_unknown_block_types_are_skipped_with_a_counter() -> None:
    nrb = struct.pack("<II", 0x00000004, 16) + b"\x00" * 4 + struct.pack("<I", 16)
    data = make_pcapng([shb(), nrb, idb(), epb(0, 1, b"payload")])
    capture = pcap.read_capture(data)
    assert capture.stats["skipped_blocks"] == 1
    assert len(capture.packets) == 1
    assert capture.linktype == 1


def test_pcapng_epb_count_is_bounded_by_max_packets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap, "MAX_PACKETS", 2)
    data = make_pcapng([shb(), idb()] + [epb(0, i, b"pkt") for i in range(3)])
    capture = pcap.read_capture(data)
    assert len(capture.packets) == 2
    assert "MAX_PACKETS" in capture.stats["bounded_stops"][0]
