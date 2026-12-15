"""Frame builders and capture fixtures shared by pcap test modules."""

from __future__ import annotations

import ipaddress
import struct

import pytest
from fastapi.testclient import TestClient

from triage_web import pcap

# ---------------------------------------------------------------------------
# Inline fixture builders (the exact byte layouts)
# ---------------------------------------------------------------------------


def make_pcap(
    packets: list[tuple],
    linktype: int = 1,
    endian: str = "<",
    resolution: str = "us",
    snaplen: int = 65535,
) -> bytes:
    """Assemble classic pcap bytes: 24-byte global header + 16-byte record
    headers + payloads, no inter-record padding. Each packet item is
    (ts_sec, ts_frac, wire_bytes[, orig_len]); the magic choice encodes
    endianness and us/ns resolution exactly per the proven table."""
    magic = 0xA1B2C3D4 if resolution == "us" else 0xA1B23C4D
    out = bytearray(struct.pack(endian + "I", magic))
    out += struct.pack(endian + "HHiIII", 2, 4, 0, 0, snaplen, linktype)
    for item in packets:
        ts_sec, ts_frac, wire = item[0], item[1], item[2]
        orig_len = item[3] if len(item) > 3 else len(wire)
        out += struct.pack(endian + "IIII", ts_sec, ts_frac, len(wire), orig_len)
        out += wire
    return bytes(out)


def shb(endian: str = "<", section_length: int = -1) -> bytes:
    """Section Header Block: endian-neutral type code + byte-order magic body."""
    body = (
        struct.pack(endian + "I", 0x1A2B3C4D)
        + struct.pack(endian + "HH", 1, 0)
        + struct.pack(endian + "q", section_length)
    )
    total = 8 + len(body) + 4
    return b"\x0a\x0d\x0d\x0a" + struct.pack(endian + "I", total) + body + struct.pack(endian + "I", total)


def idb(linktype: int = 1, endian: str = "<", snaplen: int = 65535) -> bytes:
    """Interface Description Block: linktype u16 + reserved u16 + snaplen u32."""
    body = struct.pack(endian + "HHI", linktype, 0, snaplen)
    total = 8 + len(body) + 4
    return (
        struct.pack(endian + "I", 0x00000001)
        + struct.pack(endian + "I", total)
        + body
        + struct.pack(endian + "I", total)
    )


def comment_option(text: str, endian: str = "<", end: bool = True) -> bytes:
    raw = text.encode()
    pad = b"\x00" * ((4 - len(raw) % 4) % 4)
    option = struct.pack(endian + "HH", 1, len(raw)) + raw + pad
    return option + (struct.pack(endian + "HH", 0, 0) if end else b"")


def epb(
    iface_id: int,
    ts: int,
    wire_bytes: bytes,
    endian: str = "<",
    orig_len: int | None = None,
    options: bytes = b"",
) -> bytes:
    """Enhanced Packet Block: interface_id, 64-bit timestamp, captured_len,
    original_len, payload padded to a 4-byte boundary, trailer == header."""
    orig = len(wire_bytes) if orig_len is None else orig_len
    pad_len = (4 - len(wire_bytes) % 4) % 4
    body = (
        struct.pack(endian + "I", iface_id)
        + struct.pack(endian + "II", ts >> 32, ts & 0xFFFFFFFF)
        + struct.pack(endian + "II", len(wire_bytes), orig)
        + wire_bytes
        + b"\x00" * pad_len
        + options
    )
    total = 8 + len(body) + 4
    return (
        struct.pack(endian + "I", 0x00000006)
        + struct.pack(endian + "I", total)
        + body
        + struct.pack(endian + "I", total)
    )


def make_pcapng(blocks: list[bytes]) -> bytes:
    """Concatenate block builder output into a pcapng byte stream."""
    return b"".join(blocks)


# ---------------------------------------------------------------------------
# Dissection: Ethernet/VLAN/IPv4/IPv6/TCP/UDP frame helpers
# (proven layouts, built inline like every fixture here)
# ---------------------------------------------------------------------------


def _ipv4_bytes(addr: str) -> bytes:
    return bytes(int(part) for part in addr.split("."))


def eth_frame(ethertype: int, payload: bytes) -> bytes:
    """Ethernet II: dst MAC 6 + src MAC 6 + ethertype 2 + payload."""
    return b"\x02\x00\x00\x00\x00\x01" + b"\x02\x00\x00\x00\x00\x02" + struct.pack(">H", ethertype) + payload


def ipv4_packet(
    proto: int,
    payload: bytes,
    src: str = "10.0.0.1",
    dst: str = "10.0.0.2",
    total_len: int | None = None,
    ihl_byte: int = 0x45,
) -> bytes:
    tl = 20 + len(payload) if total_len is None else total_len
    header = struct.pack(
        ">BBHHHBBH4s4s",
        ihl_byte,
        0,
        tl,
        0x1234,
        0x4000,
        64,
        proto,
        0,
        _ipv4_bytes(src),
        _ipv4_bytes(dst),
    )
    return header + payload


def ipv6_packet(next_header: int, payload: bytes, src: str = "fd00::9", dst: str = "fd00::a") -> bytes:
    header = struct.pack(
        ">IHBB16s16s",
        0x60000000,
        len(payload),
        next_header,
        64,
        ipaddress.IPv6Address(src).packed,
        ipaddress.IPv6Address(dst).packed,
    )
    return header + payload


def tcp_segment(sport: int, dport: int, seq: int, payload: bytes, data_offset: int = 20, flags: int = 0x18) -> bytes:
    return (
        struct.pack(">HHII", sport, dport, seq, 0)
        + struct.pack(">BBHHH", (data_offset // 4) << 4, flags, 8192, 0, 0)
        + payload
    )


def udp_segment(sport: int, dport: int, payload: bytes, length: int | None = None) -> bytes:
    ln = 8 + len(payload) if length is None else length
    return struct.pack(">HHHH", sport, dport, ln, 0) + payload


# ---------------------------------------------------------------------------
# Flag hunting: the six ranked strategies, the flag_matches port and the
# run_strategies orchestration/ranking. Attack/grading pairs and the parity
# matrix live in test_attack_end_to_end.py; the staged extract handoff in
# test_extract_route.py.
# ---------------------------------------------------------------------------

_B64_FLAG_TOKEN = b"ZmxhZ3tiNjRfYmxvYl91bmRlY29kZWRfbGF5ZXJ9"
_B64_FLAG_DECODED = b"flag{b64_blob_undecoded_layer}"
_HEX_FLAG_TOKEN = b"464c41477b6865785f656e636f6465645f6c617965727d"
_HEX_FLAG_DECODED = b"FLAG{hex_encoded_layer}"
_ANCHOR_PATTERN = "^flag\\{[a-z0-9_]+\\}$"


def _frames_capture(frames: list[bytes]) -> bytes:
    return make_pcap([(i + 1, 0, f) for i, f in enumerate(frames)])


def _stream_frame(sport: int, payload: bytes, src: str = "10.0.0.1") -> bytes:
    """One single-segment TCP stream frame on port 80 (the http label)."""
    return eth_frame(0x0800, ipv4_packet(6, tcp_segment(sport, 80, 1, payload), src=src, dst="10.0.0.2"))


def _png_bytes() -> bytes:
    return (
        b"\x89PNG\r\n\x1a\n"
        + b"\x00\x00\x00\x0dIHDR"
        + b"palette-data!"
        + b"\x00\x00\x00\x00IEND"
        + b"\xaeBC\x82"  # the 4-byte CRC: IEND+8 ends exactly here
    )


def _zip_carve_bytes() -> bytes:
    return (
        b"PK\x03\x04"
        + b"stored-file-bytes"
        + b"PK\x05\x06"
        + struct.pack("<HHHHII", 0, 0, 1, 1, 42, 0)  # EOCD fixed part (20 bytes with the sig)
        + b"\x00\x00"  # comment_len 0
    )


# ---------------------------------------------------------------------------
# Extract handoff: POST /api/pcap/extract/<capture_id>/<n>:
# the staged-carve contract + the tracer end-to-end Extract → loadBinary(path)
# → /api/load round-trip (ROADMAP criterion 3), with zero /api/load changes.
# ---------------------------------------------------------------------------


def _row18_elf_capture_bytes() -> bytes:
    """A capture whose raw packet embeds the row-18 magic fixture (ELF first)."""
    payload = b"\x7fELF" + b"\x02\x01\x01\x00" * 2 + b"\x77" * 16 + _png_bytes()
    return _frames_capture([eth_frame(0x0806, payload)])


def _analyzed_capture_id(app_client: TestClient, payload: bytes, monkeypatch: pytest.MonkeyPatch) -> str:
    monkeypatch.setattr(pcap, "_CAPTURES", {})
    r = app_client.post("/api/pcap/analyze", files={"file": ("capture.pcap", payload, "application/octet-stream")})
    assert r.status_code == 200
    return r.json()["capture_id"]


def _post(client: TestClient, name: str, payload: bytes, **form) -> dict:
    r = client.post("/api/pcap/analyze", files={"file": (name, payload, "application/octet-stream")}, data=form)
    assert r.status_code == 200
    return r.json()


def _client_hello(
    sni: str | None, session_id: bytes = b"", leading_extension: bool = False, name_type: int = 0
) -> bytes:
    extensions = b""
    if leading_extension:
        extensions += struct.pack(">HH", 0x000B, 2) + b"zz"
    if sni is not None:
        name = sni.encode()
        entry = bytes([name_type]) + struct.pack(">H", len(name)) + name
        listing = struct.pack(">H", len(entry)) + entry
        extensions += struct.pack(">HH", 0, len(listing)) + listing
    body = (
        b"\x03\x03"
        + b"R" * 32
        + bytes([len(session_id)])
        + session_id
        + struct.pack(">H", 4)
        + b"\x13\x01\x13\x02"
        + b"\x01\x00"
        + struct.pack(">H", len(extensions))
        + extensions
    )
    handshake = b"\x01" + struct.pack(">I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack(">H", len(handshake)) + handshake


def _tcp_stream_frames(
    sport: int, dport: int, client: bytes, server: bytes = b"", src: str = "10.0.0.1", dst: str = "10.0.0.2"
) -> list[bytes]:
    frames = [eth_frame(0x0800, ipv4_packet(6, tcp_segment(sport, dport, 1, client), src=src, dst=dst))]
    if server:
        frames.append(eth_frame(0x0800, ipv4_packet(6, tcp_segment(dport, sport, 1, server), src=dst, dst=src)))
    return frames


def _streams_for(frames: list[bytes]) -> tuple[pcap.Capture, list[dict]]:
    capture = pcap.read_capture(make_pcap([(i, 0, f) for i, f in enumerate(frames)]))
    return capture, pcap.build_streams(capture)


def _dns_wire_name(name: str) -> bytes:
    return b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\x00"


def _dns_ask(name: str, txid: int = 1, extra_additional: bool = False) -> bytes:
    additional = b"\x00" + struct.pack(">HHIH", 41, 4096, 0, 0) if extra_additional else b""
    header = struct.pack(">HHHHHH", txid, 0x0100, 1, 0, 0, 1 if extra_additional else 0)
    return header + _dns_wire_name(name) + struct.pack(">HH", 1, 1) + additional


def _dns_reply(name: str, txid: int, answers: list[tuple[int, bytes]], authority: bool = False) -> bytes:
    header = struct.pack(">HHHHHH", txid, 0x8180, 1, len(answers), 1 if authority else 0, 1 if authority else 0)
    out = header + _dns_wire_name(name) + struct.pack(">HH", 1, 1)
    for rtype, rdata in answers:
        out += b"\xc0\x0c" + struct.pack(">HHIH", rtype, 1, 60, len(rdata)) + rdata
    if authority:
        out += b"\xc0\x0c" + struct.pack(">HHIH", 2, 1, 60, 2) + b"\xc0\x0c"
        out += b"\x00" + struct.pack(">HHIH", 41, 4096, 0, 0)
    return out


def _udp_dns_frames(payloads: list[bytes], dport: int = 53) -> list[bytes]:
    return [eth_frame(0x0800, ipv4_packet(17, udp_segment(40000, dport, payload))) for payload in payloads]


def _valid_bmp(extra: int = 20) -> bytes:
    dib = struct.pack("<IiiHHIIiiII", 40, 2, 2, 1, 24, 0, 16, 0, 0, 0, 0)
    size = 14 + len(dib) + extra
    return b"BM" + struct.pack("<IHHI", size, 0, 0, 14 + len(dib)) + dib + b"\x11" * extra


def _valid_pe() -> bytes:
    header = bytearray(b"MZ" + bytes(0x3E))
    struct.pack_into("<I", header, 0x3C, 0x80)
    return bytes(header) + bytes(0x40) + b"PE\x00\x00" + b"\x22" * 40


def _arp_frame(sha: bytes, spa: bytes, oper: int = 1) -> bytes:
    body = struct.pack(">HHBBH", 1, 0x0800, 6, 4, oper) + sha + spa + b"\x00" * 6 + b"\x00" * 4
    return b"\xff" * 6 + sha + struct.pack(">H", 0x0806) + body


def _findings_for(frames: list[bytes]) -> list[dict]:
    capture = pcap.read_capture(make_pcap([(i, 0, f) for i, f in enumerate(frames)]))
    streams = pcap.build_streams(capture)
    return pcap.run_strategies(capture, streams, None)[0]
