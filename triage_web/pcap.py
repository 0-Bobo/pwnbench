"""Pure-Python pcap/pcapng container parsing for the Network tab.

Design contract:

- Parse, never run: capture bytes are pure data walked with ``struct``, no
  code path in this module spawns a process, shells out to an external
  parser, or treats any byte sequence as anything other than bytes. The
  module imports the standard library only (no optional parsing dependency,
  no scripts/ import: pinned by the module-hygiene tests).
- Every declared length is a lie until clamped: ``incl_len``,
  ``block_total_length``, and ``captured_len`` are attacker-controlled. Each
  is checked against the bytes actually present before any slice, so a
  hostile container always yields the packets parsed so far plus a
  ``stats.bounded_stops`` reason: only a non-pcap magic (or a corrupt
  pcapng block trailer) raises :class:`PcapFormatError`.
- Caps bound every walk: MAX_PACKETS per capture, MAX_PACKET_BYTES
  per record/block body: env-overridable module consts mirroring the
  archives.py pattern. The strategy layer is bounded by the
  same discipline: every scan is a linear pass over MAX_STREAM_BYTES-capped
  buffers and every carve window/end-marker tail-scan is capped.

Strategy reliability order (a tunable default, not a
measured ranking): plaintext > base64 > hex >
arp_metadata > header_bytes > xor_reply > http_objects > dns_exfil > carve_files. Grading (verified vs shape-only,
the angr grade_confidence vocabulary) always dominates the sort, and the
oracle NEVER gates discovery: with no flag_pattern every candidate surfaces
as shape-only and every strategy still runs.

Format facts: classic pcap is a
24-byte global header + 16-byte record headers with no padding, the on-disk
magic byte sequence itself encoding endianness and us/ns resolution; pcapng
is a block
walk (SHB → IDB → EPB) whose section endianness comes from the first
section header's byte-order magic, with 4-byte-aligned packet data.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import contextvars
import ipaddress
import os
import re
import struct
import uuid
import zlib
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from triage_web import pcap_codecs, pcap_redis, tmpstore

# Env-overridable caps, mirroring server.py's _MAX_UPLOAD_BYTES /
# archives.py's MAX_* const pattern. Defaults are measured: a 250k-packet cap
# parses a full capture well under a second at the measured ~2.4M packets/s,
# and the 1 MB per-packet cap sits above any real jumbo frame while killing
# lying incl_len values. MAX_STREAMS / MAX_STREAM_BYTES bound the reassembly
# layer but live here so the whole cap surface stays in one module.
MAX_PACKETS = int(os.environ.get("TRIAGE_PCAP_MAX_PACKETS", "250000"))
MAX_PACKET_BYTES = int(os.environ.get("TRIAGE_PCAP_MAX_PACKET_BYTES", str(1024 * 1024)))
MAX_STREAMS = int(os.environ.get("TRIAGE_PCAP_MAX_STREAMS", "4096"))
MAX_STREAM_BYTES = int(os.environ.get("TRIAGE_PCAP_MAX_STREAM_BYTES", str(8 * 1024 * 1024)))
MAX_COMMENTS = int(os.environ.get("TRIAGE_PCAP_MAX_COMMENTS", "4096"))
MAX_ENDPOINTS = int(os.environ.get("TRIAGE_PCAP_MAX_ENDPOINTS", "4096"))
MAX_DNS_MESSAGES = int(os.environ.get("TRIAGE_PCAP_MAX_DNS_MESSAGES", "64"))


class PcapFormatError(ValueError):
    """Raised only for bytes that are not a pcap/pcapng capture at all.

    The route maps this to a 400. Hostile container *lengths* never raise:
    they bounded-stop (see the module docstring and stats.bounded_stops).
    """


@dataclass
class Packet:
    """One parsed packet record: raw container facts plus the raw bytes."""

    index: int
    ts: float
    incl_len: int
    orig_len: int
    truncated: bool
    data: bytes


@dataclass
class Capture:
    """A parsed capture: container identity, packets, and parse stats."""

    format: str
    endian: str
    resolution: int
    version: tuple[int, int]
    snaplen: int
    linktype: int
    packets: list[Packet]
    stats: dict


# The four proven classic-pcap magics: the on-disk byte sequence IS the
# endianness + resolution marker. Values map to
# (struct endian prefix, ts_frac resolution divisor).
_PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
_PCAP_MAGICS: dict[bytes, tuple[str, int]] = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),  # LE, microseconds
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),  # BE, microseconds
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),  # LE, nanoseconds
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),  # BE, nanoseconds
}

# pcapng block type codes (the minimum viable CTF set is SHB + IDB + EPB;
# anything else is skipped by the total-length walk).
_PCAPNG_SHB = 0x0A0D0D0A
_PCAPNG_IDB = 0x00000001
_PCAPNG_EPB = 0x00000006

# The SHB body starts with the byte-order magic 0x1A2B3C4D, written in the
# section's own byte order: on disk that is either of these two sequences.
_PCAPNG_BOM_BE = b"\x1a\x2b\x3c\x4d"
_PCAPNG_BOM_LE = b"\x4d\x3c\x2b\x1a"

# Smallest sane block_total_length per known block type: the 12-byte generic
# header plus the fields this parser actually reads. Anything below the
# minimum (or above the bytes remaining) bounded-stops instead of slicing
# into a neighbour block.
_PCAPNG_ISB = 0x00000005
_MIN_BLOCK_TOTAL = {_PCAPNG_SHB: 28, _PCAPNG_IDB: 20, _PCAPNG_EPB: 32}


def detect_capture_kind(head: bytes) -> str:
    """Magic-first format detection: "pcap" | "pcapng" | "unknown".

    Pure bytes-in/class-out over exactly four on-disk classic-pcap sequences
    plus the (endian-neutral, palindromic) pcapng SHB type code, never the
    filename extension or a client content-type. The byte sets are disjoint,
    so the check order is immaterial.
    """
    first = head[:4]
    if first == _PCAPNG_MAGIC:
        return "pcapng"
    if first in _PCAP_MAGICS:
        return "pcap"
    return "unknown"


def read_global_header(buf: bytes) -> dict:
    """Parse the 24-byte classic pcap global header.

    Returns {"endian", "resolution", "version", "snaplen", "linktype"} with
    the endian prefix and ts_frac resolution derived from the on-disk magic.
    Raises PcapFormatError for an unknown magic or a buffer shorter than the
    24-byte header.
    """
    if len(buf) < 24:
        raise PcapFormatError(f"classic pcap global header truncated: {len(buf)} bytes (need 24)")
    selected = _PCAP_MAGICS.get(buf[:4])
    if selected is None:
        raise PcapFormatError(f"not a pcap/pcapng capture: unknown classic magic {buf[:4].hex(' ')}")
    endian, resolution = selected
    ver_major, ver_minor, _thiszone, _sigfigs, snaplen, linktype = struct.unpack(endian + "HHiIII", buf[4:24])
    return {
        "endian": endian,
        "resolution": resolution,
        "version": (ver_major, ver_minor),
        "snaplen": snaplen,
        "linktype": linktype,
    }


def _container_caps(endian: str = "<", resolution: int = 1_000_000) -> dict:
    """Snapshot the parse caps plus byte parameters at call time.

    Caps are read from the module globals at CALL time so both environment
    overrides and test monkeypatches take effect. For classic pcap the
    endian/resolution come from the global-header magic; pcapng fixes its own
    endianness from the section header's byte-order magic (the caps value is
    unused there). The fresh stats dict rides along so both iterators can
    accumulate counters and bounded-stop notes for their caller.
    """
    return {
        "endian": endian,
        "resolution": resolution,
        "max_packets": MAX_PACKETS,
        "max_packet_bytes": MAX_PACKET_BYTES,
        "stats": {
            "packets": 0,
            "truncated_records": 0,
            "bounded_stops": [],
            "skipped_records": 0,
            "skipped_blocks": 0,
            "interfaces": [],
            "interface_packets": {},
            "dissected": 0,
            "by_protocol": {},
            "_comments": [],
            "excess_comments": 0,
        },
    }


def iter_records(buf: bytes, caps: dict | None = None) -> Iterator[Packet]:
    """Walk classic pcap packet records after the 24-byte global header.

    16-byte record headers (ts_sec, ts_frac, incl_len, orig_len) unpacked
    with the magic-selected endian format; NO padding between records.
    Bounded: incl_len == 0 skips cleanly (legal), incl_len above the
    per-packet cap or above the bytes remaining bounded-stops with a note
    (lying-header defense / truncated final record), and MAX_PACKETS stops
    the walk: everything before the stop stays usable, nothing raises.
    """
    caps = caps or _container_caps()
    stats = caps["stats"]
    record_header = struct.Struct(caps["endian"] + "IIII")
    resolution = caps["resolution"]
    max_packets = caps["max_packets"]
    max_packet_bytes = caps["max_packet_bytes"]
    offset = 24
    while offset + 16 <= len(buf):
        if stats["packets"] >= max_packets:
            stats["bounded_stops"].append(f"MAX_PACKETS ({max_packets}) reached in the record walk (bounded stop)")
            break
        ts_sec, ts_frac, incl_len, orig_len = record_header.unpack_from(buf, offset)
        offset += 16
        if incl_len == 0:
            # Zero-length records are legal in real captures, skip, count, carry on.
            stats["skipped_records"] += 1
            continue
        if incl_len > max_packet_bytes:
            stats["bounded_stops"].append(
                f"record {stats['packets']}: incl_len {incl_len} exceeds the MAX_PACKET_BYTES cap"
                f" ({max_packet_bytes}); bounded stop"
            )
            break
        if incl_len > len(buf) - offset:
            stats["bounded_stops"].append(
                f"record {stats['packets']}: incl_len {incl_len} exceeds the {len(buf) - offset}"
                " bytes remaining; truncated final record, bounded stop"
            )
            break
        data = bytes(buf[offset : offset + incl_len])
        offset += incl_len
        stats["packets"] += 1
        if incl_len < orig_len:
            stats["truncated_records"] += 1
        yield Packet(
            index=stats["packets"] - 1,
            ts=ts_sec + ts_frac / resolution,
            incl_len=incl_len,
            orig_len=orig_len,
            truncated=incl_len < orig_len,
            data=data,
        )


def _collect_comments(buf: bytes, start: int, end: int, origin: dict, endian: str, stats: dict) -> None:
    pos = start
    while pos + 4 <= end:
        code, length = struct.unpack_from(endian + "HH", buf, pos)
        if code == 0:
            return
        value_start = pos + 4
        if value_start + length > end:
            stats["bounded_stops"].append(
                f"pcapng option 0x{code:04x} at offset {pos}: declared length {length} overruns the"
                f" options region, clamped; option walk stopped for this block"
            )
            return
        if code == 1:
            if len(stats["_comments"]) >= MAX_COMMENTS:
                stats["excess_comments"] = stats.get("excess_comments", 0) + 1
            else:
                text = bytes(buf[value_start : value_start + length]).decode("utf-8", errors="replace")
                stats["_comments"].append({**origin, "text": text})
        pos = value_start + length + (4 - length % 4) % 4


def iter_blocks(buf: bytes, caps: dict | None = None) -> Iterator[dict]:
    """Walk pcapng blocks (SHB → IDB → EPB; unknown types skipped by length).

    The first section header's byte-order magic (body offset 0 of the first
    block) fixes the section endianness for the whole file, the first SHB's
    choice is taken for multi-SHB files. Yields dicts:

    - {"kind": "section", "version", "section_length"} from a SHB
    - {"kind": "interface", "linktype", "snaplen"} from an IDB
    - {"kind": "packet", "packet": Packet, "interface_id"} from an EPB, with
      the 4-byte payload padding consumed (pad bytes never reach Packet.data)

    Bounded: a declared block_total_length below the block-type
    minimum or above the bytes remaining bounded-stops (truncated final
    block); a trailer that disagrees with its own header is corrupt container
    structure and raises PcapFormatError; MAX_PACKETS bounds the EPB count.
    """
    caps = caps or _container_caps()
    stats = caps["stats"]
    bom = buf[8:12]
    if bom == _PCAPNG_BOM_BE:
        endian = ">"
    elif bom == _PCAPNG_BOM_LE:
        endian = "<"
    else:
        raise PcapFormatError(f"pcapng section header carries no byte-order magic: {bom.hex(' ')}")
    stats["endian"] = endian
    u32 = struct.Struct(endian + "I")
    u16 = struct.Struct(endian + "H")
    i64 = struct.Struct(endian + "q")
    pair = struct.Struct(endian + "II")
    offset = 0
    while offset + 12 <= len(buf):
        block_type = u32.unpack_from(buf, offset)[0]
        block_total = u32.unpack_from(buf, offset + 4)[0]
        remaining = len(buf) - offset
        min_total = _MIN_BLOCK_TOTAL.get(block_type, 12)
        if block_total < min_total or block_total > remaining:
            stats["bounded_stops"].append(
                f"pcapng block 0x{block_type:08x} at offset {offset}: declared total length"
                f" {block_total} vs {remaining} bytes remaining; truncated final block, bounded stop"
            )
            break
        trailer = u32.unpack_from(buf, offset + block_total - 4)[0]
        if trailer != block_total:
            raise PcapFormatError(
                f"pcapng block 0x{block_type:08x} at offset {offset}: trailer {trailer} disagrees"
                f" with the declared total length {block_total}"
            )
        if block_type == _PCAPNG_SHB:
            ver_major = u16.unpack_from(buf, offset + 12)[0]
            ver_minor = u16.unpack_from(buf, offset + 14)[0]
            section_length = i64.unpack_from(buf, offset + 16)[0]
            origin = {"packet": None, "scope": "capture file"}
            _collect_comments(buf, offset + 24, offset + block_total - 4, origin, endian, stats)
            yield {
                "kind": "section",
                "version": (ver_major, ver_minor),
                "section_length": section_length,
            }
        elif block_type == _PCAPNG_IDB:
            linktype = u16.unpack_from(buf, offset + 8)[0]
            snaplen = u32.unpack_from(buf, offset + 12)[0]
            origin = {"packet": None, "scope": f"interface {len(stats['interfaces'])}"}
            _collect_comments(buf, offset + 16, offset + block_total - 4, origin, endian, stats)
            stats["interfaces"].append({"linktype": linktype, "snaplen": snaplen})
            yield {"kind": "interface", "linktype": linktype, "snaplen": snaplen}
        elif block_type == _PCAPNG_ISB and block_total >= 24:
            origin = {"packet": None, "scope": "interface statistics"}
            _collect_comments(buf, offset + 20, offset + block_total - 4, origin, endian, stats)
        elif block_type == _PCAPNG_EPB:
            if stats["packets"] >= caps["max_packets"]:
                stats["bounded_stops"].append(
                    f"MAX_PACKETS ({caps['max_packets']}) reached in the pcapng block walk (bounded stop)"
                )
                break
            interface_id = u32.unpack_from(buf, offset + 8)[0]
            ts_high, ts_low = pair.unpack_from(buf, offset + 12)
            captured_len, original_len = pair.unpack_from(buf, offset + 20)
            available = block_total - 32
            if captured_len > available:
                # Lying captured_len: clamp to what the block body actually
                # carries: the walk still advances by the declared
                # block_total, so the following block stays synchronized.
                stats["bounded_stops"].append(
                    f"pcapng EPB at offset {offset}: captured_len {captured_len} clamped to the"
                    f" {available} bytes the block body actually carries"
                )
                captured_len = available
            # The payload inside the body is followed by (4 - captured_len % 4) % 4
            # pad bytes; the slice below stops at captured_len so the pad is
            # consumed by construction, and the walk advances by block_total.
            data = bytes(buf[offset + 28 : offset + 28 + captured_len])
            options_start = offset + 28 + captured_len + (4 - captured_len % 4) % 4
            origin = {"packet": stats["packets"]}
            _collect_comments(buf, options_start, offset + block_total - 4, origin, endian, stats)
            stats["packets"] += 1
            iface_packets = stats["interface_packets"]
            iface_packets[interface_id] = iface_packets.get(interface_id, 0) + 1
            yield {
                "kind": "packet",
                "packet": Packet(
                    index=stats["packets"] - 1,
                    ts=((ts_high << 32) | ts_low) / caps["resolution"],
                    incl_len=captured_len,
                    orig_len=original_len,
                    truncated=captured_len < original_len,
                    data=data,
                ),
                "interface_id": interface_id,
            }
        else:
            # Unknown block types (SPB/NRB/ISB/custom codes) are skipped via
            # the total-length walk: zero per-type support needed for v1.
            stats["skipped_blocks"] += 1
        offset += block_total


def _read_classic_pcap(data: bytes) -> Capture:
    header = read_global_header(data)
    caps = _container_caps(header["endian"], header["resolution"])
    packets = list(iter_records(data, caps))
    return Capture(
        format="pcap",
        endian=header["endian"],
        resolution=header["resolution"],
        version=header["version"],
        snaplen=header["snaplen"],
        linktype=header["linktype"],
        packets=packets,
        stats=caps["stats"],
    )


def _read_pcapng(data: bytes) -> Capture:
    caps = _container_caps()  # pcapng endianness comes from the SHB; ts default is 1e-6
    stats = caps["stats"]
    version = (1, 0)
    linktype = 0
    snaplen = 0
    first_interface_seen = False
    packets: list[Packet] = []
    for block in iter_blocks(data, caps):
        if block["kind"] == "section":
            version = block["version"]
        elif block["kind"] == "interface":
            if not first_interface_seen:
                # The first IDB drives the capture-level identity; further
                # interfaces stay recorded in stats.interfaces.
                linktype = block["linktype"]
                snaplen = block["snaplen"]
                first_interface_seen = True
        else:
            packets.append(block["packet"])
    return Capture(
        format="pcapng",
        endian=stats["endian"],
        resolution=caps["resolution"],
        version=version,
        snaplen=snaplen,
        linktype=linktype,
        packets=packets,
        stats=stats,
    )


def read_capture(data: bytes) -> Capture:
    """Detect the container format by magic, parse it, and dissect it.

    Dispatches on detect_capture_kind(data[:4]): never on filename or
    content-type. Only non-pcap magic raises PcapFormatError (mapped to a
    400 by the route); every hostile length inside a recognized container is
    clamped/bounded-stopped instead. linktype 1 (Ethernet) frames are then
    dissected into stats.dissected / stats.by_protocol; every other linktype
    degrades honestly (dissected 0, raw bytes preserved for the strategies).
    """
    kind = detect_capture_kind(data[:4])
    if kind == "pcap":
        capture = _read_classic_pcap(data)
    elif kind == "pcapng":
        capture = _read_pcapng(data)
    else:
        raise PcapFormatError(f"not a pcap/pcapng capture: first bytes {data[:4].hex(' ')} are not a known magic")
    _dissect_capture(capture)
    return capture


# Single-user, local tool: concurrent analyze requests follow
# last-analyze-wins semantics: a fresh uuid id per analyze means the worst
# case under parallelism is a superseded capture_id, never a torn read of a
# Capture (plain dict swap, no locking, mirroring the _ARCHIVES registry shape
# in archives.py). Session-independent by design: captures must NOT live on
# Session/_session so loading a binary cannot kill the network view.
_CAPTURES: dict[str, Capture] = {}


def register_capture(capture: Capture) -> str:
    """Record a parsed capture under a fresh uuid4 hex id and return that id."""
    capture_id = uuid.uuid4().hex
    _CAPTURES[capture_id] = capture
    return capture_id


def get_capture(capture_id: str) -> Capture:
    """Return the capture recorded at analyze time; KeyError for unknown ids."""
    return _CAPTURES[capture_id]


# ---------------------------------------------------------------------------
# Dissection: linktype-1 frames hand-parsed into L3/L4
# dicts. Pure struct work over Packet.data: exception-free on packet bytes:
# a hostile frame returns None or an "other" bucket, never a raise.
# ---------------------------------------------------------------------------

_ETHERTYPE_IPV4 = 0x0800
_ETHERTYPE_IPV6 = 0x86DD
_ETHERTYPE_ARP = 0x0806
_ETHERTYPE_VLAN = 0x8100
_ETHERTYPE_QINQ = 0x88A8

# Port-aware labeling: labels are display metadata layered
# on one generic reassembler: a mislabel must never hide bytes from the flag
# strategies.
_PORT_LABELS = {
    53: "dns",
    80: "http",
    8080: "http",
    21: "ftp",
    20: "ftp",
    23: "telnet",
    445: "smb",
    443: "tls",
}


def label_port(proto: str, port: int | None) -> str:
    """Port-aware display label for one port: 53→dns, 80/8080→http, 21/20→ftp,
    23→telnet, 445→smb, 443→tls, else the plain proto ("tcp"/"udp")."""
    if port is not None and port in _PORT_LABELS:
        return _PORT_LABELS[port]
    return proto


def _labeled_proto(l4: str, sport: int | None, dport: int | None) -> str:
    """Label a packet by whichever endpoint carries a well-known port."""
    for port in (sport, dport):
        label = label_port(l4, port)
        if label != l4:
            return label
    return l4


def _frame(
    l3: str,
    l4: str,
    src: str,
    dst: str,
    vlan: int | None,
    payload: bytes,
    note: str | None = None,
    sport: int | None = None,
    dport: int | None = None,
    seq: int | None = None,
    syn: bool = False,
    fin: bool = False,
) -> dict:
    """The pinned dissection-dict shape. Payload is always carried so no
    classification choice can ever hide bytes from a strategy."""
    return {
        "l3": l3,
        "l4": l4,
        "src": src,
        "dst": dst,
        "sport": sport,
        "dport": dport,
        "seq": seq,
        "flags_syn": syn,
        "flags_fin": fin,
        "vlan": vlan,
        "payload": payload,
        "proto_note": note,
    }


def _dissect_tcp(segment: bytes) -> dict | None:
    """Parse a 20-byte-minimum TCP header; data_offset is clamped to the
    segment actually present before any payload slice."""
    if len(segment) < 20:
        return None
    sport, dport, seq, _ack = struct.unpack_from(">HHII", segment, 0)
    data_offset = min(max(((segment[12] >> 4) & 0xF) * 4, 20), len(segment))
    flags = segment[13]
    return {
        "sport": sport,
        "dport": dport,
        "seq": seq,
        "syn": bool(flags & 0x02),
        "fin": bool(flags & 0x01),
        "payload": segment[data_offset:],
    }


def _dissect_udp(segment: bytes) -> dict | None:
    """Parse an 8-byte UDP header; the length field's claim is clamped to the
    bytes actually present (the header is untrusted, the buffer is truth)."""
    if len(segment) < 8:
        return None
    sport, dport, length, _checksum = struct.unpack_from(">HHHH", segment, 0)
    return {
        "sport": sport,
        "dport": dport,
        "payload": segment[8 : min(length, len(segment))],
    }


def _dissect_sctp(segment: bytes) -> dict | None:
    """SCTP (IP proto 132, RFC 4960): a 12-byte common header then a chunk
    walk. Each chunk declares its own length INCLUDING the 4-byte chunk
    header and is padded to a 4-byte boundary; DATA chunks (type 0) carry
    TSN/SID/SSN/PPID then the payload. The chunk length's claim is clamped
    to the bytes actually present and a length under its own header size
    stops the walk (bounded-stop, the container rule carried down). DATA
    payloads concatenate in packet order per direction, deliberately the
    UDP convention, not TSN-ordered merge: a crafted capture repeating one
    TSN would collapse every chunk onto merge offset 0 and silently drop
    bytes (the buffer is truth), while chunks arrive in TSN order in every
    capture class we accept. SID/SSN/PPID/TSN ride the ``sctp`` frame key
    (the ``arp`` precedent) as bounded metadata for the material layer."""
    if len(segment) < 12:
        return None
    sport, dport = struct.unpack_from(">HH", segment, 0)
    parts: list[bytes] = []
    first_tsn = None
    sids: set[int] = set()
    ppids: set[int] = set()
    chunks = 0
    offset = 12
    while offset + 4 <= len(segment):
        chunk_type = segment[offset]
        length = struct.unpack_from(">H", segment, offset + 2)[0]
        if length < 4:
            break
        body = segment[offset + 4 : min(offset + length, len(segment))]
        if chunk_type == 0 and len(body) >= 12:
            tsn, sid, _ssn, ppid = struct.unpack_from(">IHHI", body, 0)
            if first_tsn is None:
                first_tsn = tsn
            if len(sids) < 16:
                sids.add(sid)
            if len(ppids) < 16:
                ppids.add(ppid)
            parts.append(body[12:])
            chunks += 1
        offset += length + (-length % 4)
    meta = {"chunks": chunks, "tsn": first_tsn, "sids": sorted(sids), "ppids": sorted(ppids)}
    return {"sport": sport, "dport": dport, "payload": b"".join(parts), "sctp": meta}


def _transport_frame(l3: str, src: str, dst: str, vlan: int | None, payload: bytes, proto: int) -> dict | None:
    """Route an L3 payload to its transport dissection; proto ∉ {6, 17, 132}
    is an other-ip-proto passthrough (proven: proto 137), never a raise."""
    if proto == 6:
        tcp = _dissect_tcp(payload)
        if tcp is None:
            return None
        return _frame(
            l3,
            "tcp",
            src,
            dst,
            vlan,
            tcp["payload"],
            sport=tcp["sport"],
            dport=tcp["dport"],
            seq=tcp["seq"],
            syn=tcp["syn"],
            fin=tcp["fin"],
        )
    if proto == 17:
        udp = _dissect_udp(payload)
        if udp is None:
            return None
        return _frame(l3, "udp", src, dst, vlan, udp["payload"], sport=udp["sport"], dport=udp["dport"])
    if proto == 132:
        sctp = _dissect_sctp(payload)
        if sctp is None:
            return None
        frame = _frame(l3, "sctp", src, dst, vlan, sctp["payload"], sport=sctp["sport"], dport=sctp["dport"])
        frame["sctp"] = sctp["sctp"]
        return frame
    return _frame(l3, "other", src, dst, vlan, payload, note=f"ip proto {proto}")


def _dissect_ipv4(data: bytes, offset: int, vlan: int | None) -> dict | None:
    """IPv4: IHL-derived header length, src/dst dotted quad, TCP/UDP or
    other-proto passthrough. The lying total_len is clamped to the bytes
    actually present (proven live: header claims 30, wire has 25 → payload 5):
    the header is untrusted, the buffer is truth."""
    if len(data) < offset + 20:
        return None
    ihl = (data[offset] & 0x0F) * 4
    if ihl < 20 or len(data) < offset + ihl:
        return None
    proto = data[offset + 9]
    src = str(ipaddress.IPv4Address(data[offset + 12 : offset + 16]))
    dst = str(ipaddress.IPv4Address(data[offset + 16 : offset + 20]))
    total_len = struct.unpack_from(">H", data, offset + 2)[0]
    available = len(data) - offset
    end = available if total_len == 0 else min(total_len, available)
    payload = data[offset + ihl : offset + end]
    return _transport_frame("ipv4", src, dst, vlan, payload, proto)


def _dissect_ipv6(data: bytes, offset: int, vlan: int | None) -> dict | None:
    """IPv6: fixed 40-byte header, payload length clamped the same way as
    IPv4's total_len; next-header ∉ {6 TCP, 17 UDP, 132 SCTP} counts as
    other-ip-proto and passes through: extension headers are not walked
    (v1 scope)."""
    if len(data) < offset + 40:
        return None
    payload_len = struct.unpack_from(">H", data, offset + 4)[0]
    next_header = data[offset + 6]
    src = str(ipaddress.IPv6Address(data[offset + 8 : offset + 24]))
    dst = str(ipaddress.IPv6Address(data[offset + 24 : offset + 40]))
    payload = data[offset + 40 : offset + 40 + min(payload_len, len(data) - offset - 40)]
    return _transport_frame("ipv6", src, dst, vlan, payload, next_header)


def _dissect_arp(data: bytes, offset: int, vlan: int | None) -> dict | None:
    """ARP (ethertype 0x0806): fixed 28-byte body: htype/ptype/hlen/plen/
    oper/sha(6)/spa(4)/tha(6)/tpa(4). Sender MAC + protocol address are the
    fields the furto-class challenges hide data in (a MAC chain concatenated
    across requests decodes to a payload); malformed bodies fall through to
    the "other" bucket, never raise."""
    body = data[offset : offset + 28]
    if len(body) < 28 or body[4] != 6 or body[5] != 4:  # hlen=6, plen=4 (Ethernet/IPv4 ARP)
        return _frame("other", "none", "", "", vlan, body, note="ethertype 0x0806")
    oper = struct.unpack_from(">H", body, 6)[0]
    sha = body[8:14]
    spa = body[14:18]
    tha = body[18:24]
    tpa = body[24:28]
    frame = _frame(
        "arp",
        "none",
        _ipv4_str(spa),
        _ipv4_str(tpa),
        vlan,
        b"",
        note=f"arp oper={oper}",
    )
    frame["arp"] = {
        "oper": oper,
        "sha": sha.hex(),
        "tha": tha.hex(),
        "pkt_index": -1,  # overwritten by _dissect_capture (it owns pkt.index)
    }
    return frame


def _mac_str(b: bytes) -> str:
    return ":".join(f"{o:02x}" for o in b)


def _ipv4_str(b: bytes) -> str:
    return ".".join(str(o) for o in b)


_L2_LAYOUTS = {
    1: (14, 12, slice(6, 12), slice(0, 6)),
    113: (16, 14, slice(6, 12), slice(0, 0)),
    276: (20, 0, slice(12, 18), slice(0, 0)),
}


def dissect_packet(pkt: Packet, linktype: int) -> dict | None:
    """Dissect one linktype-1 packet into the pinned dissection-dict shape.

    Ethernet 14-byte header; ethertype 0x0800 → IPv4, 0x86DD → IPv6, a single
    0x8100 VLAN tag and 0x88A8 QinQ unwrapped by looping 4 tag bytes each and
    re-reading the inner ethertype (innermost VLAN id surfaced); anything
    else is an "other" L3 with the raw payload passed through. Returns None
    for unparseable frames: bogus bytes count, NEVER raise.
    Dissection only labels and slices; reassembly is build_streams.
    """
    layout = _L2_LAYOUTS.get(linktype)
    if layout is None:
        return None
    offset, ethertype_at, mac_src_at, mac_dst_at = layout
    data = pkt.data
    if len(data) < offset:
        return None
    ethertype = struct.unpack_from(">H", data, ethertype_at)[0]
    vlan: int | None = None
    while ethertype in (_ETHERTYPE_VLAN, _ETHERTYPE_QINQ):
        if len(data) < offset + 4:
            return None
        vlan = struct.unpack_from(">H", data, offset)[0] & 0x0FFF
        ethertype = struct.unpack_from(">H", data, offset + 2)[0]
        offset += 4
    if ethertype == _ETHERTYPE_IPV4:
        frame = _dissect_ipv4(data, offset, vlan)
    elif ethertype == _ETHERTYPE_IPV6:
        frame = _dissect_ipv6(data, offset, vlan)
    elif ethertype == _ETHERTYPE_ARP:
        frame = _dissect_arp(data, offset, vlan)
    else:
        frame = _frame("other", "none", "", "", vlan, data[offset:], note=f"ethertype 0x{ethertype:04x}")
    if frame is not None:
        # L2 facts every frame carries: the furto/nw-intro challenge class
        # hides flags in sender MACs and asks for the first data frame's
        # source MAC: surface them at dissection, never re-derive later.
        frame["mac_src"] = _mac_str(data[mac_src_at])
        frame["mac_dst"] = _mac_str(data[mac_dst_at])
    return frame


def _dissect_capture(capture: Capture) -> None:
    """Fill stats.dissected / stats.by_protocol in place (linktype 1 only).

    Linktype != 1 degrades honestly: dissected stays 0, by_protocol stays {}
    and stats notes the unparsed linktype: raw Packet.data remains available
    to the flag strategies (a parser gap costs breakdown fidelity, never flag
    recovery). Malformed frames increment the "unparsed" bucket, never raise.
    """
    stats = capture.stats
    if capture.linktype not in _L2_LAYOUTS:
        stats["dissect_note"] = (
            f"linktype {capture.linktype}: container parsed, packets not dissected;"
            " raw packet bytes preserved for the flag strategies"
        )
        return
    by_protocol = stats["by_protocol"]
    for pkt in capture.packets:
        d = dissect_packet(pkt, capture.linktype)
        if d is None:
            by_protocol["unparsed"] = by_protocol.get("unparsed", 0) + 1
            continue
        if d["l3"] == "arp":
            by_protocol["arp"] = by_protocol.get("arp", 0) + 1
            record = d["arp"]
            stats.setdefault("_arp_senders", []).append(
                {"mac": record["sha"], "ip": d["src"], "oper": record["oper"], "pkt": pkt.index}
            )
            continue
        if d["l3"] == "other":
            by_protocol["other-l3"] = by_protocol.get("other-l3", 0) + 1
            continue
        stats["dissected"] += 1
        if d["l4"] == "other":
            by_protocol["other-ip-proto"] = by_protocol.get("other-ip-proto", 0) + 1
            continue
        label = _labeled_proto(d["l4"], d["sport"], d["dport"])
        by_protocol[label] = by_protocol.get(label, 0) + 1


def _endpoint_rows(table: dict[str, list[int]]) -> list[dict]:
    rows = [{"address": address, "packets": counts[0], "bytes": counts[1]} for address, counts in table.items()]
    rows.sort(key=lambda row: (-row["bytes"], row["address"]))
    return rows


def build_endpoints(capture: Capture) -> dict:
    tables: dict[str, dict[str, list[int]]] = {"macs": {}, "ips": {}}
    overflow: dict[str, set[str]] = {"macs": set(), "ips": set()}

    def add(kind: str, address: str, size: int) -> None:
        table = tables[kind]
        counts = table.get(address)
        if counts is None:
            if len(table) >= MAX_ENDPOINTS:
                overflow[kind].add(address)
                return
            counts = table[address] = [0, 0]
        counts[0] += 1
        counts[1] += size

    for pkt in capture.packets:
        d = dissect_packet(pkt, capture.linktype)
        if d is None:
            continue
        size = len(pkt.data)
        for mac in (d["mac_src"], d["mac_dst"]):
            if mac:
                add("macs", mac, size)
        if d["l3"] in ("ipv4", "ipv6", "arp"):
            add("ips", d["src"], size)
            add("ips", d["dst"], size)
    excess_macs = len(overflow["macs"])
    excess_ips = len(overflow["ips"])
    if excess_macs or excess_ips:
        capture.stats["excess_endpoints"] = {"macs": excess_macs, "ips": excess_ips}
    return {
        "macs": _endpoint_rows(tables["macs"]),
        "ips": _endpoint_rows(tables["ips"]),
        "excess_macs": excess_macs,
        "excess_ips": excess_ips,
    }


_RESPONSE_START_RE = re.compile(rb"\n(HTTP/\d\.\d \d{3})")


def _http_exchange_sentence(index: int, data: bytes) -> str | None:
    request = parse_http(data)
    if request is None or request["direction"] != "request":
        return None
    host = request["headers"].get("host", "")
    sentence = f"stream {index}: {request['method']} {host}{request['path']}"
    boundary = _RESPONSE_START_RE.search(data)
    response = parse_http(data[boundary.start(1) :]) if boundary else None
    if response is not None and response["direction"] == "response":
        sentence += f" answered {response['status']} {response['reason']}".rstrip()
    return sentence


_FTP_UPLOADS = frozenset({"STOR", "STOU", "APPE"})
_FTP_LISTINGS = frozenset({"LIST", "NLST", "MLSD"})


def _ftp_sentences(sessions: list[dict]) -> list[str]:
    lines = []
    for session in sessions:
        parts = []
        for item in session["transfers"]:
            if item["verb"] in _FTP_LISTINGS:
                parts.append(f"listed a directory ({item['verb']})")
            elif item["status"] != "ok":
                parts.append(f"{item['verb']} {item['name']} ({item['status']})")
            else:
                action = "uploaded" if item["verb"] in _FTP_UPLOADS else "downloaded"
                tail = ", corrupted" if item.get("damaged") else ""
                parts.append(f"{action} {item['name']} ({item['bytes']} bytes{tail})")
        who = f"user {session['user']}" if session["user"] else "no login seen"
        line = f"FTP session on stream {session['control']} ({session['client']} to {session['server']}): {who}"
        lines.append(line + ("; " + "; ".join(parts) if parts else "") + ".")
    return lines


def build_summary(capture: Capture, streams: list[dict]) -> list[str]:
    material = capture.stats.get("_stream_material") or []
    sentences: list[str] = []
    tls_rows = [row for row, entry in zip(streams, material, strict=True) if entry["tls_class"] and entry["bytes"] > 0]
    if tls_rows:
        names = sorted({row["sni"] for row in tls_rows if row["sni"]})
        servers = ", ".join(names) if names else "no server name (SNI) was visible"
        sentences.append(f"{len(tls_rows)} encrypted TLS conversations; server names: {servers}.")
        sentences.append(
            "The TLS payload is encrypted. Without a key log (SSLKEYLOGFILE) or the server private key it cannot be"
            " read here; no key was found in this capture."
        )
    decrypted_rows = [row for row, entry in zip(streams, material, strict=True) if entry.get("decrypted")]
    if decrypted_rows:
        names = sorted({row["sni"] for row in decrypted_rows if row["sni"]})
        hosts = f" ({', '.join(names)})" if names else ""
        sentences.append(f"{len(decrypted_rows)} TLS conversations decrypted with the supplied key log{hosts}.")
    http_lines = [
        line
        for index, entry in enumerate(material)
        if entry["proto"] == "http"
        for line in [_http_exchange_sentence(index, entry["data"])]
        if line is not None
    ]
    if http_lines:
        sentences.append(f"{len(http_lines)} cleartext HTTP exchanges: " + "; ".join(http_lines[:8]) + ".")
    dns_names = sorted({name for entry in material for name in entry.get("dns_names", [])})
    if dns_names:
        sentences.append(f"{len(dns_names)} distinct DNS names looked up: " + ", ".join(dns_names[:8]) + ".")
    sentences.extend(_ftp_sentences(capture.stats.get("_ftp") or []))
    redis_sessions = capture.stats.get("_redis") or []
    if redis_sessions:
        commands = sum(len(item["commands"]) for item in redis_sessions)
        keys = sum(len(item["keyspace"]) for item in redis_sessions)
        servers = ", ".join(item["server"] for item in redis_sessions[:4])
        sentences.append(f"{len(redis_sessions)} Redis server(s) ({servers}): {commands} commands, {keys} keys set.")
    if not sentences:
        sentences.append("No TLS, cleartext HTTP or DNS conversations were found in this capture.")
    file_comments = [e["text"] for e in capture.stats.get("_comments") or [] if e.get("scope") == "capture file"]
    return [f"Capture file comment: {text[:300]}" for text in file_comments[:3]] + sentences


# ---------------------------------------------------------------------------
# Application parsers: HTTP + DNS over reassembled bytes.
# Pure struct/re work: both return None-or-dict and never raise into the
# route (they run on attacker bytes inside the analyze request); DNS parsing
# performs NO network I/O (query names are data, never addresses to resolve).
# ---------------------------------------------------------------------------

_REQUEST_LINE_RE = re.compile(r"^([A-Z]{1,16}) (\S+) (HTTP/\d\.\d)$")
_STATUS_LINE_RE = re.compile(r"^(HTTP/\d\.\d) (\d{3})(?: (.*))?$")
_BOUNDARY_RE = re.compile(r'boundary="?([^";]+)"?')
_FILENAME_RE = re.compile(r'filename="([^"]*)"')


def parse_http(stream_bytes: bytes) -> dict | None:
    """Parse one HTTP request/response from the head of a reassembled stream.

    Splits on the first \\r\\n\\r\\n; a request line (METHOD PATH HTTP/x.y) vs a
    status line (HTTP/x.y CODE REASON) disambiguates direction; headers go
    into a lower-cased-key dict; the body is sliced to the Content-Length
    claim clamped to the actual bytes (proven exact round-trip). Multipart
    boundaries are sniffed from Content-Type and filename="..." from
    Content-Disposition part headers. Chunked transfer-encoding is NOT
    de-chunked v1: the raw chunked body bytes stay in the stream so
    the flag strategies never lose bytes, recorded as an honesty note.
    Returns None for non-HTTP stream heads.
    """
    head, sep, rest = stream_bytes.partition(b"\r\n\r\n")
    if not sep:
        return None
    lines = head.split(b"\r\n")
    first = lines[0].decode("latin-1")
    request = _REQUEST_LINE_RE.match(first)
    if request is not None:
        result: dict = {
            "direction": "request",
            "method": request.group(1),
            "path": request.group(2),
            "version": request.group(3),
        }
    else:
        status = _STATUS_LINE_RE.match(first)
        if status is None:
            return None
        result = {
            "direction": "response",
            "version": status.group(1),
            "status": int(status.group(2)),
            "reason": status.group(3) or "",
        }
    headers: dict[str, str] = {}
    for line in lines[1:]:
        name, colon, value = line.partition(b":")
        if colon:
            headers[name.strip().decode("latin-1").lower()] = value.strip().decode("latin-1")
    result["headers"] = headers
    content_length = headers.get("content-length")
    if content_length is not None and content_length.isdigit():
        claimed = int(content_length)
        result["content_length"] = claimed
        result["body"] = rest[:claimed]  # clamped to the bytes actually present
        result["body_truncated"] = claimed > len(rest)
    else:
        result["content_length"] = None
        result["body"] = rest
        result["body_truncated"] = False
    boundary: str | None = None
    boundary_match = _BOUNDARY_RE.search(headers.get("content-type", ""))
    if boundary_match is not None:
        boundary = boundary_match.group(1)
        result["multipart_boundary"] = boundary
        result["filenames"] = _multipart_filenames(rest, boundary)
    else:
        result["multipart_boundary"] = None
        result["filenames"] = []
    transfer_encoding = headers.get("transfer-encoding", "")
    result["chunked"] = "chunked" in transfer_encoding.lower()
    if result["chunked"]:
        result["notes"] = ["transfer-encoding: chunked, so the body is left raw (not de-chunked)"]
    return result


def _multipart_filenames(body: bytes, boundary: str) -> list[str]:
    """Extract filename="..." from each multipart part's Content-Disposition."""
    names: list[str] = []
    delimiter = ("--" + boundary).encode("latin-1")
    for part in body.split(delimiter):
        part_head, sep, _rest = part.partition(b"\r\n\r\n")
        if not sep:
            continue
        for line in part_head.split(b"\r\n"):
            name, colon, value = line.partition(b":")
            if colon and name.strip().lower() == b"content-disposition":
                match = _FILENAME_RE.search(value.decode("latin-1"))
                if match is not None:
                    names.append(match.group(1))
    return names


def parse_dns_name(buf: bytes, offset: int) -> tuple[str, int]:
    """Walk length-prefixed DNS labels from ``offset``.

    A label byte with the 0xC0 mask is a compression pointer: the pointed
    chain is followed with a >20-hop jump cap (the cycle defense), while the
    RETURNED end offset is always where the name field ends IN THE ORIGINAL
    STREAM: right after the 2 pointer bytes, never the followed-chain end
    (the end-offset trap: overwriting it desynchronizes every subsequent
    record). Returns (name, end_offset); truncated or cyclic names bail with
    a partial/empty name, never a raise.
    """
    labels: list[str] = []
    end = -1
    pos = offset
    jumps = 0
    while True:
        if pos >= len(buf):
            break  # truncated name: bail with what we have
        length = buf[pos]
        if length == 0:
            pos += 1
            break
        if (length & 0xC0) == 0xC0:
            if pos + 2 > len(buf):
                break
            if end < 0:
                end = pos + 2  # the name field ends HERE in the original stream
            jumps += 1
            if jumps > 20:
                break  # pointer cycle: bail with the partial name
            pos = ((length & 0x3F) << 8) | buf[pos + 1]
            continue
        if pos + 1 + length > len(buf):
            break
        labels.append(buf[pos + 1 : pos + 1 + length].decode("latin-1"))
        pos += 1 + length
    if end < 0:
        end = pos
    return ".".join(labels), end


def _parse_dns_core(payload: bytes, with_offsets: bool = False) -> tuple[dict, int] | None:
    if len(payload) < 12:
        return None
    txid, flags, qdcount, ancount, nscount, arcount = struct.unpack_from(">HHHHHH", payload, 0)
    pos = 12
    questions: list[dict] = []
    answers: list[dict] = []
    for _ in range(qdcount):
        if pos >= len(payload):
            return None
        name, pos = parse_dns_name(payload, pos)
        if pos + 4 > len(payload):
            return None
        qtype, qclass = struct.unpack_from(">HH", payload, pos)
        pos += 4
        questions.append({"name": name, "type": qtype, "class": qclass})
    for _ in range(ancount):
        if pos >= len(payload):
            return None
        name, pos = parse_dns_name(payload, pos)
        if pos + 10 > len(payload):
            return None
        rtype, rclass, ttl, rdlength = struct.unpack_from(">HHIH", payload, pos)
        pos += 10
        # The lying rdlength clamps to the bytes actually present.
        take = min(rdlength, len(payload) - pos)
        rdata_offset = pos
        rdata = payload[pos : pos + take]
        pos += take
        entry: dict = {
            "name": name,
            "type": rtype,
            "class": rclass,
            "ttl": ttl,
            "rdata": rdata,
        }
        if with_offsets:
            entry["rdata_offset"] = rdata_offset
        if rtype == 16:  # TXT: length-prefixed character-strings
            strings: list[str] = []
            p = 0
            while p < len(rdata):
                slen = rdata[p]
                strings.append(rdata[p + 1 : p + 1 + slen].decode("latin-1"))
                p += 1 + slen
            entry["txt"] = strings
        answers.append(entry)
    message = {
        "id": txid,
        "flags": flags,
        "qdcount": qdcount,
        "ancount": ancount,
        "nscount": nscount,
        "arcount": arcount,
        "questions": questions,
        "answers": answers,
    }
    for _ in range(nscount + arcount):
        if pos >= len(payload):
            break
        _name, pos = parse_dns_name(payload, pos)
        if pos + 10 > len(payload):
            pos = len(payload)
            break
        pos += 10 + min(struct.unpack_from(">H", payload, pos + 8)[0], len(payload) - pos - 10)
    return message, pos


def parse_dns_message(payload: bytes) -> dict | None:
    """Parse a DNS message: 12-byte header (six u16 fields), question names, and
    answer fields (name via parse_dns_name so compression pointers resolve
    without desynchronizing the walk; type, TXT is 16, class, ttl, rdlength
    clamped to the bytes present, TXT rdata character-strings). Malformed DNS
    → None, never a raise. No network I/O: names are data, never resolved.
    """
    parsed = _parse_dns_core(payload)
    return None if parsed is None else parsed[0]


_DNS_TYPE_NAMES = {1: "A", 2: "NS", 5: "CNAME", 12: "PTR", 16: "TXT", 28: "AAAA"}


def _render_dns_rdata(rtype: int, entry: dict, view: bytes) -> str:
    rdata = entry["rdata"]
    if rtype == 1 and len(rdata) == 4:
        return _ipv4_str(rdata)
    if rtype == 28 and len(rdata) == 16:
        return ipaddress.IPv6Address(rdata).compressed
    if rtype in (2, 5, 12):
        return parse_dns_name(view, entry["rdata_offset"])[0]
    if rtype == 16:
        return " ".join(entry["txt"])
    return rdata[:32].hex()


def decode_dns_stream(combined: bytes) -> dict | None:
    messages: list[dict] = []
    names: list[str] = []
    pos = 0
    while pos < len(combined) and len(messages) < MAX_DNS_MESSAGES:
        view = combined[pos:]
        parsed = _parse_dns_core(view, with_offsets=True)
        if parsed is None:
            break
        message, end = parsed
        queries = [question["name"] for question in message["questions"]]
        answers = [
            {
                "name": answer["name"],
                "type_name": _DNS_TYPE_NAMES.get(answer["type"], f"type {answer['type']}"),
                "rdata": _render_dns_rdata(answer["type"], answer, view),
            }
            for answer in message["answers"]
        ]
        names.extend(queries)
        names.extend(answer["name"] for answer in answers)
        messages.append({"id": message["id"], "queries": queries, "answers": answers})
        pos += end
    if not messages:
        return None
    return {
        "messages": messages,
        "names": names,
        "truncated": pos < len(combined) and len(messages) >= MAX_DNS_MESSAGES,
    }


# ---------------------------------------------------------------------------
# Stream reassembly: canonical 5-tuple flows, TCP seq-ordered
# dict merge with the SYN+1 seeding rule, UDP packet-order concatenation.
# ---------------------------------------------------------------------------


def _tls_record_head(data: bytes) -> bool:
    return len(data) >= 3 and data[0] in (0x16, 0x17) and data[1] == 3 and data[2] <= 4


def _tls_record_like(data: bytes) -> bool:
    return len(data) >= 5 and 0x14 <= data[0] <= 0x17 and data[1] == 3 and data[2] <= 4


def _client_hello_sni(data: bytes) -> str | None:
    if len(data) < 9 or data[0] != 0x16 or data[1] != 3 or data[2] > 4 or data[5] != 1:
        return None
    try:
        record_end = min(len(data), 5 + struct.unpack_from(">H", data, 3)[0])
        pos = 9 + 2 + 32
        pos += 1 + data[pos]
        pos += 2 + struct.unpack_from(">H", data, pos)[0]
        pos += 1 + data[pos]
        extensions_end = min(record_end, pos + 2 + struct.unpack_from(">H", data, pos)[0])
        pos += 2
        while pos + 4 <= extensions_end:
            ext_type, ext_len = struct.unpack_from(">HH", data, pos)
            ext_end = min(extensions_end, pos + 4 + ext_len)
            if ext_type == 0:
                cursor = pos + 6
                while cursor + 3 <= ext_end:
                    name_type = data[cursor]
                    name_len = struct.unpack_from(">H", data, cursor + 1)[0]
                    if name_type == 0 and cursor + 3 + name_len <= ext_end:
                        return data[cursor + 3 : cursor + 3 + name_len].decode("latin-1")
                    cursor += 3 + name_len
                return None
            pos = ext_end
    except (struct.error, IndexError):
        return None
    return None


def _stream_base(segments: list[dict]) -> int | None:
    base: int | None = None
    syn_seq: int | None = None
    for seg in segments:
        if seg["syn"] and not seg["payload"]:
            if syn_seq is None:
                syn_seq = seg["seq"]
            continue
        if not seg["payload"]:
            continue
        if base is None:
            base = seg["seq"]
    if base is None and syn_seq is not None:
        base = syn_seq + 1
    return base


def _segment_layout(segments: list[dict], max_stream_bytes: int) -> list[tuple[int, int, int, float]]:
    base = _stream_base(segments)
    if base is None:
        return []
    layout: list[tuple[int, int, int, float]] = []
    seen_end = 0
    merged_pos = 0
    for seg in sorted(segments, key=lambda s: s["seq"]):
        payload = seg["payload"]
        if not payload or "pkt" not in seg:
            continue
        rel = seg["seq"] - base
        low = max(rel, seen_end)
        high = rel + len(payload)
        if high <= low:
            continue
        take = min(high - low, max_stream_bytes - merged_pos)
        if take <= 0:
            break
        layout.append((merged_pos, take, seg["pkt"], seg["ts"]))
        merged_pos += take
        seen_end = high
    return layout


def _merge_segments(segments: list[dict], max_stream_bytes: int) -> tuple[bytes, bool, bool]:
    """Seq-ordered reassembly of one direction's segments.

    Segments are sorted by seq and merged through a {seq_offset: byte} dict:
    retransmissions write the same offsets so the dict IS the dedup mechanism
    (no duplicated bytes without special-casing), and out-of-order arrival is
    accepted by construction. The base seq is seeded from the first
    DATA-BEARING segment; a bare SYN contributes no bytes, and a data-less
    direction anchors its base at syn.seq + 1 (the SYN+1 pitfall: the first
    data byte is syn.seq + 1, never the SYN's own seq). MAX_STREAM_BYTES caps
    the merged dict (cap wins over data); an HTTP head whose Content-Length
    claim exceeds the received body flags http_short (the flow ended
    mid-body). Returns (reassembled_bytes, cap_fired, http_short).
    """
    base = _stream_base(segments)
    if base is None:
        return b"", False, False
    merged: dict[int, int] = {}
    capped = False
    for seg in sorted(segments, key=lambda s: s["seq"]):
        payload = seg["payload"]
        if not payload:
            continue
        for i, byte in enumerate(payload):
            if len(merged) >= max_stream_bytes:
                capped = True
                break
            merged[seg["seq"] - base + i] = byte
        if capped:
            break
    data = bytes(merged[k] for k in sorted(merged))
    http_short = False
    parsed = parse_http(data)
    if parsed is not None and parsed.get("content_length") is not None:
        if parsed["content_length"] > len(parsed["body"]):
            http_short = True
    return data, capped, http_short


def build_streams(capture: Capture) -> list[dict]:
    """Group dissected packets into bidirectional TCP/UDP stream rows.

    Flows key on the canonical tuple sorted([(src, sport, dst, dport),
    (dst, dport, src, sport)]): TCP and UDP conversations group across both
    directions the same way (UDP segments carry a synthesized packet-order
    seq since the protocol has none). Rows carry the pinned key set {index,
    proto, src, dst, sport, dport, bytes, packets, truncated}: index/proto/
    src/dst/sport/dport from the first-seen direction, bytes the reassembled
    size, packets the per-flow count, truncated True when MAX_STREAM_BYTES
    fired (cap wins over data) or an HTTP body ended mid-transfer. MAX_STREAMS
    bounds the flow table (excess conversations counted in
    stats.excess_streams, not stored); rows are ordered by first-seen packet
    index. Port labels are display metadata: no byte is ever
    dropped for a mislabeled flow. The reassembled bytes ride in
    capture.stats["_stream_material"] (aligned by row index) for the stream
    route: an internal key never part of the analyze response's stats
    projection, written before register_capture so registry entries stay
    immutable-after-store.
    """
    stats = capture.stats
    max_streams = MAX_STREAMS
    max_stream_bytes = MAX_STREAM_BYTES
    flows: dict[tuple, dict] = {}
    order: list[tuple] = []
    excess = 0
    joined: set[int] = set()
    for pkt in capture.packets:
        d = dissect_packet(pkt, capture.linktype)
        if d is None or d["l4"] not in ("tcp", "udp", "sctp"):
            continue
        fwd = (d["src"], d["sport"], d["dst"], d["dport"])
        rev = (d["dst"], d["dport"], d["src"], d["sport"])
        key = tuple(sorted([fwd, rev]))
        flow = flows.get(key)
        if flow is None:
            if len(flows) >= max_streams:
                excess += 1
                continue
            flow = {"first": fwd, "l4": d["l4"], "dirs": {}, "packets": 0, "first_pkt": pkt.index}
            flows[key] = flow
            order.append(key)
        joined.add(pkt.index)
        flow["packets"] += 1
        sctp_meta = d.get("sctp")
        if sctp_meta:
            agg = flow.get("sctp")
            if agg is None:
                agg = flow["sctp"] = {"chunks": 0, "sids": set(), "ppids": set()}
            agg["chunks"] += sctp_meta["chunks"]
            for sid in sctp_meta["sids"]:
                agg["sids"].add(sid)
            for ppid in sctp_meta["ppids"]:
                agg["ppids"].add(ppid)
        pair = [d.get("mac_src"), d.get("mac_dst")]
        if pair[0] and pair[1]:
            pairs = flow.setdefault("mac_pairs", [])
            if list(pair) not in pairs:
                pairs.append(list(pair))
        if d["payload"] and "first_data" not in flow:
            flow["first_data"] = {
                "frame": pkt.index + 1,  # Wireshark numbers frames 1-based
                "mac_src": d.get("mac_src"),
                "bytes": len(d["payload"]),
            }
        dir_state = flow["dirs"].get(fwd)
        if dir_state is None:
            dir_state = {"segments": [], "next_seq": 0}
            flow["dirs"][fwd] = dir_state
        seq = d["seq"]
        if seq is None:
            # UDP has no sequence numbers: packet order IS the order, so
            # synthesize running seq offsets for the shared merge mechanism.
            seq = dir_state["next_seq"]
            dir_state["next_seq"] = seq + len(d["payload"])
        dir_state["segments"].append(
            {
                "seq": seq,
                "payload": d["payload"],
                "syn": d["flags_syn"],
                "fin": d["flags_fin"],
                "pkt": pkt.index,
                "ts": pkt.ts,
            }
        )
    rows: list[dict] = []
    material: list[dict] = []
    for index, key in enumerate(order):
        flow = flows[key]
        combined = b""
        cap_fired = False
        http_short = False
        directions: list[bytes] = []
        dir_meta: list[dict] = []
        for dir_key, dir_state in flow["dirs"].items():
            data, dir_capped, dir_short = _merge_segments(dir_state["segments"], max_stream_bytes)
            dir_meta.append(
                {
                    "src": dir_key[0],
                    "sport": dir_key[1],
                    "dst": dir_key[2],
                    "dport": dir_key[3],
                    "start": len(combined),
                    "length": len(data),
                    "layout": [
                        (len(combined) + start, length, pkt, ts)
                        for start, length, pkt, ts in _segment_layout(dir_state["segments"], max_stream_bytes)
                    ],
                }
            )
            directions.append(data)
            combined += data
            cap_fired = cap_fired or dir_capped
            http_short = http_short or dir_short
        proto = _labeled_proto(flow["l4"], flow["first"][1], flow["first"][3])
        dns = (
            decode_dns_stream(combined) if flow["l4"] == "udp" and 53 in (flow["first"][1], flow["first"][3]) else None
        )
        sni = next((name for name in map(_client_hello_sni, directions) if name is not None), None)
        tls = (
            flow["l4"] == "tcp"
            and any(_tls_record_head(d) for d in directions)
            and (443 in (flow["first"][1], flow["first"][3]) or sni is not None)
        )
        tls_class = tls or proto == "tls" or any(_tls_record_like(d) for d in directions)
        row = {
            "index": index,
            "proto": proto,
            "src": flow["first"][0],
            "dst": flow["first"][2],
            "sport": flow["first"][1],
            "dport": flow["first"][3],
            "bytes": len(combined),
            "packets": flow["packets"],
            "truncated": cap_fired or http_short,
            "macs": flow.get("mac_pairs", []),
            "first_data": flow.get("first_data"),
            "tls": tls,
            "sni": sni,
        }
        rows.append(row)
        material.append(
            {
                "proto": proto,
                "endpoints": [list(direction) for direction in flow["dirs"]],
                "bytes": len(combined),
                "packets": flow["packets"],
                "truncated_by_cap": cap_fired,
                "first_packet": flow["first_pkt"],
                "tls_class": tls_class,
                "dns": dns,
                "dns_names": dns["names"] if dns else [],
                "dirs": dir_meta,
                "l4": flow["l4"],
                "data": combined,
            }
        )
        if flow.get("sctp"):
            # Bounded DATA-chunk metadata for SCTP flows, internal
            # material only, the pinned row shape stays untouched.
            material[-1]["sctp"] = {
                "chunks": flow["sctp"]["chunks"],
                "sids": sorted(flow["sctp"]["sids"])[:16],
                "ppids": sorted(flow["sctp"]["ppids"])[:16],
            }
    stats["_stream_material"] = material
    # Internal strategy bookkeeping: which packets already
    # contributed their bytes to a stream, run_strategies raw-scans only the
    # REST so a flag in a non-TCP/UDP packet (ARP, junk, undissected frames)
    # is still found while joined bytes are never scanned twice. Both keys
    # are written before register_capture like _stream_material.
    stats["_joined_packets"] = joined
    stats["excess_streams"] = excess
    return rows


# ---------------------------------------------------------------------------
# Flag hunting: six ranked strategies over the reassembled
# material + the flag_matches oracle port. Pure data transforms: decode and
# carving NEVER execute anything (carved files are inert bytes until
# the operator explicitly Loads them via /api/load). Every scan is a linear
# pass over MAX_STREAM_BYTES-capped buffers; regexes are fixed linear-shape
# patterns with no nested quantifiers over attacker length.
# ---------------------------------------------------------------------------

# Strategy 1: flag-shape scan. Proven: finds flag{plain_in_stream_77} AND the
# near-miss "flag{ and a fake{brace}" (one greedy shape match), which is
# exactly why oracle grading exists.
_FLAG_SHAPE_RE = re.compile(rb"(?:flag|ctf|FLAG|CTF|picoCTF|HTB|pwn)\{[^}\n]{1,200}\}")
# Strategy 2: base64 candidate tokens, gated strictly by _decode_b64_token.
_B64_TOKEN_RE = re.compile(rb"[A-Za-z0-9+/]{16,}={0,2}")
# Strategy 3: hex runs (>= 20 chars so deadbeef00112233 is below the floor),
# even-length + printability gated by _decode_hex_token.
_HEX_TOKEN_RE = re.compile(rb"[0-9a-fA-F]{20,}")
# Strategy 5: DNS long-label exfil heuristic (heuristic-only v1; proven on
# e99a18c428b8.dfa2279a.upd4te.example.com).
_DNS_EXFIL_LABEL_RE = re.compile(r"[0-9a-f]{8,}")

# Strategy 6: the 28-style magic table (detect_kind's sibling): carved
# objects become Extract-able rows; ELF/PE additionally offer Load.
_CARVE_MAGICS: list[tuple[bytes, str]] = [
    (b"\x7fELF", "elf"),
    (b"PK\x03\x04", "zip"),
    (b"\x1f\x8b", "gz"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"%PDF", "pdf"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"Rar!\x1a\x07", "rar"),
    (b"BM", "bmp"),
    (b"MZ", "pe"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"),
]

# Carve bounding: PNG ends exactly at IEND+8, zip at its EOCD; every other
# format takes a capped window from the magic start (no cheap end marker).
_CARVE_WINDOW_BYTES = 16 * 1024 * 1024

# The staged-carve caps: _CARVE_CHUNK_BYTES is the archives
# _capped_copy chunk shape; MAX_CARVE_BYTES carries MAX_MEMBER_BYTES
# semantics (archives.py's 256 MB /api/load RAM guard) as its own
# env-overridable const so tests can monkeypatch it without touching
# archives' surface.
_CARVE_CHUNK_BYTES = 1024 * 1024
MAX_CARVE_BYTES = int(os.environ.get("TRIAGE_PCAP_MAX_CARVE_BYTES", str(256 * 1024 * 1024)))

# The strategy reliability order as rank integers, the sort key's
# second component after the verified/shape-only split.
_STRATEGY_ORDER = {
    "plaintext": 0,
    "redis_fragments": 1,
    "base64": 2,
    "hex": 3,
    "arp_metadata": 4,
    "header_bytes": 5,
    "xor_reply": 6,
    "http_objects": 7,
    "dns_exfil": 8,
    "carve_files": 9,
    "redis_state": 10,
    # Codec decodes (GSM7/BCD/XOR-crib: the decode-and-rescan
    # family, ranked below the byte-format decodes) and the structural
    # fallback inference row, always last: it is the least specific signal.
    "codec_gsm7": 11,
    "codec_bcd": 12,
    "codec_xor_crib": 13,
    "structural": 14,
}
_MAX_REDIS_STATE_CHARS = 400
_HEADER_BYTE_OFFSETS = 64
_MIN_HEADER_GROUP = 5
_MAX_HEADER_GROUP = 100_000
_XOR_KEY_BYTES = range(4, 65)
_MAX_XOR_MESSAGES = 64
_MAX_XOR_MESSAGE_BYTES = 64 * 1024
_MAX_XOR_KEYS = 16
_MAX_XOR_DETAIL_CHARS = 300

# Findings hygiene (furto-class capture feedback): shape-only carve rows are
# the flood vector: every magic byte in every random blob becomes a row.
# Verified rows are NEVER capped (oracle evidence); shape-only carve rows cap
# at this many per capture with a suppression sentinel naming the count.
_MAX_SHAPE_ONLY_CARVE = int(os.environ.get("TRIAGE_PCAP_MAX_SHAPE_CARVE_ROWS", "200"))


def flag_matches(candidate: str, flags_text: str) -> bool:
    """The flag oracle, ported verbatim (source of truth: the oracle at
    scripts/flag_oracle.py:8-19),
    identical semantics: candidate.strip(); per flags_text line (skip
    empties): ^...$-wrapped lines via re.fullmatch, else exact equality after
    strip; any line match wins. triage_web runtime code never imports
    scripts/ (the dependency-direction prohibition): the parity test in
    tests/test_pcap.py imports BOTH implementations and asserts identical
    outputs over a candidate/flags matrix. flags_text is flags.txt CONTENT
    (literal lines + ^anchored$ regex lines), never a free-form regex
    evaluated against attacker bytes."""
    cand = candidate.strip()
    for line in flags_text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("^") and line.endswith("$"):
            matched = False
            try:
                matched = re.fullmatch(line, cand) is not None
            except re.error:
                # A malformed anchored line grades False instead of raising:
                # the route-level never-raise contract for hostile
                # flag_pattern bytes. The parity matrix covers the
                # oracle's valid-line domain, where behavior is identical.
                matched = False
            if matched:
                return True
        elif cand == line:
            return True
    return False


def _decode_b64_token(token: bytes) -> bytes | None:
    """Strategy 2's strict gate, in the research-proven order: len % 4 == 0
    FIRST, then base64.b64decode(token, validate=True) inside try/except
    binascii.Error (validate=True raises binascii.Error for non-alphabet
    bytes), then a minimum decoded length of 8, junk like ``AbCd1234``
    (6 noise bytes) filters out. Returns the decoded bytes or None."""
    if len(token) % 4 != 0:
        return None
    try:
        decoded = base64.b64decode(token, validate=True)
    except binascii.Error:
        return None
    if len(decoded) < 8:
        return None
    return decoded


def _decode_hex_token(token: bytes) -> bytes | None:
    """Strategy 3's gate: even length enforced, bytes.fromhex, then the
    >= 90% printable-ASCII check AFTER decoding (deadbeef00112233-style noise
    decodes to unprintable bytes and filters out; 464c...7d decodes to
    FLAG{hex_encoded_layer} and passes). Returns the decoded bytes or None."""
    if len(token) % 2 != 0:
        return None
    decoded = bytes.fromhex(token.decode("ascii"))
    printable = sum(1 for byte in decoded if 32 <= byte <= 126 or byte in (9, 10, 13))
    if printable / len(decoded) < 0.9:
        return None
    return decoded


_FLAG_FORMAT_RE = re.compile(r"([A-Za-z0-9_\-]{1,40})(\{(?:\.\.\.)?\}|\[(?:\.\.\.)?\]|\((?:\.\.\.)?\))?")
_CUSTOM_FLAG_SHAPE: contextvars.ContextVar[re.Pattern[bytes] | None] = contextvars.ContextVar(
    "custom_flag_shape", default=None
)


def compile_flag_format(text: str | None) -> re.Pattern[bytes] | None:
    text = (text or "").strip()
    if not text:
        return None
    match = _FLAG_FORMAT_RE.fullmatch(text)
    if match is None:
        raise ValueError("flag format must look like PREFIX, PREFIX{...}, PREFIX[...] or PREFIX(...)")
    prefix, brackets = match.group(1), match.group(2) or "{}"
    opening, closing = re.escape(brackets[0]), re.escape(brackets[-1])
    return re.compile(f"{re.escape(prefix)}{opening}[^{closing}\\n]{{1,200}}{closing}".encode())


@contextlib.contextmanager
def flag_shape(pattern: re.Pattern[bytes] | None):
    token = _CUSTOM_FLAG_SHAPE.set(pattern)
    try:
        yield
    finally:
        _CUSTOM_FLAG_SHAPE.reset(token)


def _flag_shape_matches(data: bytes) -> list[bytes]:
    found = {match.span(): match.group(0) for match in _FLAG_SHAPE_RE.finditer(data)}
    custom = _CUSTOM_FLAG_SHAPE.get()
    if custom is not None:
        found.update({match.span(): match.group(0) for match in custom.finditer(data)})
    return [found[span] for span in sorted(found)]


def scan_plaintext(data: bytes, location: dict) -> list[dict]:
    """Strategy 1: the flag-shape regex over raw bytes. Also the re-scan for
    strategies 2 and 3's decoded bytes (the decode-and-rescan chain)."""
    return [
        {
            "strategy": "plaintext",
            "value": value.decode("latin-1"),
            "location": location,
            "confidence": "shape-only",
        }
        for value in _flag_shape_matches(data)
    ]


def scan_base64(data: bytes, location: dict) -> list[dict]:
    """Strategy 2: strict-gated base64 tokens whose decoded bytes re-scan as
    plaintext flags; decoded_from records the token (the findings view
    shows the decode chain)."""
    rows: list[dict] = []
    for match in _B64_TOKEN_RE.finditer(data):
        token = match.group(0)
        decoded = _decode_b64_token(token)
        if decoded is None:
            continue
        for found in scan_plaintext(decoded, location):
            found["strategy"] = "base64"
            found["decoded_from"] = token.decode("latin-1")
            rows.append(found)
    return rows


def scan_hex(data: bytes, location: dict) -> list[dict]:
    """Strategy 3: printability-gated hex runs whose decoded bytes re-scan as
    plaintext flags; decoded_from records the token."""
    rows: list[dict] = []
    for match in _HEX_TOKEN_RE.finditer(data):
        token = match.group(0)
        decoded = _decode_hex_token(token)
        if decoded is None:
            continue
        for found in scan_plaintext(decoded, location):
            found["strategy"] = "hex"
            found["decoded_from"] = token.decode("latin-1")
            rows.append(found)
    return rows


_HOSTNAME_RE = re.compile(r"[A-Za-z0-9_.*-]+")
_BINARY_PREVIEW_BYTES = 32
_CARVE_INFLATE_BYTES = 1024 * 1024
_BMP_DIB_SIZES = (12, 40, 52, 56, 64, 108, 124)


def _is_printable_text(value: str) -> bool:
    return all(ch in "\t\r\n" or 32 <= ord(ch) < 127 or 160 <= ord(ch) for ch in value)


def _binary_label(value: str) -> str:
    raw = value.encode("latin-1", errors="replace")
    preview = raw[:_BINARY_PREVIEW_BYTES].hex(" ")
    more = " ..." if len(raw) > _BINARY_PREVIEW_BYTES else ""
    return f"[binary {len(raw)} B] {preview}{more}"


def http_objects(data: bytes, location: dict) -> list[dict]:
    """Strategy 4: request/response bodies + multipart filenames from the
    reassembled stream's HTTP head (parse_http output: never re-parsed)."""
    rows: list[dict] = []
    parsed = parse_http(data)
    if parsed is None:
        return rows
    if parsed["body"]:
        rows.append(
            {
                "strategy": "http_objects",
                "value": parsed["body"].decode("latin-1"),
                "location": location,
                "confidence": "shape-only",
            }
        )
    for filename in parsed["filenames"]:
        rows.append(
            {
                "strategy": "http_objects",
                "value": filename,
                "location": location,
                "confidence": "shape-only",
            }
        )
    return rows


def dns_exfil(data: bytes, location: dict) -> list[dict]:
    """Strategy 5: query names + TXT rdata matched by the [0-9a-f]{8,}
    long-label heuristic (heuristic-only v1: no reverse lookups, no network
    I/O; parse_dns_message output, never re-parsed)."""
    rows: list[dict] = []
    message = parse_dns_message(data)
    if message is None:
        return rows
    reported: set[str] = set()
    for question in message["questions"]:
        name = question["name"]
        if name in reported:
            continue
        if _HOSTNAME_RE.fullmatch(name) and any(_DNS_EXFIL_LABEL_RE.search(label) for label in name.split(".")):
            reported.add(name)
            rows.append(
                {
                    "strategy": "dns_exfil",
                    "value": name,
                    "location": location,
                    "confidence": "shape-only",
                }
            )
    for answer in message["answers"]:
        for text in answer.get("txt", []):
            if text in reported:
                continue
            if _is_printable_text(text) and _DNS_EXFIL_LABEL_RE.search(text):
                reported.add(text)
                rows.append(
                    {
                        "strategy": "dns_exfil",
                        "value": text,
                        "location": location,
                        "confidence": "shape-only",
                    }
                )
    return rows


def _carve_end(data: bytes, start: int, kind: str) -> int:
    """Per-format end bound for one carved object: PNG ends exactly at
    IEND+8 (the proven bounding: buf[s:e] equals the built PNG bytes); zip
    ends at its EOCD (PK\\x05\\x06 tail-scan) plus its declared comment length
    clamped to the buffer; every other format takes a capped window from the
    magic start (ELF/PE have no cheap end marker)."""
    window_end = min(start + _CARVE_WINDOW_BYTES, len(data))
    if kind == "png":
        iend = data.find(b"IEND", start)
        if iend != -1:
            return min(iend + 8, len(data))
        return window_end
    if kind == "zip":
        eocd = data.rfind(b"PK\x05\x06", start)
        if eocd != -1 and eocd + 22 <= len(data):
            comment_len = struct.unpack_from("<H", data, eocd + 20)[0]
            return min(eocd + 22 + comment_len, window_end)
        return window_end
    return window_end


def _validated_carve_end(data: bytes, start: int, kind: str) -> int | None:
    if kind == "bmp":
        if start + 26 > len(data) or data[start + 6 : start + 10] != bytes(4):
            return None
        size, dib = struct.unpack_from("<I", data, start + 2)[0], struct.unpack_from("<I", data, start + 14)[0]
        if dib not in _BMP_DIB_SIZES or size < 14 + dib or start + size > len(data):
            return None
        return start + size
    if kind == "pe":
        if start + 0x40 > len(data):
            return None
        pe_offset = struct.unpack_from("<I", data, start + 0x3C)[0]
        if pe_offset < 0x40 or data[start + pe_offset : start + pe_offset + 4] != b"PE" + bytes(2):
            return None
        return _carve_end(data, start, kind)
    if kind == "gz":
        if start + 10 > len(data) or data[start + 2] != 8 or data[start + 3] & 0xE0:
            return None
        chunk = bytes(data[start : start + _CARVE_WINDOW_BYTES])
        inflater = zlib.decompressobj(31)
        try:
            produced = inflater.decompress(chunk, _CARVE_INFLATE_BYTES)
        except zlib.error:
            return None
        if inflater.eof:
            return start + len(chunk) - len(inflater.unused_data)
        if not produced:
            return None
        return _carve_end(data, start, kind)
    return _carve_end(data, start, kind)


def carve_files(data: bytes, location: dict) -> tuple[list[dict], list[dict]]:
    """Strategy 6: scan the bytes for the magic table and bound each hit.

    Returns (finding rows, carved objects). Finding rows carry the kind as
    the value plus the offset in their location; carved objects are
    {kind, offset, data} byte slices: inert data until explicitly Loaded."""
    rows: list[dict] = []
    carved: list[dict] = []
    for magic, kind in _CARVE_MAGICS:
        start = data.find(magic)
        while start != -1:
            end = _validated_carve_end(data, start, kind)
            if end is None:
                start = data.find(magic, start + len(magic))
                continue
            carved.append({"kind": kind, "offset": start, "data": bytes(data[start:end])})
            rows.append(
                {
                    "strategy": "carve_files",
                    "value": kind,
                    "location": {**location, "offset": start},
                    "confidence": "shape-only",
                }
            )
            start = data.find(magic, start + len(magic))
    return rows, carved


def scan_redis(material: list[dict]) -> tuple[list[dict], list[dict]]:
    rows: list[dict] = []
    sessions = pcap_redis.build_sessions(material)
    for session in sessions:
        state = session.pop("_state")
        location = {"stream": session["streams"][0] if session["streams"] else None, "packet": session["packet"]}
        found: dict[str, dict] = {}
        for candidate in pcap_redis.assemble(state):
            data = candidate["text"].encode("latin-1")
            for scan in (scan_plaintext, scan_base64, scan_hex):
                for row in scan(data, location):
                    if row["value"] in found:
                        continue
                    row["strategy"] = "redis_fragments"
                    row["detail"] = f"{session['server']}: {candidate['label']}"
                    found[row["value"]] = row
        rows.extend(found.values())
        if not found and session["keyspace"]:
            table = ", ".join(f"{item['key']}={item['value']}" for item in session["keyspace"])
            if len(table) > _MAX_REDIS_STATE_CHARS:
                table = table[:_MAX_REDIS_STATE_CHARS] + "..."
            rows.append(
                {
                    "strategy": "redis_state",
                    "value": table,
                    "location": location,
                    "detail": f"{len(session['keyspace'])} keys on {session['server']}",
                }
            )
    return rows, sessions


def _location_sort_key(location: dict) -> tuple:
    """Deterministic location tiebreak: streams before raw packets, then
    packet index, then carve offset."""
    return (
        location.get("stream") is None,
        location.get("stream") or 0,
        location.get("packet") or 0,
        location.get("offset") or 0,
    )


def scan_header_bytes(packets: list[Packet]) -> list[dict]:
    by_ethertype: dict[bytes, list[Packet]] = {}
    for pkt in packets[:_MAX_HEADER_GROUP]:
        if len(pkt.data) >= 14:
            by_ethertype.setdefault(pkt.data[12:14], []).append(pkt)
    groups = [("", packets[:_MAX_HEADER_GROUP])]
    groups += [(f" with ethertype 0x{kind.hex()}", rows) for kind, rows in by_ethertype.items()]
    found: dict[str, dict] = {}
    for label, group in groups:
        if len(group) < _MIN_HEADER_GROUP:
            continue
        for offset in range(_HEADER_BYTE_OFFSETS):
            members = [pkt for pkt in group if offset < len(pkt.data)]
            column = bytes(pkt.data[offset] for pkt in members)
            for value in _flag_shape_matches(column):
                text = value.decode("latin-1")
                if not _is_printable_text(text):
                    continue
                row = {
                    "strategy": "header_bytes",
                    "value": text,
                    "location": {"packet": members[column.find(value)].index},
                    "confidence": "shape-only",
                    "detail": f"byte {offset} of each frame{label}",
                }
                found.setdefault(text, row)
    return list(found.values())


def _stream_messages(entry: dict) -> list[tuple[int, int, bytes]]:
    messages = []
    for direction, meta in enumerate(entry.get("dirs") or []):
        for start, length, packet, *_ in meta.get("layout") or []:
            size = min(length, _MAX_XOR_MESSAGE_BYTES)
            messages.append((packet, direction, entry["data"][start : start + size]))
    messages.sort(key=lambda item: item[0])
    return messages[:_MAX_XOR_MESSAGES]


def scan_xor_reply(material: list[dict]) -> list[dict]:
    found: dict[str, dict] = {}
    for stream, entry in enumerate(material):
        if entry.get("l4") != "tcp" or entry.get("tls_class"):
            continue
        messages = _stream_messages(entry)
        tried = 0
        for position in range(1, len(messages)):
            packet, direction, payload = messages[position]
            asked_in, asker, question = messages[position - 1]
            reply = payload.rstrip(b"\r\n")
            challenge = question.rstrip(b"\r\n")[-len(reply) :]
            if asker == direction or len(reply) not in _XOR_KEY_BYTES or len(challenge) != len(reply):
                continue
            if all(32 <= byte < 127 for byte in reply) or reply == challenge or tried >= _MAX_XOR_KEYS:
                continue
            tried += 1
            key = bytes(a ^ b for a, b in zip(challenge, reply, strict=True))
            for later, _, cipher in messages[position + 1 :]:
                plain = bytes(byte ^ key[i % len(key)] for i, byte in enumerate(cipher))
                for value in _flag_shape_matches(plain):
                    text = value.decode("utf-8", "replace")
                    if not text.isprintable():
                        continue
                    shown = plain[:_MAX_XOR_DETAIL_CHARS].decode("utf-8", "replace")
                    row = {
                        "strategy": "xor_reply",
                        "value": text,
                        "location": {"stream": stream, "packet": later},
                        "confidence": "shape-only",
                        "detail": f"XOR key {key.hex()} from packets {asked_in + 1} and {packet + 1}: {shown}",
                    }
                    found.setdefault(text, row)
    return list(found.values())


# ---------------------------------------------------------------------------
# Codec plugins over reassembled streams + the structural
# fallback for unknown-IP-proto traffic. The byte math lives in pcap_codecs
# (stdlib-only, imported one-way like pcap_redis); this layer finds bounded
# candidate windows, decodes, and re-scans through the same
# decode-and-rescan chain as base64/hex. Every gate is a linear finditer
# over MAX_STREAM_BYTES-capped buffers and every count below is a cap.
# ---------------------------------------------------------------------------

# MAP USSD parameter discriminator: the DCS octet-string (04 01 0f) followed
# by the USSD-String octet-string header (04 <len>): GSM 03.38 septets sit
# behind it (the whispers-class payload).
_USSD_GATE_RE = re.compile(rb"\x04\x01\x0f\x04")
# MAP address parameter: BER-style tag 0x80 + short-form length 4..18 + an
# international TON/NPI type octet (0x9x): the MSISDN shape.
_BCD_GATE_RE = re.compile(rb"\x80[\x04-\x12][\x90-\x9f]")
_GSM7_MAX_WINDOW = 160  # USSD-String cap (TS 23.038 allows ~182 septets)
_CODEC_GATE_CAP = 32  # gated windows tried per stream, per codec
_CODEC_BCD_MIN_DIGITS = 10
_CODEC_BCD_ROWS = 8  # decoded-address rows per stream
_CODEC_XOR_MESSAGES = 8  # messages swept per stream
_CODEC_XOR_OFFSETS = 16  # crib positions tried per message
_CODEC_XOR_TRIES = 64  # total (message, offset) attempts per stream
_CODEC_XOR_KEY_CAP = 16  # max repeating-key length
_CODEC_XOR_WINDOW = 256  # decrypt window for the shape rescan
_CODEC_PRINTABLE = 0.9
_DEFAULT_CRIB = "flag{"  # used when no flag-format prefix is configured
_STRUCT_MAX_GROUPS = 256
_STRUCT_MAX_MESSAGES = 64  # per group
_STRUCT_MAX_MESSAGE_BYTES = 4096  # per message sample


def _printable_ratio(text: str) -> float:
    """Share of characters meeting _is_printable_text's criterion - the gate
    that keeps decode noise from becoming rows."""
    if not text:
        return 0.0
    printable = sum(1 for ch in text if 32 <= ord(ch) < 127 or ch in "\t\r\n" or ord(ch) >= 160)
    return printable / len(text)


def _printable_ascii_body(shape: bytes) -> bool:
    """True when the flag body between the outer braces is pure printable
    ASCII (0x20-0x7e). Crib-derived XOR "keys" (the crib recovered from the
    flag prefix itself) decode to the crib plus latin-1 junk: the 0.9
    latin-1 tail-ratio gate passes that junk because ``ord(c) >= 160`` counts
    as printable (SMD whispers false positives: body bytes 00, c1, f8, cc
    behind "SMDCC{"). A real decoded flag never contains them."""
    start = shape.find(b"{")
    end = shape.rfind(b"}")
    if start == -1 or end < start:
        return False
    return all(0x20 <= byte <= 0x7E for byte in shape[start + 1 : end])


def _codec_crib() -> str:
    """The configured flag-format prefix ("SMDCC{") as crib when a flag
    format is set, else the generic default."""
    return pcap_codecs.crib_from_pattern(_CUSTOM_FLAG_SHAPE.get()) or _DEFAULT_CRIB


def scan_codecs(material: list[dict], crib: str | None = None) -> list[dict]:
    """Codec plugins over reassembled streams (tcp/udp/sctp alike,
    the codecs are protocol-agnostic byte transforms):

    - codec_gsm7: MAP USSD discriminator gate → GSM 03.38 septet decode →
      printable-gated flag-shape rescan (scan_base64's decode-and-rescan).
    - codec_bcd: MAP address gate → BCD semi-octet decode; long digit
      strings surface as candidates and the oracle grades them.
    - codec_xor_crib: per-direction message sweep deriving repeating keys
      from a known-plaintext crib (default: the flag-format prefix when one
      is configured, else "flag{"); decodes are printable-gated and
      flag-shape rescanned.

    Only decodes that survive their gates become rows; no gate match means
    no row (honest absence). crib=None derives the default."""
    found: dict[str, dict] = {}
    for stream, entry in enumerate(material):
        data = entry.get("data") or b""
        if entry.get("tls_class") or not data:
            continue
        location = {"stream": stream, "packet": entry.get("first_packet")}
        _codec_gsm7_rows(data, location, found)
        _codec_bcd_rows(data, location, found)
        _codec_xor_crib_rows(entry, location, crib, found)
    return list(found.values())


def _codec_gsm7_rows(data: bytes, location: dict, found: dict[str, dict]) -> None:
    for gate in list(_USSD_GATE_RE.finditer(data))[:_CODEC_GATE_CAP]:
        head = gate.end()
        if head + 1 > len(data):
            continue
        length = data[head]
        if not 1 <= length <= _GSM7_MAX_WINDOW or head + 1 + length > len(data):
            continue
        decoded = pcap_codecs.gsm7_unpack(data[head + 1 : head + 1 + length])
        if not decoded or _printable_ratio(decoded) < _CODEC_PRINTABLE:
            continue
        for row in scan_plaintext(decoded.encode("latin-1", "replace"), location):
            row["strategy"] = "codec_gsm7"
            row["decoded_from"] = f"GSM 03.38 septets at stream offset {head + 1}"
            row["detail"] = f"USSD-String ({length} B): {decoded[:_MAX_XOR_DETAIL_CHARS]}"
            found.setdefault(row["value"], row)


def _codec_bcd_rows(data: bytes, location: dict, found: dict[str, dict]) -> None:
    rows = 0
    for gate in list(_BCD_GATE_RE.finditer(data))[:_CODEC_GATE_CAP]:
        if rows >= _CODEC_BCD_ROWS:
            break
        length = gate.group(0)[1]
        start = gate.start() + 2
        content = data[start : start + length]
        if len(content) < length:
            continue
        decoded = pcap_codecs.bcd_decode(content)
        if decoded is None or len(decoded.lstrip("+")) < _CODEC_BCD_MIN_DIGITS:
            continue
        rows += 1
        found.setdefault(
            decoded,
            {
                "strategy": "codec_bcd",
                "value": decoded,
                "location": location,
                "confidence": "shape-only",
                "decoded_from": f"BCD semi-octets at stream offset {start}",
                "detail": f"{len(decoded)} digits from a {length}-byte address value",
            },
        )


def _codec_xor_crib_rows(entry: dict, location: dict, crib: str | None, found: dict[str, dict]) -> None:
    crib_bytes = (crib or _codec_crib()).encode("latin-1", "replace")
    tried = 0
    for packet, direction, payload in _stream_messages(entry)[:_CODEC_XOR_MESSAGES]:
        for offset in range(min(len(payload) - len(crib_bytes) + 1, _CODEC_XOR_OFFSETS)):
            if tried >= _CODEC_XOR_TRIES:
                return
            tried += 1
            for key in pcap_codecs.xor_crib_keys(payload, crib_bytes, offset, _CODEC_XOR_KEY_CAP):
                window = bytes(
                    byte ^ key[index % len(key)]
                    for index, byte in enumerate(payload[offset : offset + len(key) + _CODEC_XOR_WINDOW])
                )
                # Plausibility gate: garbage after the crib window means the
                # key is wrong: no shape rescan on noise.
                tail = window[len(crib_bytes) : len(crib_bytes) + 48]
                if tail and _printable_ratio(tail.decode("latin-1")) < _CODEC_PRINTABLE:
                    continue
                for shape in _flag_shape_matches(window):
                    if not _printable_ascii_body(shape):
                        # Crib-artifact gate: a decoded body with NUL or
                        # non-ASCII bytes means the key is wrong (crib
                        # recovered from the flag prefix itself), not a flag.
                        continue
                    found.setdefault(
                        shape.decode("latin-1"),
                        {
                            "strategy": "codec_xor_crib",
                            "value": shape.decode("latin-1"),
                            "location": {**location, "packet": packet},
                            "confidence": "shape-only",
                            "detail": (
                                f"repeating-XOR key {key.hex()} (len {len(key)}) from crib "
                                f"{(crib or _codec_crib())!r} at direction {direction} offset {offset}"
                            ),
                        },
                    )


def scan_structural(capture: Capture) -> list[dict]:
    """Structural fallback: unknown-IP-proto traffic (packets left
    as l4 "other": nothing TCP/UDP/SCTP-recognized) is grouped by endpoint
    pair like streams, and each group past the detection floors runs the
    bounded structural analyzer (pcap_codecs.structural_profile: common
    fixed header, TLV framing, per-direction length histogram, entropy).
    One inference row per group; the honesty rule lives in the value text:
    protocol identity only when a signature matches, "-like" inference
    otherwise."""
    groups: dict[tuple, list[tuple[int, int, bytes]]] = {}
    order: list[tuple] = []
    for pkt in capture.packets:
        d = dissect_packet(pkt, capture.linktype)
        if d is None or d["l4"] != "other" or d["l3"] not in ("ipv4", "ipv6") or not d["payload"]:
            continue
        key = tuple(sorted([(d["src"], d["dst"]), (d["dst"], d["src"])]))
        group = groups.get(key)
        if group is None:
            if len(groups) >= _STRUCT_MAX_GROUPS:
                continue
            group = groups[key] = []
            order.append(key)
        if len(group) >= _STRUCT_MAX_MESSAGES:
            continue
        side = 0 if (d["src"], d["dst"]) == key[0] else 1
        group.append((side, pkt.index, d["payload"][:_STRUCT_MAX_MESSAGE_BYTES]))
    rows: list[dict] = []
    for key in order:
        group = groups[key]
        directions: dict[int, list[bytes]] = {}
        for side, _pkt, payload in group:
            directions.setdefault(side, []).append(payload)
        profile = pcap_codecs.structural_profile([directions[side] for side in sorted(directions)])
        if profile is None:
            continue
        rows.append(
            {
                "strategy": "structural",
                "value": pcap_codecs.structural_value(profile),
                "location": {"packet": group[0][1]},
                "confidence": "shape-only",
                "detail": (
                    f"{profile['messages']} messages, {profile['min_len']}-{profile['max_len']} B, "
                    f"common prefix {profile['prefix'].hex() or 'none'}"
                ),
            }
        )
    return rows


def scan_arp_metadata(arp_senders: list[dict]) -> tuple[list[dict], list[dict]]:
    """Strategy 7: ARP sender-metadata assembly (furto-class captures).

    Real captures hide payloads in ARP sender MAC addresses (the challenge
    description even says "nothing in TCP and UDP"). Group sender-side
    requests by sender IP, concatenate the MAC hex in packet order, and try
    the furto chain: hex → bytes → printable blob → base64 decode →
    magic-detected artifact (carved like any other object). Requires ≥ 4
    requests from one sender IP (fewer is normal ARP chatter, not a channel).
    Pure data transforms; never raises into the route."""
    groups: dict[str, list[dict]] = {}
    for rec in arp_senders:
        if rec.get("oper") == 1:
            groups.setdefault(rec["ip"], []).append(rec)
    candidates: list[dict] = []
    carved: list[dict] = []
    for ip, records in groups.items():
        if len(records) < 4:
            continue
        joined = "".join(rec["mac"] for rec in records)
        if len(joined) < 16 or len(joined) % 2 or not re.fullmatch(r"[0-9a-f]+", joined):
            continue
        location = {"packet": records[0].get("pkt") or 0}
        candidates.append(
            {
                "strategy": "arp_metadata",
                "value": joined[:512],
                "location": location,
                "detail": f"{len(records)} ARP sender MACs concatenated ({ip})",
            }
        )
        try:
            blob = bytes.fromhex(joined)  # defensive, the regex guard rejects invalid hex
        except ValueError:  # pragma: no cover - defensive, the regex guard rejects invalid hex
            continue
        text = blob.decode("latin-1")
        printable = sum(1 for ch in text if 32 <= ord(ch) < 127)
        if printable < len(text) * 0.9:
            continue
        candidates.append(
            {
                "strategy": "arp_metadata",
                "value": text[:512],
                "location": location,
                "detail": "MAC hex chain decodes to a printable payload",
            }
        )
        try:
            decoded = base64.b64decode(blob, validate=True)
        except (binascii.Error, ValueError):
            continue
        kind = _magic_kind(decoded)
        if kind:
            candidates.append(
                {
                    "strategy": "arp_metadata",
                    "value": f"{kind} artifact ({len(decoded)} bytes) decoded from {len(records)} ARP MACs",
                    "location": location,
                    "detail": f"MAC chain base64-decodes to a {kind} image. Use Extract to save it",
                }
            )
            carved.append({"kind": kind, "offset": 0, "data": decoded, "packet": location.get("packet")})
    return candidates, carved


def _magic_kind(data: bytes) -> str | None:
    for magic, kind in _CARVE_MAGICS:
        if data[: len(magic)] == magic:
            return kind
    return None


def _dedup_and_cap(candidates: list[dict]) -> list[dict]:
    """Findings hygiene (furto-class feedback: a real capture flooded the
    findings list with thousands of shape-only carve hits and repeated
    tracker-DNS rows, with no way to filter). Two passes over the ranked
    rows: (1) ADJACENT duplicates: same strategy + value + confidence,
    which the sort guarantees are adjacent: collapse into the first row
    with a `count` field (default 1 on every row, additive to the pinned
    shape); (2) shape-only carve_files rows cap at _MAX_SHAPE_ONLY_CARVE
    with a suppression sentinel naming the dropped count. Verified rows are
    never capped and never suppressed: oracle evidence outranks hygiene."""
    kept: list[dict] = []
    for row in candidates:
        prev = kept[-1] if kept else None
        if (
            prev is not None
            and prev["strategy"] == row["strategy"]
            and prev["value"] == row["value"]
            and prev["confidence"] == row["confidence"]
        ):
            prev["count"] = prev.get("count", 1) + 1
            continue
        row["count"] = row.get("count", 1)
        kept.append(row)
    result: list[dict] = []
    suppressed = 0
    for row in kept:
        if row["strategy"] == "carve_files" and row["confidence"] == "shape-only":
            if (
                sum(1 for r in result if r["strategy"] == "carve_files" and r["confidence"] == "shape-only")
                >= _MAX_SHAPE_ONLY_CARVE
            ):
                suppressed += 1
                continue
        result.append(row)
    if suppressed:
        result.append(
            {
                "strategy": "carve_files",
                "confidence": "shape-only",
                "value": f"[{suppressed} more shape-only carve hits suppressed; use a flag pattern]",
                "location": {},
                "suppressed": suppressed,
                "count": suppressed,
            }
        )
    return result


def run_strategies(capture: Capture, streams: list[dict], flag_pattern: str | None) -> tuple[list[dict], list[dict]]:
    """Orchestrate the six ranked strategies over the reassembled material.

    Every reassembled stream is scanned with all six strategies over the SAME
    bytes the stream route serves (no second reassembly); packets that joined
    no flow (ARP, junk, undissected frames: or a whole capture the dissector
    could not build) are raw-scanned from Packet.data, so findings never
    require full dissection (the failure-containment rule). Confidence per
    candidate: "verified" iff flag_pattern is not None and flag_matches
    passes, else "shape-only": grading ANNOTATES, it never suppresses: the
    no-pattern row set is identical to the pattern-supplied run's.
    Returns (ranked findings, objects): ranking: verified
    before shape-only, then the strategy reliability order documented in the
    module docstring, then location. Objects are the carved bytes:
    {index, kind, offset, bytes} rows referenced by the extract route's
    <object_index> (indices assigned in stream order), stored with their
    bytes + owning stream in capture.stats["_objects"] for api_pcap_extract
    and the stream route (written before register_capture).
    """
    material = capture.stats.get("_stream_material") or []
    joined = capture.stats.get("_joined_packets") or set()
    candidates: list[dict] = []
    carved: list[dict] = []

    def _scan(buffer: bytes, location: dict, tls: bool = False) -> None:
        candidates.extend(scan_plaintext(buffer, location))
        candidates.extend(scan_base64(buffer, location))
        candidates.extend(scan_hex(buffer, location))
        if tls:
            return
        candidates.extend(http_objects(buffer, location))
        candidates.extend(dns_exfil(buffer, location))
        rows, buffer_carved = carve_files(buffer, location)
        candidates.extend(rows)
        for item in buffer_carved:
            carved.append({**item, "stream": location.get("stream")})

    if material:
        for index, _row in enumerate(streams):
            entry = material[index]
            location = {"stream": index, "packet": entry.get("first_packet")}
            _scan(entry["data"], location, entry["tls_class"])
            if entry["dns_names"]:
                raw_values = {
                    c["value"] for c in candidates if c["strategy"] == "plaintext" and c["location"] == location
                }
                for row in scan_plaintext("\n".join(entry["dns_names"]).encode("latin-1"), location):
                    if row["value"] not in raw_values:
                        candidates.append(row)
    for pkt in capture.packets:
        if pkt.index in joined:
            continue  # its bytes were already scanned as part of a stream
        _scan(pkt.data, {"packet": pkt.index})
    for entry in capture.stats.get("_comments") or []:
        packet = entry["packet"]
        label = entry["scope"] if packet is None else f"frame {packet + 1}"
        _scan(entry["text"].encode("utf-8", "replace"), {"packet": packet, "comment": label})

    candidates.extend(scan_header_bytes(capture.packets))
    candidates.extend(scan_xor_reply(material))
    # Codec plugins over streams + structural fallback for
    # unknown-IP-proto traffic, both feeding the same grading loop.
    candidates.extend(scan_codecs(material))
    candidates.extend(scan_structural(capture))

    redis_rows, redis_sessions = scan_redis(material)
    candidates.extend(redis_rows)
    capture.stats["_redis"] = redis_sessions

    arp_rows, arp_carved = scan_arp_metadata(capture.stats.get("_arp_senders") or [])
    candidates.extend(arp_rows)
    for item in arp_carved:
        carved.append({**item, "stream": None})

    custom = _CUSTOM_FLAG_SHAPE.get()
    for row in candidates:
        in_format = custom is not None and custom.fullmatch(row["value"].encode("latin-1", "replace"))
        if in_format or (flag_pattern is not None and flag_matches(row["value"], flag_pattern)):
            row["confidence"] = "verified"
        else:
            row["confidence"] = "shape-only"
        if not _is_printable_text(row["value"]):
            row["value"] = _binary_label(row["value"])
            row["binary"] = True
    candidates.sort(
        key=lambda row: (
            row["confidence"] != "verified",
            _STRATEGY_ORDER[row["strategy"]],
            _location_sort_key(row["location"]),
        )
    )
    candidates = _dedup_and_cap(candidates)
    objects: list[dict] = []
    for item in carved:
        objects.append(
            {
                "index": len(objects),
                "kind": item["kind"],
                "offset": item["offset"],
                "bytes": len(item["data"]),
                "stream": item["stream"],
                "packet": item.get("packet"),
                "data": item["data"],
            }
        )
    capture.stats["_objects"] = objects
    return candidates, [
        {"index": obj["index"], "kind": obj["kind"], "offset": obj["offset"], "bytes": obj["bytes"]} for obj in objects
    ]


class PcapCarveError(ValueError):
    """Raised when a staged carve write exceeds MAX_CARVE_BYTES (the route
    maps this to a 400: the archives UnsafeArchiveError precedent) or when
    the staged path fails its containment double-check."""


_KIND_EXTENSIONS = {
    "elf": ".elf",
    "pe": ".exe",
    "zip": ".zip",
    "gz": ".gz",
    "png": ".png",
    "pdf": ".pdf",
    "7z": ".7z",
    "rar": ".rar",
    "bmp": ".bmp",
    "ole": ".ole",
}


def _staged_object_name(object_index: int, kind: str) -> str:
    """Collision-safe staged filename: triage_pcap_<uuid8>_object_<n><ext>.

    The _staged_member_name discipline (archives.py:769-782) with the
    pcap-specific prefix: basename + [^A-Za-z0-9._-]→_
    charset whitelist + a uuid token so two extracts of one object write two
    distinct files (a parallel-safety backstop). The name derives
    from the registry index and carve kind, no capture-derived string ever
    becomes a raw path component. Re-implemented locally (the archives
    helper's triage_member_ prefix is member-specific); the discipline is
    identical and deliberately not weakened."""
    safe = f"object_{object_index}{_KIND_EXTENSIONS.get(kind, '.bin')}"
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", safe) or "object"
    return f"triage_pcap_{uuid.uuid4().hex[:8]}_{safe}"


def _capped_carve_write(data: bytes, out_path: Path, object_index: int) -> int:
    """The _capped_copy shape (archives.py:785-803): copy in 1-MB chunks,
    enforcing MAX_CARVE_BYTES chunk-by-chunk regardless of any recorded size
    (the /api/load RAM guard semantics). Removes the partial file before
    aborting."""
    total = 0
    view = memoryview(data)
    with open(out_path, "wb") as out:
        for offset in range(0, len(view), _CARVE_CHUNK_BYTES):
            chunk = view[offset : offset + _CARVE_CHUNK_BYTES]
            total += len(chunk)
            if total > MAX_CARVE_BYTES:
                break
            out.write(chunk)
    if total > MAX_CARVE_BYTES:
        os.unlink(out_path)
        raise PcapCarveError(
            f"object {object_index}: carve exceeds the MAX_CARVE_BYTES cap ({MAX_CARVE_BYTES}) while copying"
        )
    return total


def extract_object(capture: Capture, object_index: int) -> dict:
    """Carve one registered object to a staged file: {path, filename, kind}.

    The staged-upload semantics verbatim: sanitized basename via the
    _staged_member_name discipline, the 1-MB-chunk capped copy honoring
    MAX_CARVE_BYTES, tempdir containment double-check, chmod 0o700 on POSIX.
    The response path is the ONLY path that flows to the frontend, and it is
    server-generated; the carved file is inert data on disk, nothing here
    executes or interprets it. IndexError for an out-of-range
    object index (route → 404); PcapCarveError for a capped write or a
    failed containment check (route → 400)."""
    objects = capture.stats.get("_objects") or []
    if object_index < 0 or object_index >= len(objects):
        raise IndexError(f"unknown object index {object_index}")
    obj = objects[object_index]
    staging = tmpstore.staging_dir()
    dest = os.path.join(staging, _staged_object_name(object_index, obj["kind"]))
    tempdir = Path(staging).resolve()
    if not Path(dest).resolve().is_relative_to(tempdir):
        raise PcapCarveError(f"object {object_index}: staged path escapes the tempdir")
    _capped_carve_write(obj["data"], Path(dest), object_index)
    os.chmod(dest, 0o700)
    return {"path": dest, "filename": os.path.basename(dest), "kind": obj["kind"]}
