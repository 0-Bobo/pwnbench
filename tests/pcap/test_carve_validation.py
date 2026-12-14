"""BMP/PE/GZ carve validation gates."""

from __future__ import annotations

import struct

from _pcap_helpers import _valid_bmp, _valid_pe

from triage_web import pcap


def _carve_kinds(data: bytes) -> list[str]:
    rows, _carved = pcap.carve_files(data, {"stream": 0})
    return [row["value"] for row in rows]


def test_carve_keeps_valid_bmp_pe_and_gz() -> None:
    import gzip

    noise = b"\xaa" * 7
    blob = noise + _valid_bmp() + noise + _valid_pe() + noise + gzip.compress(b"hello gzip " * 20) + noise
    assert _carve_kinds(blob) == ["gz", "bmp", "pe"]
    _rows, carved = pcap.carve_files(blob, {"stream": 0})
    assert {item["kind"]: len(item["data"]) for item in carved}["bmp"] == len(_valid_bmp())


def test_carve_drops_bmp_that_fail_validation() -> None:
    good = _valid_bmp()
    too_short = b"BM" + b"\x01" * 10
    reserved = good[:6] + b"\x01\x00\x00\x00" + good[10:]
    unknown_dib = good[:14] + struct.pack("<I", 41) + good[18:]
    size_lies = good[:2] + struct.pack("<I", len(good) + 500) + good[6:]
    size_too_small = good[:2] + struct.pack("<I", 20) + good[6:]
    for bad in (too_short, reserved, unknown_dib, size_lies, size_too_small):
        assert _carve_kinds(b"\xaa" * 5 + bad) == []


def test_carve_drops_pe_that_fail_validation() -> None:
    good = _valid_pe()
    assert _carve_kinds(b"MZ" + b"\x01" * 20) == []
    no_signature = bytearray(good)
    no_signature[0x80:0x84] = b"XXXX"
    assert _carve_kinds(bytes(no_signature)) == []
    low_offset = bytearray(good)
    struct.pack_into("<I", low_offset, 0x3C, 4)
    assert _carve_kinds(bytes(low_offset)) == []
    far_offset = bytearray(good)
    struct.pack_into("<I", far_offset, 0x3C, 100000)
    assert _carve_kinds(bytes(far_offset)) == []


def test_carve_gz_validation_matrix() -> None:
    import gzip

    good = gzip.compress(b"A" * 5000)
    assert _carve_kinds(b"\x1f\x8b\x08") == []
    assert _carve_kinds(b"\x1f\x8b\x07" + bytes(20)) == []
    assert _carve_kinds(b"\x1f\x8b\x08\xe0" + bytes(20)) == []
    assert _carve_kinds(good[:10] + b"\xff" * 30) == []
    assert _carve_kinds(good[:10]) == []
    assert _carve_kinds(good[:-8]) == ["gz"]
    _rows, carved = pcap.carve_files(b"zz" + good + b"tail", {"stream": 0})
    assert carved[0]["data"] == good
