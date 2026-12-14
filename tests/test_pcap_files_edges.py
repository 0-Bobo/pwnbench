from __future__ import annotations

import bz2
import lzma
import struct
import zlib

import pytest
from _pcap_helpers import make_pcap
from test_pcap_tls import tcp_flow

from triage_web import pcap
from triage_web import pcap_files as pf


def test_decode_content_notes_an_incomplete_stream() -> None:
    raw = zlib.compress(b"hello world", 9)[:-2]
    out, label, note = pf.decode_content(raw, "deflate")
    assert out == b"hello world"
    assert label == "deflate"
    assert note == "decoded stream incomplete"


def test_jpeg_end_clamps_to_the_end_when_data_stops_after_two_segments() -> None:
    data = b"\xff\xd8" + b"\xff\xfe\x00\x06abcd" * 2 + b"\xff\xda\x00"
    assert pf._jpeg_end(data, 0) == len(data)


def test_jpeg_end_rejects_padding_markers() -> None:
    data = b"\xff\xd8" + b"\xff\xfe\x00\x06abcd" * 2 + b"\xff\x00\xffX"
    assert pf._jpeg_end(data, 0) is None


def test_jpeg_end_returns_the_length_after_three_segments_overrunning() -> None:
    data = b"\xff\xd8" + b"\xff\xfe\x00\x06abcd" * 3 + b"\xff\xe0\xff\xff\xff\xff"
    assert pf._jpeg_end(data, 0) == len(data)


def test_gif_end_rejects_a_truncated_image_descriptor() -> None:
    data = b"GIF89a" + struct.pack("<HHBBB", 1, 1, 0, 0, 0) + b"\x2c" + b"\x01" * 9
    assert pf._gif_end(data, 0) is None


def test_gif_end_walks_a_local_color_table_before_the_descriptor() -> None:
    data = b"GIF89a" + struct.pack("<HHBBB", 1, 1, 0, 0, 0) + b"\x21\xff\x03abc\x00" + b"\x2c" + b"\x01" * 9
    assert pf._gif_end(data, 0) is None


def test_png_end_rejects_a_non_alpha_chunk_tag() -> None:
    ihdr = struct.pack(">I", 13) + b"IHDR" + struct.pack(">II", 4, 4) + b"\x08\x03\x00\x00\x00"
    bad = struct.pack(">I", 8) + bytes([1, 2, 3, 4]) + b"\x00" * 8
    data = b"\x89PNG\r\n\x1a\n" + ihdr + bad
    assert pf._png_end(data, 0) is None


def test_jpeg_end_returns_none_after_a_thousand_segments() -> None:
    data = b"\xff\xd8" + b"\xff\xfe\x00\x06abcd" * 1001
    assert pf._jpeg_end(data, 0) is None


def test_png_end_returns_none_after_a_hundred_thousand_chunks() -> None:
    ihdr = struct.pack(">I", 13) + b"IHDR" + struct.pack(">II", 4, 4) + b"\x08\x03\x00\x00\x00" + b"\x00" * 4
    filler = struct.pack(">I", 0) + b"abcd" + b"\x00" * 4
    data = b"\x89PNG\r\n\x1a\n" + ihdr + filler * 100002
    assert pf._png_end(data, 0) is None


def test_validate_swallows_checker_crashes() -> None:
    def boom(data: bytes, start: int) -> int:
        raise struct.error("bad geometry")

    assert pf._validate(b"whatever", 0, "png", boom, True) is None


def _tar_header(size_field: bytes, checksum_field: bytes | None = None) -> bytearray:
    header = bytearray(b"\x00" * 512)
    header[257:262] = b"ustar"
    header[124:136] = size_field
    if checksum_field is not None:
        header[148:156] = checksum_field
    else:
        header[148:156] = b" " * 8
        header[148:156] = b"%06o\0 " % sum(header)
    return header


def test_tar_end_rejects_a_checksum_mismatch() -> None:
    header = _tar_header(b"0000000\x00\x00\x00\x00\x00", b"0000000\x00")
    assert pf._tar_end(bytes(header), 0) is None


def test_tar_end_survives_a_corrupt_octal_size() -> None:
    header = _tar_header(b"99999999xyz\x00")
    assert pf._tar_end(bytes(header), 0) == 0


def test_tar_end_clamps_to_the_data_length() -> None:
    header = _tar_header(b"00000001000\x00")
    data = bytes(header) + b"x" * 512
    assert pf._tar_end(data, 0) == 1024


def test_mp4_end_stops_at_a_non_printable_box_kind() -> None:
    first = struct.pack(">I", 16) + b"ftyp" + b"isom" + b"\x00" * 4
    second = struct.pack(">I", 16) + bytes([1, 2, 3, 4]) + b"x" * 8
    assert pf._mp4_end(first + second, 0) is None


def test_mp4_end_treats_a_zero_box_size_as_end_of_file() -> None:
    first = struct.pack(">I", 16) + b"ftyp" + b"isom" + b"\x00" * 4
    data = first + b"\x00\x00\x00\x00mdat" + b"tail"
    assert pf._mp4_end(data, 0) == len(data)


def test_mp4_end_rejects_a_truncated_large_box() -> None:
    first = struct.pack(">I", 16) + b"ftyp" + b"isom" + b"\x00" * 4
    data = first + struct.pack(">I", 1) + b"mdat" + b"\x00" * 4
    assert pf._mp4_end(data, 0) is None


def test_ogg_end_rejects_a_truncated_segment_table() -> None:
    data = b"OggS" + b"\x00" * 22 + b"\x40" + b"ab"
    assert pf._ogg_end(data, 0) is None


def test_pcapng_end_rejects_an_unknown_block_magic() -> None:
    block = struct.pack("<IIHH", 1, 16, 1, 0) + b"\x00\x00" + struct.pack("<I", 99)
    assert pf._pcapng_end(block, 0) is None


def test_pem_end_rejects_a_missing_begin_marker() -> None:
    assert pf._pem_end(b"-----BEGIN ", 0) is None


def test_elf_end_reports_a_bounded_window_for_a_bogus_table() -> None:
    data = bytearray(64)
    data[0:4] = b"\x7fELF"
    data[4] = 1
    data[5] = 1
    data[6] = 1
    struct.pack_into("<HH", data, 46, 40, 8)
    assert pf._elf_end(bytes(data), 0) == (min(0 + pf.SCAN_WINDOW, 64), False)


def test_7z_end_rejects_a_bad_start_header_crc() -> None:
    data = b"7z\xbc\xaf\x27\x1c" + b"\x00\x04" + struct.pack("<I", 32) + b"\x00" * 52
    assert pf._check_7z(data, 0) is None


def test_pcap_end_stops_at_an_oversized_packet(monkeypatch: pytest.MonkeyPatch) -> None:
    import _pcap_helpers

    header = _pcap_helpers.make_pcap([], snaplen=262144)[:24]
    packet = struct.pack("<IIII", 1000, 0, 300000, 300000)
    assert pf._pcap_end(header + packet, 0) is None


def test_pcapng_end_rejects_a_bad_length_trailer() -> None:
    shb = (
        b"\x0a\x0d\x0d\x0a"
        + struct.pack("<I", 28)
        + b"\x4d\x3c\x2b\x1a"
        + struct.pack("<HH", 1, 0)
        + struct.pack("<Q", 0xFFFFFFFFFFFFFFFF)
        + struct.pack("<I", 28)
    )
    block = struct.pack("<II", 1, 20) + b"\x00" * 12 + struct.pack("<I", 99)
    assert pf._pcapng_end(shb + block, 0) is None


def test_validate_swallows_struct_errors_from_checkers() -> None:
    assert pf._validate(b"\x30\x82\x05", 0, "x509", pf._x509_end, True) is None
    data = b"\x89PNG\r\n\x1a\n" + b"\x00" * 4
    assert pf._validate(data, 0, "png", pf._png_end, True) is None


def test_validate_rejects_a_bad_bz2_magic() -> None:
    data = b"BZh9x" + b"\x00" * 8
    assert pf._validate(data, 0, "bz2", None, True) is None


def test_validate_handles_a_real_bz2_and_xz_stream() -> None:
    payload = b"payload-bytes"
    bz = bz2.compress(payload)
    res = pf._validate(bz, 0, "bz2", None, True)
    assert res is not None and res[1] is True and res[2] == ""
    xz = lzma.compress(payload, format=lzma.FORMAT_XZ)
    res2 = pf._validate(xz, 0, "xz", None, True)
    assert res2 is not None and res2[1] is True


def test_first_elf_in_reports_none_for_a_non_directory_or_elf_less_dir(tmp_path) -> None:
    from triage_web.autopwn import runner

    assert runner._first_elf_in(tmp_path / "missing") is None
    (tmp_path / "only.txt").write_text("not an elf")
    assert runner._first_elf_in(tmp_path) is None


def test_build_service_binary_needs_a_makefile(tmp_path) -> None:
    from triage_web.autopwn import runner

    assert runner.build_service_binary(tmp_path, {}) is None


def test_build_files_skips_candidates_with_empty_payload() -> None:
    capture = pcap.read_capture(make_pcap([(1000, 0, b"\x00" * 20)]))
    capture.stats["_objects"] = [{"kind": "png", "stream": None, "packet": None, "offset": 0, "index": 1, "data": b""}]
    assert pf.build_files(capture, []) == []


def test_http_rows_note_a_truncated_body() -> None:
    response = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 9999\r\n\r\nsmall"
    frames = tcp_flow(b"GET /a.bin HTTP/1.1\r\nHost: h\r\n\r\n", response, dport=80, chunk=200)
    capture = pcap.read_capture(make_pcap([(2000 + i, 0, f) for i, f in enumerate(frames)]))
    streams = pcap.build_streams(capture)
    rows = pf.build_files(capture, streams)
    assert any("body truncated in capture" in (r.get("note") or "") for r in rows)
