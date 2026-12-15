"""Carve table rows for HTTP bodies, TLS streams and raw objects."""

from __future__ import annotations

from _pcap_helpers import (
    _ANCHOR_PATTERN,
    _B64_FLAG_TOKEN,
    _HEX_FLAG_TOKEN,
    _frames_capture,
    _png_bytes,
    _stream_frame,
    _zip_carve_bytes,
    eth_frame,
    ipv4_packet,
    tcp_segment,
)

from triage_web import pcap


def test_row18_magic_laden_junk_buffer_carves_elf_zip_png() -> None:
    png = _png_bytes()
    zip_blob = _zip_carve_bytes()
    junk = b"\x77" * 16
    payload = b"\x7fELF" + b"\x02\x01\x01\x00" * 2 + junk + png + junk + zip_blob + junk
    frame = eth_frame(0x0806, payload)  # non-IP ethertype, raw-packet scan surface
    capture = pcap.read_capture(_frames_capture([frame]))
    findings, objects = pcap.run_strategies(capture, [], None)
    assert sorted(obj["kind"] for obj in objects) == ["elf", "png", "zip"]
    elf_obj = next(obj for obj in objects if obj["kind"] == "elf")
    png_obj = next(obj for obj in objects if obj["kind"] == "png")
    zip_obj = next(obj for obj in objects if obj["kind"] == "zip")
    # PNG is bounded exactly: magic-start → IEND+8 (the proven slice equality).
    assert capture.stats["_objects"][png_obj["index"]]["data"] == png
    assert png_obj["bytes"] == len(png)
    # zip is bounded by its EOCD + declared comment_len.
    assert capture.stats["_objects"][zip_obj["index"]]["data"] == zip_blob
    assert zip_obj["bytes"] == len(zip_blob)
    # ELF has no cheap end marker → the capped window reaches the buffer end.
    assert elf_obj["bytes"] == len(frame) - elf_obj["offset"]
    assert elf_obj["offset"] == 14  # right after the Ethernet header
    # Every carved object is also a ranked carve_files finding row.
    assert {row["value"] for row in findings if row["strategy"] == "carve_files"} == {"elf", "png", "zip"}


def test_row18_truncated_png_and_zip_without_eocd_take_the_capped_window() -> None:
    payload = b"\x89PNG\r\n\x1a\n" + b"no-end-marker-here" + b"\x00\x08" + b"PK\x03\x04" + b"PK\x05\x06\x00\x01"
    frame = eth_frame(0x0806, payload)
    capture = pcap.read_capture(_frames_capture([frame]))
    _findings, objects = pcap.run_strategies(capture, [], None)
    assert sorted(obj["kind"] for obj in objects) == ["png", "zip"]
    # No IEND / no complete EOCD → the capped window runs to the buffer end.
    assert all(obj["bytes"] == len(frame) - obj["offset"] for obj in objects)


def test_run_strategies_streams_are_scanned_and_ranked_verified_first() -> None:
    plain = b"HTTP/1.1 200 OK\r\nServer: x\r\n\r\nflag{plain_in_stream_77}"
    b64 = b"blob:" + _B64_FLAG_TOKEN + b";"
    hexy = b"HEX=" + _HEX_FLAG_TOKEN + b";"
    frames = [
        eth_frame(0x0800, ipv4_packet(6, tcp_segment(50000, 80, 1, plain), src="10.0.0.1", dst="10.0.0.2")),
        eth_frame(0x0800, ipv4_packet(6, tcp_segment(50001, 80, 1, b64), src="10.0.0.3", dst="10.0.0.2")),
        eth_frame(0x0800, ipv4_packet(6, tcp_segment(50002, 80, 1, hexy), src="10.0.0.4", dst="10.0.0.2")),
    ]
    capture = pcap.read_capture(_frames_capture(frames))
    streams = pcap.build_streams(capture)
    assert len(streams) == 3
    findings, objects = pcap.run_strategies(capture, streams, _ANCHOR_PATTERN)
    # Verified rows first (plaintext, the decoded b64 flag, and the exact-match
    # HTTP body), in strategy-reliability order; the hex-decoded FLAG{...} is
    # shape-only (the anchor is case-sensitive, and that is the oracle's
    # documented semantics: annotation, never suppression).
    assert [row["strategy"] for row in findings[:3]] == ["plaintext", "base64", "http_objects"]
    assert findings[0]["value"] == "flag{plain_in_stream_77}"
    assert findings[0]["confidence"] == "verified"
    assert findings[1]["confidence"] == "verified"  # the decoded b64 flag matches too
    assert findings[2]["confidence"] == "verified"
    assert findings[3]["strategy"] == "hex"  # FLAG{hex_encoded_layer}: shape-only vs this pattern
    assert findings[3]["confidence"] == "shape-only"
    assert objects == []  # no magic bytes in these streams
    # Location carries the flow AND its first packet index.
    assert findings[0]["location"]["stream"] == 0
    assert findings[0]["location"]["packet"] == 0


def test_run_strategies_no_pattern_returns_the_identical_rows_shape_only() -> None:
    frames = [
        _stream_frame(50000, b"flag{plain_in_stream_77}"),
        _stream_frame(50001, b"blob:" + _B64_FLAG_TOKEN, src="10.0.0.3"),
    ]
    capture = pcap.read_capture(_frames_capture(frames))
    streams = pcap.build_streams(capture)
    no_pattern, _objects = pcap.run_strategies(capture, streams, None)
    graded, _objects2 = pcap.run_strategies(capture, streams, _ANCHOR_PATTERN)
    # The oracle annotates, never suppresses: same row set, labels only.
    assert len(no_pattern) == len(graded)
    assert sorted((r["strategy"], r["value"]) for r in no_pattern) == sorted(
        (r["strategy"], r["value"]) for r in graded
    )
    assert all(row["confidence"] == "shape-only" for row in no_pattern)
    assert any(row["confidence"] == "verified" for row in graded)


def test_run_strategies_raw_fallback_for_captures_with_no_streams() -> None:
    frame = eth_frame(0x0806, b"arp-body-with-flag{raw_fallback_7}padding")
    capture = pcap.read_capture(_frames_capture([frame]))
    findings, objects = pcap.run_strategies(capture, [], None)
    plain = [row for row in findings if row["strategy"] == "plaintext"]
    assert len(plain) == 1
    assert plain[0]["value"] == "flag{raw_fallback_7}"
    assert plain[0]["location"] == {"packet": 0}
    assert objects == []


def test_run_strategies_scans_packets_that_joined_no_flow() -> None:
    stream_frame = _stream_frame(50000, b"benign")
    arp_frame = eth_frame(0x0806, b"arp flag{arp_exfil_9} padding")
    capture = pcap.read_capture(_frames_capture([stream_frame, arp_frame]))
    streams = pcap.build_streams(capture)
    assert len(streams) == 1
    findings, _objects = pcap.run_strategies(capture, streams, None)
    plain = [row for row in findings if row["strategy"] == "plaintext"]
    assert len(plain) == 1
    assert plain[0]["value"] == "flag{arp_exfil_9}"
    assert plain[0]["location"] == {"packet": 1}
