"""End-to-end pcap attack run against an oracle-backed capture."""

from __future__ import annotations

import struct
import sys
from pathlib import Path

import pytest
from _pcap_helpers import (
    _ANCHOR_PATTERN,
    _frames_capture,
    _png_bytes,
    _stream_frame,
    eth_frame,
    ipv4_packet,
    tcp_segment,
)
from fastapi.testclient import TestClient

from triage_web import pcap


def test_analyze_route_returns_real_findings_and_objects(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pcap, "_CAPTURES", {})
    plain = b"HTTP/1.1 200 OK\r\nServer: x\r\n\r\nflag{plain_in_stream_77}"
    png = _png_bytes()
    payload_frame = _stream_frame(50000, plain)
    # The PNG rides INSIDE a second TCP stream, so the stream route's objects
    # association is exercised end-to-end.
    magic_frame = eth_frame(
        0x0800,
        ipv4_packet(6, tcp_segment(50001, 8080, 1, b"junk" + png + b"\x77" * 8), src="10.0.0.3", dst="10.0.0.2"),
    )
    payload = _frames_capture([payload_frame, magic_frame])
    r = app_client.post(
        "/api/pcap/analyze",
        files={"file": ("capture.pcap", payload, "application/octet-stream")},
        data={"flag_pattern": _ANCHOR_PATTERN},
    )
    assert r.status_code == 200
    body = r.json()
    verified = [row for row in body["findings"] if row["confidence"] == "verified"]
    # Both exact-value rows grade verified: the shape hit AND the HTTP body row
    # whose value IS the flag string.
    assert sorted(row["strategy"] for row in verified) == ["http_objects", "plaintext"]
    assert verified[0]["value"] == "flag{plain_in_stream_77}"
    # The carved PNG is a real object row (pinned {index, kind, offset, bytes}).
    assert len(body["objects"]) == 1
    obj = body["objects"][0]
    assert obj["index"] == 0
    assert obj["kind"] == "png"
    assert obj["bytes"] == len(png)
    assert set(obj) == {"index", "kind", "offset", "bytes"}

    # The stream route lists the objects owning that stream in the same index space.
    cid = body["capture_id"]
    r2 = app_client.get(f"/api/pcap/stream/{cid}/0")
    assert r2.status_code == 200
    assert r2.json()["objects"] == []  # stream 0 carries no magic
    r3 = app_client.get(f"/api/pcap/stream/{cid}/1")
    assert r3.status_code == 200
    assert r3.json()["objects"] == [obj]

    # No-pattern analyze: identical rows, every confidence shape-only.
    monkeypatch.setattr(pcap, "_CAPTURES", {})
    r4 = app_client.post("/api/pcap/analyze", files={"file": ("capture.pcap", payload, "application/octet-stream")})
    assert r4.status_code == 200
    body4 = r4.json()
    assert len(body4["findings"]) == len(body["findings"])
    assert all(row["confidence"] == "shape-only" for row in body4["findings"])


# ---------------------------------------------------------------------------
# Attack/security suite: hostile-container rows + the grading pairs + the
# oracle parity matrix + registry/session contracts. The extract-route
# contract rows (unknown ids → 404, staged containment, capped copies,
# distinct paths) live in the extract handoff suite (test_extract_route.py),
# where the route itself lands.
# ---------------------------------------------------------------------------


def _import_oracle():
    """The parity source: scripts/flag_oracle.py. Tests may import scripts/
    (the prohibition binds triage_web runtime code)."""

    scripts_dir = str(Path(__file__).resolve().parent.parent.parent / "scripts")
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import flag_oracle

    return flag_oracle.flag_matches


@pytest.mark.parametrize(
    ("candidate", "flags_text"),
    [
        ("flag{plain_in_stream_77}", "^flag\\{[a-z0-9_]+\\}$"),  # anchored hit
        ("flag{ and a fake{brace}", "^flag\\{[a-z0-9_]+\\}$"),  # anchored miss
        ("flag{plain_in_stream_77}", "flag{plain_in_stream_77}"),  # literal hit
        ("flag{plain_in_stream_77}", "flag{other}"),  # literal miss
        ("picoCTF{x}", "nope\n^picoCTF\\{[a-z]+\\}$"),  # multi-line OR
        ("  flag{ws}  ", " flag{ws} \n"),  # whitespace-strip on both sides
        ("anything", ""),  # empty flags text
        ("anything", "\n \n"),  # blank lines only
        ("SYN{dead}", "^SYN\\{[a-z]+\\}$"),  # a non-flag-shaped prefix
    ],
)
def test_flag_matches_parity_with_the_scripts_oracle(candidate: str, flags_text: str) -> None:
    oracle = _import_oracle()
    assert pcap.flag_matches(candidate, flags_text) == oracle(candidate, flags_text)


def test_flag_matches_never_raises_on_hostile_regex_bytes() -> None:
    # flag_pattern is flags.txt CONTENT (literal lines + ^anchored$ regex
    # lines), never a free-form regex evaluated against attacker bytes
    # malformed ^...$ lines grade False instead of raising, and
    # non-anchored hostile bytes fall through the literal branch harmlessly.
    assert pcap.flag_matches("flag{a}", "^[$") is False
    assert pcap.flag_matches("flag{a}", "^($") is False
    assert pcap.flag_matches("flag{a}", "*((") is False
    assert pcap.flag_matches("flag{a}", "$]") is False


def test_run_strategies_survives_a_hostile_flag_pattern() -> None:
    frames = [_stream_frame(50000, b"flag{plain_in_stream_77}")]
    capture = pcap.read_capture(_frames_capture(frames))
    streams = pcap.build_streams(capture)
    findings, _objects = pcap.run_strategies(capture, streams, "^[ (.*?)|*+?\\")
    assert findings  # rows still surface: grading never suppresses
    assert all(row["confidence"] in ("verified", "shape-only") for row in findings)


def test_grading_pairs_verified_and_shape_only_coexist() -> None:
    data = b"flag{plain_in_stream_77}\nflag{ and a fake{brace}"
    frames = [_stream_frame(50000, data)]
    capture = pcap.read_capture(_frames_capture(frames))
    streams = pcap.build_streams(capture)
    findings, _objects = pcap.run_strategies(capture, streams, "^flag\\{[a-z0-9_]+\\}$")
    by_value = {row["value"]: row["confidence"] for row in findings}
    # The proven live pair: the real flag verifies, the shape-matching
    # near-miss stays shape-only: annotation, never suppression.
    assert by_value["flag{plain_in_stream_77}"] == "verified"
    assert by_value["flag{ and a fake{brace}"] == "shape-only"


def test_decode_failure_attacks_are_filtered_without_exceptions() -> None:
    # One hostile stream stuffed with every decode-attack shape:
    # a % 4 -failing base64 run, odd-length hex, unprintable hex noise, and a
    # printable-but-flagless hex blob: zero flag candidates, zero raises.
    hostile = (
        b"tok abcdefghijklmnopqr end "  # 18 b64 alphabet chars: % 4 != 0
        + b"a" * 21
        + b" "  # odd-length hex run
        + b"deadbeef00112233" * 2
        + b"deadbeef0011"  # unprintable hex noise (40 chars)
        + b" 4141414141414141414141414141414141414141 tail"  # decodes to "A"*30
    )
    assert pcap.scan_base64(hostile, {"stream": 0}) == []
    assert pcap.scan_hex(hostile, {"stream": 0}) == []
    frames = [_stream_frame(50000, hostile)]
    capture = pcap.read_capture(_frames_capture(frames))
    findings, objects = pcap.run_strategies(capture, pcap.build_streams(capture), None)
    assert [row for row in findings if row["strategy"] in ("base64", "hex")] == []
    assert objects == []


def test_malformed_dns_payloads_yield_no_candidates_and_never_raise() -> None:
    assert pcap.dns_exfil(b"\x00" * 12, {"stream": 0}) == []  # header only, zero counts
    assert pcap.dns_exfil(b"\x00\x01\x02", {"stream": 0}) == []  # too short
    # A lying qdcount over truncated bytes, the walk bails, never raises.
    lying = struct.pack(">HHHHHH", 1, 0, 9, 0, 0, 0) + b"\xff\xff"
    assert pcap.dns_exfil(lying, {"stream": 0}) == []


def test_carve_attack_large_no_magic_buffer_yields_zero_objects_deterministically() -> None:
    # The bounded-scan contract: ~60 KB of no-magic text (a single packet's
    # IPv4 length ceiling) completes as a linear pass and carves nothing
    # (row 18's junk-buffer complement).
    buffer = b"The quick brown fox jumps over the lazy dog. " * 1350
    assert b"BM" not in buffer and b"MZ" not in buffer
    frames = [_stream_frame(50000, buffer)]
    capture = pcap.read_capture(_frames_capture(frames))
    _findings, objects = pcap.run_strategies(capture, pcap.build_streams(capture), None)
    assert objects == []


def test_carved_object_count_stays_within_caps(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap, "MAX_STREAMS", 2)
    monkeypatch.setattr(pcap, "MAX_STREAM_BYTES", 64)
    png = _png_bytes()
    frames = [
        _stream_frame(40000, png * 3),
        _stream_frame(40001, png * 3, src="10.0.0.3"),
        _stream_frame(40002, b"benign-no-magic", src="10.0.0.4"),  # dropped by MAX_STREAMS
        _stream_frame(40003, b"benign-no-magic", src="10.0.0.5"),
        _stream_frame(40004, b"benign-no-magic", src="10.0.0.6"),
    ]
    capture = pcap.read_capture(_frames_capture(frames))
    streams = pcap.build_streams(capture)
    assert len(streams) == 2  # the flow table is bounded
    _findings, objects = pcap.run_strategies(capture, streams, None)
    # Every object slice comes from a capped ≤ 64-byte buffer: two exact
    # IEND-bounded PNGs plus one capped-window tail per stored stream, and
    # the excess streams' benign bytes carve nothing.
    assert len(objects) == 4
    assert all(obj["bytes"] <= 64 for obj in objects)


def test_loading_a_binary_does_not_clear_the_capture_registry(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch, autopwn_samples: dict
) -> None:
    # The registry-not-session split (RESEARCH §Validation Architecture 8):
    # a POST /api/load round-trip must NOT clear _CAPTURES.
    monkeypatch.setattr(pcap, "_CAPTURES", {})
    payload = _frames_capture([_stream_frame(50000, b"flag{registry_lives_1}")])
    r = app_client.post("/api/pcap/analyze", files={"file": ("capture.pcap", payload, "application/octet-stream")})
    assert r.status_code == 200
    cid = r.json()["capture_id"]
    elf_path = autopwn_samples["ret2win"]
    with open(elf_path, "rb") as fh:
        r2 = app_client.post("/api/load", files={"file": ("run.elf", fh, "application/octet-stream")})
    assert r2.status_code == 200
    capture = pcap.get_capture(cid)
    assert capture.stats["_stream_material"][0]["data"] == b"flag{registry_lives_1}"
