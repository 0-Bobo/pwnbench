"""ARP table extraction and endpoint rows."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest
from _pcap_helpers import _arp_frame, make_pcap
from fastapi.testclient import TestClient

# ---------------------------------------------------------------------------
# ARP dissection + arp_metadata strategy + findings hygiene (furto-class
# feedback: a real 64 MB capture hid the flag in ARP sender MACs, the
# strategies never dissected ARP, and shape-only carve rows flooded the
# findings list with no filter).
# ---------------------------------------------------------------------------


def test_arp_requests_are_dissected_and_the_metadata_strategy_carves_the_chain(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch
):
    # The furto chain end-to-end: >= 4 ARP requests from one sender IP whose
    # sender MACs spell the base64 TEXT of a PNG as their byte values.
    import base64 as b64mod

    png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 10
    text = b64mod.b64encode(png)
    assert len(text) % 6 == 0
    macs = [text[i : i + 6] for i in range(0, len(text), 6)]
    frames = [_arp_frame(mac, bytes([1, 3, 3, 7])) for mac in macs]
    frames.append(_arp_frame(b"\xaa" * 6, bytes([10, 0, 0, 1])))  # legit chatter < 4
    data = make_pcap([(i, 0, f) for i, f in enumerate(frames)])

    r = app_client.post("/api/pcap/analyze", files={"file": ("furto.pcapng", data, "application/octet-stream")})
    assert r.status_code == 200
    body = r.json()
    assert body["stats"]["by_protocol"]["arp"] == len(frames)
    findings = body["findings"]
    arp_rows = [f for f in findings if f["strategy"] == "arp_metadata"]
    assert arp_rows, "the ARP MAC chain was not surfaced"
    joined = "".join(mac.hex() for mac in macs)
    assert any(row["value"] == joined for row in arp_rows)
    text_rows = [f for f in arp_rows if "printable payload" in f.get("detail", "")]
    assert text_rows and text_rows[0]["value"] == text.decode("latin-1")
    artifact_rows = [f for f in arp_rows if "png" in f.get("value", "")]
    assert artifact_rows, "the decoded PNG artifact was not surfaced"
    # the carved PNG object is Extract-able
    objects = body["objects"]
    assert any(o["kind"] == "png" for o in objects)
    obj = next(o for o in objects if o["kind"] == "png")
    er = app_client.post(f"/api/pcap/extract/{body['capture_id']}/{obj['index']}")
    assert er.status_code == 200
    staged = Path(er.json()["path"])
    assert staged.read_bytes()[:4] == png[:4]
    staged.unlink()  # the happy-path extract legitimately persists the file for /api/load, clean up after asserting


def test_arp_metadata_ignores_chatter_and_the_fallback_rest_scan_still_covers_arp_frames(
    app_client: TestClient,
):
    # < 4 requests from one IP is normal ARP chatter: no arp_metadata row; the
    # frame bytes still reach the REST raw-scan (plaintext finds the flag).
    frames = [_arp_frame(bytes([0xAA, 0xBB]) + f"{i:02x}".encode() * 2, bytes([10, 0, 0, i + 1])) for i in range(3)]
    frames.append(b"\xff" * 6 + b"\xaa" * 6 + struct.pack(">H", 0x0800) + b"flag{arp_rest_scan}payload")
    data = make_pcap([(i, 0, f) for i, f in enumerate(frames)])
    r = app_client.post("/api/pcap/analyze", files={"file": ("chatter.pcap", data, "application/octet-stream")})
    assert r.status_code == 200
    body = r.json()
    assert not [f for f in body["findings"] if f["strategy"] == "arp_metadata"]
    assert any(f["strategy"] == "plaintext" and "flag{arp_rest_scan}" in f["value"] for f in body["findings"])


def test_findings_dedup_collapses_adjacent_identical_rows_with_a_count(app_client: TestClient):
    payload = b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\nflag{dup_row_x}"
    frames = []
    for _ in range(3):
        frames.append(b"\xff" * 6 + b"\xaa" * 6 + struct.pack(">H", 0x0800) + b"GET / HTTP/1.1\r\n\r\n")
        frames.append(b"\xaa" * 6 + b"\xff" * 6 + struct.pack(">H", 0x0800) + payload)
    data = make_pcap([(i, 0, f) for i, f in enumerate(frames)])
    r = app_client.post("/api/pcap/analyze", files={"file": ("dup.pcap", data, "application/octet-stream")})
    assert r.status_code == 200
    dup_rows = [f for f in r.json()["findings"] if f["strategy"] == "plaintext" and f["value"] == "flag{dup_row_x}"]
    assert len(dup_rows) == 1 and dup_rows[0]["count"] == 3


def test_shape_only_carve_rows_cap_with_a_suppression_sentinel_verified_rows_never(
    app_client: TestClient,
):
    # 250 DISTINCT carve hits (five magic kinds rotating, so adjacent rows
    # cannot dedup) -> >200 shape-only carve rows -> capped with the sentinel;
    # a VERIFIED plaintext row is untouched.
    magics = [b"%PDF", b"\x7fELF", b"Rar!\x1a\x07", b"PK\x03\x04", b"7z\xbc\xaf\x27\x1c"]
    blob = b"".join(m + f"{i:06d}".encode() + b"\x00" * 40 for i in range(250) for m in [magics[i % 5]])
    frames = []
    frames.append(b"\xff" * 6 + b"\xaa" * 6 + struct.pack(">H", 0x0800) + b"flag{cap_probe_real}" + b"\x00" * 8)
    frames.append(b"\xaa" * 6 + b"\xff" * 6 + struct.pack(">H", 0x0800) + blob)
    data = make_pcap([(i, 0, f) for i, f in enumerate(frames)])
    pattern = "^flag{cap_probe_real}$"
    r = app_client.post(
        "/api/pcap/analyze",
        files={"file": ("flood.pcap", data, "application/octet-stream")},
        data={"flag_pattern": pattern},
    )
    assert r.status_code == 200
    findings = r.json()["findings"]
    shape_carve = [
        f
        for f in findings
        if f["strategy"] == "carve_files" and f["confidence"] == "shape-only" and not f.get("suppressed")
    ]
    assert len(shape_carve) <= 200
    assert any(f.get("suppressed") for f in findings), "the suppression sentinel is missing"
    verified = [f for f in findings if f["confidence"] == "verified"]
    assert verified and verified[0]["value"] == "flag{cap_probe_real}"


def test_stream_rows_surface_macs_and_the_first_data_frame(app_client: TestClient):
    # nw-intro02 shape (operator capture, 2026-11-21): the flag is
    # flag{source_mac/data_bytes_length} of the FIRST data-bearing frame:
    # facts the stream rows must carry (frame numbers are 1-based, the
    # Wireshark convention an analyst reads off the capture).
    def _tcp_frame(src_mac, dst_mac, seq, flags, payload=b""):
        eth = dst_mac + src_mac + struct.pack(">H", 0x0800)
        ip = struct.pack(
            ">BBHHHBBH4s4s",
            0x45,
            0,
            20 + 20 + len(payload),
            0x1234,
            0,
            64,
            6,
            0,
            bytes([192, 168, 100, 25]),
            bytes([192, 168, 100, 26]),
        )
        tcp = struct.pack(">HHII", 47850, 9001, seq, 828978012) + struct.pack(">BBHHH", (5 << 4), flags, 8192, 0, 0)
        return eth + ip + tcp + payload

    frames = [
        _tcp_frame(b"\x26\x0e\xad\xef\xc6\x65", b"\xa2\x04\x5b\xf6\xc1\x09", 2739496634, 0x02),
        _tcp_frame(b"\xa2\x04\x5b\xf6\xc1\x09", b"\x26\x0e\xad\xef\xc6\x65", 828978012, 0x12),
        _tcp_frame(b"\x26\x0e\xad\xef\xc6\x65", b"\xa2\x04\x5b\xf6\xc1\x09", 2739496635, 0x10),
        _tcp_frame(
            b"\x26\x0e\xad\xef\xc6\x65", b"\xa2\x04\x5b\xf6\xc1\x09", 2739496635, 0x18, b"REKCAH" + b"\x00" * 57
        ),
        _tcp_frame(b"\xa2\x04\x5b\xf6\xc1\x09", b"\x26\x0e\xad\xef\xc6\x65", 828978013, 0x10),
        _tcp_frame(b"\xa2\x04\x5b\xf6\xc1\x09", b"\x26\x0e\xad\xef\xc6\x65", 828978013, 0x11),
        _tcp_frame(b"\x26\x0e\xad\xef\xc6\x65", b"\xa2\x04\x5b\xf6\xc1\x09", 2739496698, 0x11),
        _tcp_frame(b"\xa2\x04\x5b\xf6\xc1\x09", b"\x26\x0e\xad\xef\xc6\x65", 828978014, 0x10),
    ]
    data = make_pcap([(i, 0, f) for i, f in enumerate(frames)])
    r = app_client.post("/api/pcap/analyze", files={"file": ("nw-intro02.pcap", data, "application/octet-stream")})
    assert r.status_code == 200
    streams = r.json()["streams"]
    assert len(streams) == 1
    row = streams[0]
    assert row["macs"] == [
        ["26:0e:ad:ef:c6:65", "a2:04:5b:f6:c1:09"],
        ["a2:04:5b:f6:c1:09", "26:0e:ad:ef:c6:65"],
    ]
    assert row["first_data"]["frame"] == 4
    assert row["first_data"]["mac_src"] == "26:0e:ad:ef:c6:65"
    assert row["first_data"]["bytes"] == 63
