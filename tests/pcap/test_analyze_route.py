"""POST /api/pcap/analyze container stats and row shapes for real fixture captures."""

from __future__ import annotations

from pathlib import Path

import pytest
from _pcap_helpers import epb, eth_frame, idb, ipv4_packet, make_pcap, make_pcapng, shb, tcp_segment
from fastapi.testclient import TestClient

from triage_web import pcap, server, tmpstore


def test_analyze_route_returns_container_stats_for_a_pcap(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pcap, "_CAPTURES", {})
    http_frame = eth_frame(0x0800, ipv4_packet(6, tcp_segment(50000, 80, 1, b"AAA"), src="10.0.0.1", dst="10.0.0.2"))
    http_frame2 = eth_frame(0x0800, ipv4_packet(6, tcp_segment(50001, 80, 1, b"BBBB"), src="10.0.0.3", dst="10.0.0.2"))
    payload = make_pcap([(1700000000, 500000, http_frame), (1700000001, 0, http_frame2)])
    r = app_client.post("/api/pcap/analyze", files={"file": ("capture.pcap", payload, "application/octet-stream")})
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert len(body["capture_id"]) == 32
    assert body["filename"] == "capture.pcap"
    assert body["format"] == "pcap"
    assert body["linktype"] == 1
    assert body["stats"]["packets"] == 2
    assert body["stats"]["dissected"] == 2  # linktype-1 frames dissect
    assert body["stats"]["truncated_records"] == 0
    assert body["stats"]["by_protocol"] == {"http": 2}
    # streams rows are real now (findings/objects belong to the attack suite).
    assert len(body["streams"]) == 2
    assert body["streams"][0]["proto"] == "http"
    assert body["streams"][0]["packets"] == 1
    assert body["streams"][0]["bytes"] == 3
    assert body["streams"][1]["bytes"] == 4
    assert body["findings"] == []
    assert body["objects"] == []

    # The staged capture lives under the tmpstore root and is removed once parsed.
    expected_dest = Path(server._safe_staged_upload_path("capture.pcap"))
    assert expected_dest is not None
    assert expected_dest.resolve().is_relative_to(tmpstore.root().resolve())
    assert not expected_dest.exists()

    # The registry is live after the route: the response's id fetches the
    # parsed Capture (session-independent, last-analyze-wins).
    capture = pcap.get_capture(body["capture_id"])
    assert capture.format == "pcap"
    assert [p.data.endswith(b"AAA") for p in capture.packets[:1]] == [True]
    assert capture.packets[1].data.endswith(b"BBBB")


def test_analyze_route_returns_format_pcapng(app_client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap, "_CAPTURES", {})
    payload = make_pcapng([shb(), idb(), epb(0, 1, b"wire")])
    r = app_client.post("/api/pcap/analyze", files={"file": ("capture.pcapng", payload, "application/octet-stream")})
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert body["format"] == "pcapng"
    assert body["stats"]["packets"] == 1
    # b"wire" is not an Ethernet frame, it counts, it never raises.
    assert body["stats"]["dissected"] == 0
    assert body["stats"]["by_protocol"] == {"unparsed": 1}


def test_analyze_route_maps_a_non_capture_upload_to_400(app_client: TestClient) -> None:
    r = app_client.post("/api/pcap/analyze", files={"file": ("notes.txt", b"just some text\n", "text/plain")})
    assert r.status_code == 400
    assert "not a pcap/pcapng capture" in r.json()["detail"]


def test_analyze_route_enforces_the_upload_cap_with_413(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(server, "_MAX_UPLOAD_BYTES", 16)
    payload = make_pcap([(1, 0, b"\x00" * 64)])
    r = app_client.post("/api/pcap/analyze", files={"file": ("big.pcap", payload, "application/octet-stream")})
    assert r.status_code == 413
    assert "16" in r.json()["detail"]


def test_analyze_route_inherits_the_foreign_origin_rejection(app_client: TestClient) -> None:
    # The route-agnostic origin middleware covers the new POST automatically
    # (28's middleware-inheritance assertion, proving the upload boundary holds).
    payload = make_pcap([(1, 0, b"AAA")])
    r = app_client.post(
        "/api/pcap/analyze",
        files={"file": ("capture.pcap", payload, "application/octet-stream")},
        headers={"Origin": "http://evil.example"},
    )
    assert r.status_code == 403
    assert r.json()["detail"] == "Cross-origin request rejected"


# ---------------------------------------------------------------------------
# Stream route: one reassembly, two views, bounded JSON read
# ---------------------------------------------------------------------------


def _row14_capture_bytes() -> tuple[bytes, str]:
    """The row-14 shuffled-POST capture bytes plus its exact reassembly."""

    def _seg_frame(seg: bytes, seq: int) -> bytes:
        return eth_frame(
            0x0800,
            ipv4_packet(6, tcp_segment(50000, 80, seq, seg), src="10.0.0.1", dst="10.0.0.2"),
        )

    seg0 = b"POST /upload HTTP/1.1\r\nHost: ctf.example\r\nContent-Length: 38\r\n\r\nflag{tcp"
    seg1 = b"_reassembly_wins_0x42}"
    seg2 = b"12345678"
    payload = make_pcap(
        [
            (1, 0, _seg_frame(seg2, 1094)),
            (2, 0, _seg_frame(seg0, 1000)),
            (3, 0, _seg_frame(seg1, 1072)),
        ]
    )
    return payload, seg0 + seg1 + seg2


def test_stream_route_follows_the_reassembled_post_byte_exact(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pcap, "_CAPTURES", {})
    payload, expected = _row14_capture_bytes()
    r = app_client.post("/api/pcap/analyze", files={"file": ("capture.pcap", payload, "application/octet-stream")})
    assert r.status_code == 200
    body = r.json()
    assert len(body["streams"]) == 1

    r0 = app_client.get(f"/api/pcap/stream/{body['capture_id']}/0")
    assert r0.status_code == 200
    stream = r0.json()
    # The analyze row and the stream route are ONE reassembly, two views:
    # no divergence on the shared pinned fields.
    row = body["streams"][0]
    assert row["index"] == stream["index"] == 0
    assert row["proto"] == stream["proto"] == "http"
    assert row["bytes"] == stream["bytes"] == len(expected)
    assert row["packets"] == stream["packets"] == 3
    assert row["truncated"] is False
    assert stream["truncated_by_cap"] is False
    assert stream["endpoints"] == [["10.0.0.1", 50000, "10.0.0.2", 80]]
    assert stream["objects"] == []
    # Byte-exact lossless text: the request line AND the flag body survive.
    assert stream["text"] == expected.decode("latin-1")
    assert "POST /upload HTTP/1.1" in stream["text"]
    assert "flag{tcp_reassembly_wins_0x42}" in stream["text"]


def test_stream_route_unknown_capture_id_maps_to_404(app_client: TestClient) -> None:
    r = app_client.get("/api/pcap/stream/deadbeefdeadbeef/0")
    assert r.status_code == 404
    assert "unknown capture_id" in r.json()["detail"]


def test_stream_route_out_of_range_index_maps_to_404(app_client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap, "_CAPTURES", {})
    payload, _expected = _row14_capture_bytes()
    r = app_client.post("/api/pcap/analyze", files={"file": ("capture.pcap", payload, "application/octet-stream")})
    capture_id = r.json()["capture_id"]
    r0 = app_client.get(f"/api/pcap/stream/{capture_id}/5")
    assert r0.status_code == 404
    assert "unknown stream index" in r0.json()["detail"]


def test_stream_route_caps_text_by_max_stream_bytes(app_client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap, "_CAPTURES", {})
    big = b"flag{stream_route_cap_fires_here_0x99}"
    frame = eth_frame(0x0800, ipv4_packet(6, tcp_segment(51000, 9000, 1, big)))
    payload = make_pcap([(1, 0, frame)])
    r = app_client.post("/api/pcap/analyze", files={"file": ("capture.pcap", payload, "application/octet-stream")})
    capture_id = r.json()["capture_id"]
    # The cap is read at ROUTE time, patch it after analyze, then follow.
    monkeypatch.setattr(pcap, "MAX_STREAM_BYTES", 16)
    r0 = app_client.get(f"/api/pcap/stream/{capture_id}/0")
    assert r0.status_code == 200
    body = r0.json()
    assert body["truncated_by_cap"] is True
    assert len(body["text"]) == 16
    assert body["bytes"] == len(big)  # the row's reassembled size is honest
    assert body["text"] == big[:16].decode("latin-1")
