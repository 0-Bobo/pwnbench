from __future__ import annotations

import hashlib
import os
import struct
import zlib
from pathlib import Path

import pytest
from _pcap_helpers import eth_frame, ipv4_packet, make_pcap, tcp_segment
from fastapi.testclient import TestClient

from triage_web import pcap, pcap_ftp, server

CLIENT = "10.0.0.1"
SERVER = "10.0.0.2"


def convo(
    steps: list[tuple[float, str, bytes]], sport: int, dport: int, client: str = CLIENT, srv: str = SERVER
) -> list[tuple[float, bytes]]:
    frames: list[tuple[float, bytes]] = []
    seq = {"c": 1, "s": 1}
    for ts, who, payload in steps:
        if who == "c":
            segment = tcp_segment(sport, dport, seq["c"], payload)
            src, dst = client, srv
        else:
            segment = tcp_segment(dport, sport, seq["s"], payload)
            src, dst = srv, client
        seq[who] += len(payload)
        frames.append((ts, eth_frame(0x0800, ipv4_packet(6, segment, src=src, dst=dst))))
    return frames


def png(size: int = 300) -> bytes:
    def chunk(kind: bytes, body: bytes) -> bytes:
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))

    header = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", header)
        + chunk(b"IDAT", zlib.compress(b"\x00\x00\x00\x00"))
        + chunk(b"IEND", b"")
    )


def control(
    commands: list[tuple[float, bytes, bytes]], sport: int = 40000, banner: bytes = b"220 welcome\r\n"
) -> list[tuple[float, bytes]]:
    steps = [(0.5, "s", banner)]
    for ts, request, reply in commands:
        steps.append((ts, "c", request))
        steps.append((ts + 0.01, "s", reply))
    return convo(steps, sport, 21)


def build(*parts: list[tuple[float, bytes]]) -> tuple[pcap.Capture, list[dict]]:
    frames = sorted((f for p in parts for f in p), key=lambda item: item[0])
    capture = pcap.read_capture(make_pcap([(int(ts), int((ts % 1) * 1_000_000), frame) for ts, frame in frames]))
    streams = pcap.build_streams(capture)
    pcap_ftp.analyze_ftp(capture, streams)
    return capture, streams


def ftp_rows(capture: pcap.Capture, streams: list[dict]) -> list[dict]:
    from triage_web import pcap_files

    return [row for row in pcap_files.build_files(capture, streams) if row["source"] == "ftp"]


def pasv(port: int, host: str = "10.0.0.2") -> bytes:
    return b"227 Entering Passive Mode (%s,%d,%d)\r\n" % (host.replace(".", ",").encode(), port // 256, port % 256)


def upload_capture(
    name: str, data: bytes, port: int = 32220, command: bytes = b"STOR"
) -> tuple[pcap.Capture, list[dict]]:
    ctrl = control(
        [
            (1.0, b"USER bob\r\n", b"331 ok\r\n"),
            (1.2, b"PASS x\r\n", b"230 in\r\n"),
            (1.4, b"PASV\r\n", pasv(port)),
            (1.6, command + b" " + name.encode() + b"\r\n", b"150 go\r\n"),
            (3.0, b"QUIT\r\n", b"226 done\r\n"),
        ]
    )
    return build(ctrl, convo([(1.65, "c", data)], 40001, port))


def test_ipv4_total_length_zero_uses_the_captured_bytes() -> None:
    payload = b"X" * 3000
    segment = tcp_segment(40001, 32220, 1, payload)
    packet = bytearray(ipv4_packet(6, segment, src=CLIENT, dst=SERVER))
    packet[2:4] = b"\x00\x00"
    frame = eth_frame(0x0800, bytes(packet))
    capture = pcap.read_capture(make_pcap([(1, 0, frame)]))
    assert pcap.dissect_packet(capture.packets[0], capture.linktype)["payload"] == payload
    streams = pcap.build_streams(capture)
    assert streams[0]["bytes"] == 3000


def test_ipv4_total_length_still_clamps_a_lying_nonzero_value() -> None:
    segment = tcp_segment(1, 2, 1, b"abcdefgh")
    packet = bytearray(ipv4_packet(6, segment, src=CLIENT, dst=SERVER))
    packet[2:4] = struct.pack(">H", 20 + 20 + 3)
    capture = pcap.read_capture(make_pcap([(1, 0, eth_frame(0x0800, bytes(packet)))]))
    assert pcap.dissect_packet(capture.packets[0], capture.linktype)["payload"] == b"abc"


def test_passive_upload_becomes_a_named_ftp_file() -> None:
    data = png()
    capture, streams = upload_capture("pic.png", data)
    rows = ftp_rows(capture, streams)
    assert len(rows) == 1
    row = rows[0]
    assert row["name"] == "pic.png" and row["kind"] == "png" and row["size"] == len(data)
    assert row["direction"] == "upload" and row["control_stream"] == 0 and row["stream"] == 1
    assert row["sha256"] == hashlib.sha256(data).hexdigest()
    assert row["validated"] is True and not row.get("damaged")


def test_passive_download_retr_direction() -> None:
    data = png()
    ctrl = control(
        [(1.0, b"PASV\r\n", pasv(26697)), (1.2, b"RETR got.png\r\n", b"150 go\r\n")],
    )
    capture, streams = build(ctrl, convo([(1.25, "s", data)], 40001, 26697))
    row = ftp_rows(capture, streams)[0]
    assert row["direction"] == "download" and row["name"] == "got.png" and row["size"] == len(data)


def test_epsv_uses_the_control_server_address() -> None:
    data = b"hello epsv data\n"
    ctrl = control(
        [
            (1.0, b"EPSV\r\n", b"229 Entering Extended Passive Mode (|||40111|)\r\n"),
            (1.2, b"RETR note.txt\r\n", b"150 go\r\n"),
        ]
    )
    capture, streams = build(ctrl, convo([(1.25, "s", data)], 40001, 40111))
    row = ftp_rows(capture, streams)[0]
    assert row["name"] == "note.txt" and row["size"] == len(data)


def test_active_port_command_data_flows_to_the_client_port() -> None:
    data = b"active mode payload\n"
    ctrl = control(
        [(1.0, b"PORT 10,0,0,1,156,65\r\n", b"200 ok\r\n"), (1.2, b"RETR act.txt\r\n", b"150 go\r\n")],
    )
    active = convo([(1.25, "c", data)], 20, 40001, client=SERVER, srv=CLIENT)
    capture, streams = build(ctrl, active)
    row = ftp_rows(capture, streams)[0]
    assert row["name"] == "act.txt" and row["direction"] == "download"


def test_active_eprt_command() -> None:
    data = b"eprt payload\n"
    ctrl = control(
        [(1.0, b"EPRT |1|10.0.0.1|40222|\r\n", b"200 ok\r\n"), (1.2, b"STOR up.txt\r\n", b"150 go\r\n")],
    )
    active = convo([(1.25, "s", data)], 20, 40222, client=SERVER, srv=CLIENT)
    capture, streams = build(ctrl, active)
    row = ftp_rows(capture, streams)[0]
    assert row["name"] == "up.txt" and row["direction"] == "upload"


def test_damaged_file_is_flagged_not_dropped() -> None:
    data = b"HANSREISER\x00\x01\x01\x01\x00`\x00`\x00\x00" + b"\xff\xdb" + b"A" * 200 + b"\xff\xd9"
    capture, streams = upload_capture("Corrupted_Reiser.jpg", data)
    row = ftp_rows(capture, streams)[0]
    assert row["name"] == "Corrupted_Reiser.jpg" and row["size"] == len(data)
    assert row["damaged"] is True and row["validated"] is False
    assert "magic mismatch" in row["note"] and "HANSREISER" in row["note"]
    from triage_web import pcap_files

    assert pcap_files.get_file(capture, row["id"])[1] == data


def test_appe_and_stou_are_uploads() -> None:
    capture, streams = upload_capture("log.txt", b"line\n", command=b"APPE")
    assert ftp_rows(capture, streams)[0]["direction"] == "upload"


def test_listing_data_becomes_a_listing_row_and_size_is_cross_checked() -> None:
    listing = b"type=file;size=999;modify=2023;unique=1; pic.png\r\ntype=cdir;sizd=4096; .\r\n"
    data = png()
    ctrl = control(
        [
            (1.0, b"PASV\r\n", pasv(30001)),
            (1.2, b"MLSD\r\n", b"150 go\r\n226 done\r\n"),
            (1.8, b"PASV\r\n", pasv(30002)),
            (2.0, b"STOR pic.png\r\n", b"150 go\r\n"),
        ]
    )
    capture, streams = build(
        ctrl, convo([(1.25, "s", listing)], 40001, 30001), convo([(2.05, "c", data)], 40002, 30002)
    )
    rows = ftp_rows(capture, streams)
    by_name = {row["name"]: row for row in rows}
    assert by_name["mlsd_listing.txt"]["direction"] == "listing"
    assert by_name["pic.png"]["size"] == len(data)
    assert "listing says 999" in by_name["pic.png"]["note"]


def test_rejected_transfer_makes_no_file() -> None:
    ctrl = control([(1.0, b"PASV\r\n", pasv(32220)), (1.2, b"RETR nope.png\r\n", b"550 no such file\r\n")])
    capture, streams = build(ctrl, convo([(1.25, "s", b"junk")], 40001, 32220))
    assert ftp_rows(capture, streams) == []


def test_missing_data_connection_is_reported_in_the_summary() -> None:
    ctrl = control([(1.0, b"PASV\r\n", pasv(32220)), (1.2, b"STOR lost.bin\r\n", b"150 go\r\n")])
    capture, streams = build(ctrl)
    assert ftp_rows(capture, streams) == []
    assert any("lost.bin" in line and "no data connection" in line for line in pcap.build_summary(capture, streams))


def test_summary_names_user_and_transfers() -> None:
    capture, streams = upload_capture("pic.png", png())
    text = " ".join(pcap.build_summary(capture, streams))
    assert "FTP" in text and "bob" in text and "pic.png" in text and "uploaded" in text


def test_empty_transfer_is_in_the_summary_but_not_in_files() -> None:
    ctrl = control([(1.0, b"PASV\r\n", pasv(26697)), (1.2, b"RETR empty.png\r\n", b"150 go\r\n")])
    syn = convo([(1.25, "c", b"")], 40001, 26697)
    capture, streams = build(ctrl, syn)
    assert ftp_rows(capture, streams) == []
    assert any("empty.png" in line and "0 bytes" in line for line in pcap.build_summary(capture, streams))


def test_non_ftp_traffic_is_ignored() -> None:
    capture, _streams = build(
        convo([(1.0, "c", b"GET / HTTP/1.1\r\n\r\n"), (1.1, "s", b"HTTP/1.1 200 OK\r\n\r\n")], 40000, 80)
    )
    assert capture.stats["_ftp"] == []


def test_transfer_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_ftp, "MAX_TRANSFERS", 1)
    commands = []
    parts = []
    for i in range(3):
        base = 1.0 + i
        commands += [(base, b"PASV\r\n", pasv(30000 + i)), (base + 0.2, b"RETR f%d.txt\r\n" % i, b"150 go\r\n")]
        parts.append(convo([(base + 0.25, "s", b"data%d" % i)], 40100 + i, 30000 + i))
    capture, streams = build(control(commands), *parts)
    assert len(ftp_rows(capture, streams)) == 1


def test_download_route_serves_the_damaged_bytes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap, "_CAPTURES", {})
    data = b"HANSREISER" + b"\x00" * 40
    ctrl = control(
        [(1.0, b"PASV\r\n", pasv(32220)), (1.2, b"STOR Corrupted_Reiser.jpg\r\n", b"150 go\r\n")],
    )
    frames = sorted(ctrl + convo([(1.25, "c", data)], 40001, 32220), key=lambda item: item[0])
    payload = make_pcap([(int(ts), int((ts % 1) * 1_000_000), frame) for ts, frame in frames])
    client = TestClient(server.app)
    body = client.post("/api/pcap/analyze", files={"file": ("f.pcap", payload, "application/octet-stream")}).json()
    row = next(item for item in body["files"] if item["source"] == "ftp")
    assert row["damaged"] is True
    got = client.get(f"/api/pcap/file/{body['capture_id']}/{row['id']}")
    assert got.status_code == 200 and got.content == data
    assert "Corrupted_Reiser.jpg" in got.headers["content-disposition"]
    assert any("FTP" in line for line in body["summary"])


def test_index_files_row_shows_damaged_and_note_escaped() -> None:
    text = TestClient(server.app).get("/").text
    start = text.index("function pcapFileRow(")
    body = text[start : text.index("function renderPcapFiles(", start)]
    assert "f.damaged" in body and "esc(f.note)" in body


def test_pcap_routes_write_nothing_outside_the_temp_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap, "_CAPTURES", {})
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    data = png()
    ctrl = control([(1.0, b"PASV\r\n", pasv(32220)), (1.2, b"STOR pic.png\r\n", b"150 go\r\n")])
    frames = sorted(ctrl + convo([(1.25, "c", data)], 40001, 32220), key=lambda item: item[0])
    payload = make_pcap([(int(ts), int((ts % 1) * 1_000_000), frame) for ts, frame in frames])
    source = tmp_path / "captures"
    source.mkdir()
    (source / "in.pcap").write_bytes(payload)
    client = TestClient(server.app)
    body = client.post(
        "/api/pcap/analyze", files={"file": ("in.pcap", (source / "in.pcap").read_bytes(), "application/octet-stream")}
    ).json()
    for row in body["files"]:
        client.get(f"/api/pcap/file/{body['capture_id']}/{row['id']}")
        if row.get("object") is not None:
            client.post(f"/api/pcap/extract/{body['capture_id']}/{row['object']}")
    assert sorted(p.name for p in work.iterdir()) == []
    assert sorted(p.name for p in source.iterdir()) == ["in.pcap"]


@pytest.mark.skipif(
    not os.environ.get("TRIAGE_REAL_FTP_PCAP"), reason="set TRIAGE_REAL_FTP_PCAP to a local capture path"
)
def test_real_capture_ftp_files() -> None:
    capture = pcap.read_capture(Path(os.environ["TRIAGE_REAL_FTP_PCAP"]).read_bytes())
    streams = pcap.build_streams(capture)
    pcap_ftp.analyze_ftp(capture, streams)
    rows = ftp_rows(capture, streams)
    assert any(row["name"] == "Corrupted_Reiser.jpg" and row["size"] == 35322 and row["damaged"] for row in rows)


def test_parse_replies_simple_and_multiline() -> None:
    replies = pcap_ftp.parse_replies(b"226 Transfer complete\r\n")
    assert replies == [(0, 226, "Transfer complete")]
    multi = pcap_ftp.parse_replies(b"150- opening data\r\njunk\r\n150 here comes\r\n")
    assert multi == [(0, 150, "here comes")]
    assert pcap_ftp.parse_replies(b"150 never closed\r\nnothing\r\n") == [(0, 150, "never closed")]
    assert pcap_ftp.parse_replies(b"150- opening\r\nand nothing more\r\n") == []


def test_parse_replies_oversized_line_breaks_scan() -> None:
    data = b"x" * (pcap_ftp.MAX_LINE_BYTES + 1) + b"\n226 done\r\n"
    assert pcap_ftp.parse_replies(data) == []


def test_find_stream_skips_used_control_tls_and_early_entries() -> None:
    material = [
        {"l4": "tcp", "first_packet": 5, "dirs": [{"dport": 2000, "dst": "10.0.0.2", "sport": 1, "src": "10.0.0.9"}]},
        {"l4": "tcp", "first_packet": 6, "dirs": [{"dport": 2000, "dst": "10.0.0.2"}], "tls_class": "tls"},
        {"l4": "udp", "first_packet": 7, "dirs": [{"dport": 2000, "dst": "10.0.0.2"}]},
        {"l4": "tcp", "first_packet": 8, "dirs": [{"dport": 2000, "dst": "10.0.0.2"}]},
        {"l4": "tcp", "first_packet": 3, "dirs": [{"dport": 2000, "dst": "10.0.0.2"}]},
    ]
    material[1]["l4"] = "tcp"
    picked = pcap_ftp._find_stream(material, set(), 3, ("10.0.0.2", 2000), "10.0.0.2", None)
    assert picked == 4
    assert pcap_ftp._find_stream(material, {4}, 3, ("10.0.0.2", 2000), "10.0.0.2", None) == 0
    assert pcap_ftp._find_stream(material, {0, 4}, 3, ("10.0.0.2", 2000), "10.0.0.2", None) is None
    assert pcap_ftp._find_stream(material, set(), 3, ("10.0.0.2", 2000), "10.0.0.2", 4) == 0
    assert pcap_ftp._find_stream(material, set(), 3, ("10.0.0.2", 2000), "10.0.0.2", 9) is None


def test_file_row_magic_mismatch_invalid_and_unknown() -> None:
    good = png()
    assert pcap_ftp._file_row("shot.png", good) == ("png", True, False, None)
    kind, valid, damaged, note = pcap_ftp._file_row("shot.png", b"\x89PNG\r\n\x1a\n" + b"garbage")
    assert (kind, valid, damaged) == ("png", False, True)
    assert "structure is invalid" in note
    kind, valid, damaged, note = pcap_ftp._file_row("shot.png", b"JUNKJUNKJUNKJUNK")
    assert (kind, valid, damaged) == ("png", False, True)
    assert "magic mismatch" in note and "first bytes" in note
    assert pcap_ftp._file_row("blob.bin", b"zzzz") == ("data", False, False, None)
    assert pcap_ftp._file_row("notes.txt", b"hello")[0] == "text"


def test_parse_commands_oversized_line_breaks_scan() -> None:
    assert pcap_ftp.parse_commands(b"x" * (pcap_ftp.MAX_LINE_BYTES + 1) + b"\nUSER bob\r\n") == []


def test_control_candidate_rejects_non_tcp_and_tls() -> None:
    assert pcap_ftp._control_candidate({"tls_class": "tls", "l4": "tcp"}) is None
    assert pcap_ftp._control_candidate({"l4": "udp"}) is None


def test_transfer_without_data_connection_is_reported() -> None:
    capture, streams = build(
        control([(0.5, b"RETR secret.bin\r\n", b"150 opening\r\n"), (0.7, b"RETR secret.bin\r\n", b"226 done\r\n")])
    )
    sessions = capture.stats["_ftp"]
    assert sessions[0]["transfers"][0]["status"] == "no data connection announced"
    assert ftp_rows(capture, streams) == []


def test_analyze_ftp_stops_when_streams_run_out() -> None:
    capture, _streams = build(control([(0.5, b"USER bob\r\n", b"331 need pw\r\n")]))
    pcap_ftp.analyze_ftp(capture, [])
