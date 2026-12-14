"""PCAPNG comment parsing, option caps and tracer comment routes."""

from __future__ import annotations

import struct

import pytest
from _pcap_helpers import _post, comment_option, epb, idb, make_pcap, make_pcapng, shb
from fastapi.testclient import TestClient

from triage_web import pcap


def test_tracer_comments_end_to_end(app_client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap, "_CAPTURES", {})
    payload = make_pcapng([shb(), idb(), epb(0, 1, b"wire", options=comment_option("challs comment"))])
    body = _post(app_client, "c.pcapng", payload)
    assert body["comments"] == [{"frame": 1, "packet": 0, "text": "challs comment"}]
    assert body["excess_comments"] == 0
    assert body["findings"] == []
    assert body["streams"] == []


def _with_options(block: bytes, options: bytes) -> bytes:
    total = len(block) + len(options)
    return block[:4] + struct.pack("<I", total) + block[8:-4] + options + struct.pack("<I", total)


def _statistics_block(options: bytes) -> bytes:
    body = struct.pack("<III", 0, 0, 0) + options
    total = 12 + len(body)
    return struct.pack("<II", 5, total) + body + struct.pack("<I", total)


def test_file_interface_and_statistics_comments_are_collected_and_scanned(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pcap, "_CAPTURES", {})
    payload = make_pcapng(
        [
            _with_options(shb(), comment_option("flag{in_the_file_header}")),
            _with_options(idb(), comment_option("flag{in_the_interface}")),
            epb(0, 1, b"wire", options=comment_option("flag{on_a_frame}")),
            _statistics_block(comment_option("flag{in_the_statistics}")),
        ]
    )
    body = _post(app_client, "c.pcapng", payload)
    assert [(c.get("scope"), c["frame"], c["text"]) for c in body["comments"]] == [
        ("capture file", None, "flag{in_the_file_header}"),
        ("interface 0", None, "flag{in_the_interface}"),
        (None, 1, "flag{on_a_frame}"),
        ("interface statistics", None, "flag{in_the_statistics}"),
    ]
    found = {row["value"]: row["location"]["comment"] for row in body["findings"]}
    assert found == {
        "flag{in_the_file_header}": "capture file",
        "flag{in_the_interface}": "interface 0",
        "flag{on_a_frame}": "frame 1",
        "flag{in_the_statistics}": "interface statistics",
    }
    assert "Capture file comment: flag{in_the_file_header}" in body["summary"]


def test_comment_options_do_not_change_packet_bytes() -> None:
    plain = pcap.read_capture(make_pcapng([shb(), idb(), epb(0, 1, b"wire!")]))
    commented = pcap.read_capture(make_pcapng([shb(), idb(), epb(0, 1, b"wire!", options=comment_option("x"))]))
    assert plain.packets[0].data == commented.packets[0].data == b"wire!"


def test_two_comments_on_one_epb_and_a_comment_on_the_second_packet() -> None:
    options = comment_option("one", end=False) + comment_option("second")
    capture = pcap.read_capture(
        make_pcapng(
            [shb(), idb(), epb(0, 1, b"aaaa", options=options), epb(0, 2, b"bbb", options=comment_option("p1"))]
        )
    )
    assert capture.stats["_comments"] == [
        {"packet": 0, "text": "one"},
        {"packet": 0, "text": "second"},
        {"packet": 1, "text": "p1"},
    ]


def test_comment_without_endofopt_terminates_at_the_region_end() -> None:
    capture = pcap.read_capture(
        make_pcapng([shb(), idb(), epb(0, 1, b"aaaa", options=comment_option("tail", end=False))])
    )
    assert capture.stats["_comments"] == [{"packet": 0, "text": "tail"}]


def test_non_comment_option_is_skipped_and_invalid_utf8_is_replaced() -> None:
    other = struct.pack("<HH", 2, 3) + b"abc\x00"
    bad = struct.pack("<HH", 1, 2) + b"\xff\xfe" + b"\x00\x00"
    capture = pcap.read_capture(make_pcapng([shb(), idb(), epb(0, 1, b"aaaa", options=other + bad)]))
    assert len(capture.stats["_comments"]) == 1
    assert "�" in capture.stats["_comments"][0]["text"]


def test_overrunning_option_length_bounded_stops_and_the_walk_stays_synchronized() -> None:
    lying = struct.pack("<HH", 1, 500) + b"zzzz"
    capture = pcap.read_capture(
        make_pcapng([shb(), idb(), epb(0, 1, b"aaaa", options=lying), epb(0, 2, b"bbbb", options=comment_option("ok"))])
    )
    assert any("option 0x0001" in note for note in capture.stats["bounded_stops"])
    assert capture.stats["_comments"] == [{"packet": 1, "text": "ok"}]
    assert len(capture.packets) == 2


def test_comment_cap_counts_the_excess(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap, "MAX_COMMENTS", 1)
    options = comment_option("a", end=False) + comment_option("b", end=False) + comment_option("c")
    capture = pcap.read_capture(make_pcapng([shb(), idb(), epb(0, 1, b"aaaa", options=options)]))
    assert [c["text"] for c in capture.stats["_comments"]] == ["a"]
    assert capture.stats["excess_comments"] == 2


def test_classic_pcap_has_no_comments(app_client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap, "_CAPTURES", {})
    body = _post(app_client, "c.pcap", make_pcap([(1, 0, b"wire")]))
    assert body["comments"] == []
