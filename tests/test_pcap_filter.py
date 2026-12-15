from __future__ import annotations

import struct

import pytest
from _pcap_helpers import eth_frame, ipv4_packet, make_pcap, udp_segment
from fastapi.testclient import TestClient
from test_pcap_tls import record, rich_client_hello, tcp_flow

from triage_web import pcap, pcap_filter, server

NEEDLE = b"Pwn all the things!!!"


def _dns_query(name: str) -> bytes:
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    return struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + labels + struct.pack(">HH", 1, 1)


def _arp() -> bytes:
    body = struct.pack(">HHBBH", 1, 0x0800, 6, 4, 1) + b"\x02\x00\x00\x00\x00\x01" + bytes([10, 0, 0, 1])
    body += b"\x00" * 6 + bytes([10, 0, 0, 2])
    return eth_frame(0x0806, body)


def frames() -> list[bytes]:
    out = [
        eth_frame(
            0x0800,
            ipv4_packet(17, udp_segment(5353, 53, _dns_query("www.example.com")), src="10.0.0.1", dst="10.0.0.9"),
        ),
        _arp(),
        eth_frame(0x0800, ipv4_packet(1, b"\x08\x00\x00\x00\x00\x01\x00\x01ping", src="10.0.0.1", dst="10.0.0.9")),
    ]
    out += tcp_flow(
        b"GET /index.html HTTP/1.1\r\nHost: files.example\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        dport=80,
    )
    out += tcp_flow(b"hello " + NEEDLE, b"", dport=9999, sport=41111)
    out += tcp_flow(record(22, rich_client_hello("secure.example")), b"", dport=443, sport=42222)
    out += tcp_flow(b"EHLO box\r\nMAIL FROM:<a@b>\r\n", b"220 mx ESMTP\r\n", dport=25, sport=43333)
    return out


@pytest.fixture(scope="module")
def capture() -> pcap.Capture:
    cap = pcap.read_capture(make_pcap([(1000 + i, 500, f) for i, f in enumerate(frames())]))
    streams = pcap.build_streams(cap)
    pcap_filter.index_capture(cap, streams)
    return cap


def numbers(cap: pcap.Capture, expr: str) -> list[int]:
    page = pcap_filter.query_packets(cap, expr, 0, 1000)
    return [row["no"] for row in page["rows"]]


def test_empty_filter_matches_everything(capture: pcap.Capture) -> None:
    page = pcap_filter.query_packets(capture, "", 0, 1000)
    assert page["matched"] == page["total"] == 9
    assert [r["no"] for r in page["rows"]] == list(range(1, 10))


def test_rows_carry_the_wireshark_columns(capture: pcap.Capture) -> None:
    rows = pcap_filter.query_packets(capture, "", 0, 1000)["rows"]
    dns = rows[0]
    assert (dns["src"], dns["dst"], dns["proto"]) == ("10.0.0.1", "10.0.0.9", "dns")
    assert dns["length"] == len(frames()[0])
    assert "www.example.com" in dns["info"]
    assert rows[1]["proto"] == "arp"
    assert rows[2]["proto"] == "icmp"
    assert rows[3]["proto"] == "http" and rows[3]["info"].startswith("GET /index.html")
    assert rows[6]["proto"] == "tls"
    assert rows[7]["proto"] == "smtp"
    assert isinstance(dns["time"], float)


def test_frame_number_and_length_comparisons(capture: pcap.Capture) -> None:
    assert numbers(capture, "frame.number == 3") == [3]
    assert numbers(capture, "frame.number >= 8") == [8, 9]
    assert numbers(capture, "frame.number > 2 and frame.number <= 4") == [3, 4]
    assert numbers(capture, "frame.number != 1 && frame.number < 3") == [2]
    big = len(frames()[6])
    assert numbers(capture, f"frame.len == {big}") == [7]
    assert 7 in numbers(capture, f"frame.len >= {big}")


def test_address_fields(capture: pcap.Capture) -> None:
    assert numbers(capture, "ip.dst == 10.0.0.9") == [1, 3]
    assert numbers(capture, "ip.addr == 10.0.0.9") == [1, 3]
    assert numbers(capture, "ip.src == 10.0.0.2") == [5, 9]
    assert 1 not in numbers(capture, "ip.addr != 10.0.0.9")
    assert numbers(capture, "ip.addr == 10.0.0.9/32") == [1, 3]
    assert numbers(capture, 'eth.src == "02:00:00:00:00:02"') == numbers(capture, "eth.dst != 02:00:00:00:00:02")
    assert numbers(capture, "eth.addr == 02:00:00:00:00:01") == list(range(1, 10))


def test_port_and_stream_fields(capture: pcap.Capture) -> None:
    assert numbers(capture, "tcp.port == 80") == [4, 5]
    assert numbers(capture, "tcp.dstport == 80") == [4]
    assert numbers(capture, "tcp.srcport == 80") == [5]
    assert numbers(capture, "udp.port == 53") == [1]
    assert numbers(capture, "udp.dstport == 53 and udp.srcport == 5353") == [1]
    assert numbers(capture, "tcp.stream == 1") == [4, 5]
    assert numbers(capture, "tcp.stream == 0") == []
    assert numbers(capture, "udp.stream == 0") == [1]
    assert numbers(capture, "tcp.port > 9000 and tcp.dstport == 9999") == [6]


@pytest.mark.parametrize(
    ("expr", "expected"),
    [
        ("dns", [1]),
        ("arp", [2]),
        ("icmp", [3]),
        ("http", [4, 5]),
        ("tls", [7]),
        ("smtp", [8, 9]),
        ("udp", [1]),
        ("tcp", [4, 5, 6, 7, 8, 9]),
        ("not tcp and not udp and not icmp", [2]),
    ],
)
def test_protocol_names(capture: pcap.Capture, expr: str, expected: list[int]) -> None:
    assert numbers(capture, expr) == expected


def test_application_fields(capture: pcap.Capture) -> None:
    assert numbers(capture, 'dns.qry.name == "www.example.com"') == [1]
    assert numbers(capture, 'dns.qry.name contains "example"') == [1]
    assert numbers(capture, 'http.request.method == "GET"') == [4]
    assert numbers(capture, 'http.request.uri contains "index"') == [4]
    assert numbers(capture, 'http.request.uri == "/index.html" and http.host == "files.example"') == [4]
    assert numbers(capture, 'http.request.host == "files.example"') == [4]
    assert numbers(capture, 'tls.handshake.extensions_server_name == "secure.example"') == [7]
    assert numbers(capture, 'tls.handshake.extensions_server_name matches "^sec.*le$"') == [7]


def test_frame_contains_returns_only_the_matching_packet(capture: pcap.Capture) -> None:
    assert numbers(capture, 'frame contains "Pwn all the things!!!"') == [6]
    assert numbers(capture, 'frame contains "nothing like this"') == []
    assert numbers(capture, 'frame icontains "PWN ALL THE"') == [6]
    assert numbers(capture, 'frame contains "PWN ALL THE"') == []
    assert numbers(capture, "frame contains 50:77:6e:20") == [6]
    assert numbers(capture, f'frame contains hex"{NEEDLE.hex()}"') == [6]
    assert numbers(capture, 'not frame contains "Pwn all"') == [1, 2, 3, 4, 5, 7, 8, 9]


def test_payload_contains_and_matches(capture: pcap.Capture) -> None:
    assert numbers(capture, 'tcp contains "GET /index"') == [4]
    assert numbers(capture, 'data contains "ESMTP"') == [9]
    assert numbers(capture, 'udp contains "example"') == [1]
    assert numbers(capture, 'tcp icontains "mail from"') == [8]
    assert numbers(capture, 'data matches "^GET /[a-z.]+ HTTP"') == [4]
    assert numbers(capture, 'frame matches "things!{3}$"') == [6]


def test_boolean_grammar(capture: pcap.Capture) -> None:
    assert numbers(capture, "dns or arp") == [1, 2]
    assert numbers(capture, "dns || arp") == [1, 2]
    assert numbers(capture, "!(tcp or udp or icmp)") == [2]
    assert numbers(capture, "(dns or arp) and not arp") == [1]
    assert numbers(capture, "dns or arp and icmp") == [1]
    assert numbers(capture, "not not dns") == [1]
    assert numbers(capture, "DNS OR ARP") == [1, 2]


def test_paging(capture: pcap.Capture) -> None:
    page = pcap_filter.query_packets(capture, "tcp", 2, 2)
    assert page["matched"] == 6 and page["total"] == 9
    assert [r["no"] for r in page["rows"]] == [6, 7]
    assert page["offset"] == 2 and page["limit"] == 2
    capped = pcap_filter.query_packets(capture, "", 0, 10**9)
    assert capped["limit"] == pcap_filter.MAX_PAGE
    assert pcap_filter.query_packets(capture, "", -5, -1)["offset"] == 0


@pytest.mark.parametrize(
    ("expr", "message"),
    [
        ("nosuch.field == 1", "unknown field"),
        ("frame.number ==", "expected a value"),
        ("frame.number == abc", "integer"),
        ('frame contains "unterminated', "unterminated"),
        ("(dns or arp", "unbalanced"),
        ("dns or arp)", "unexpected"),
        ("dns and", "unexpected end"),
        ("dns arp", "unexpected"),
        ("frame.number contains 3", "string or bytes"),
        ('ip.addr == "not an ip"', "address"),
        ("frame contains", "expected a value"),
        ('frame matches "("', "regex"),
        ('frame matches "(a+)+$"', "nested"),
        ('frame matches "(a)\\1"', "backreference"),
        ("dns @ arp", "unexpected character"),
        ("frame.number = 3", "unexpected"),
        ("udp contains 5:", "hex"),
    ],
)
def test_malformed_expressions_fail_closed_with_a_message(capture: pcap.Capture, expr: str, message: str) -> None:
    with pytest.raises(pcap_filter.FilterError, match=message):
        pcap_filter.query_packets(capture, expr, 0, 10)


def test_expression_length_depth_and_regex_bounds(capture: pcap.Capture) -> None:
    with pytest.raises(pcap_filter.FilterError, match="too long"):
        pcap_filter.compile_filter("dns or " * 200)
    with pytest.raises(pcap_filter.FilterError, match="deep"):
        pcap_filter.compile_filter("(" * 40 + "dns" + ")" * 40)
    with pytest.raises(pcap_filter.FilterError, match="deep"):
        pcap_filter.compile_filter("not " * 40 + "dns")
    with pytest.raises(pcap_filter.FilterError, match="regex"):
        pcap_filter.compile_filter('frame matches "' + "a" * 300 + '"')
    assert pcap_filter.compile_filter("dns")


def test_evaluation_time_budget_fails_closed(capture: pcap.Capture, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_filter, "EVAL_SECONDS", -1.0)
    with pytest.raises(pcap_filter.FilterError, match="time budget"):
        pcap_filter.query_packets(capture, 'frame contains "x"', 0, 10)


def test_filter_never_evaluates_python(capture: pcap.Capture) -> None:
    with pytest.raises(pcap_filter.FilterError):
        pcap_filter.query_packets(capture, "__import__('os').system('x')", 0, 10)
    with pytest.raises(pcap_filter.FilterError):
        pcap_filter.query_packets(capture, "frame.number == 1; 2", 0, 10)


def test_packet_detail_is_a_bounded_hex_ascii_dump(capture: pcap.Capture) -> None:
    detail = pcap_filter.packet_detail(capture, 6)
    raw = frames()[5]
    assert detail["no"] == 6 and detail["length"] == len(raw) and detail["truncated"] is False
    assert detail["lines"][0]["offset"] == 0
    assert detail["lines"][0]["hex"].startswith("02 00 00 00 00 01")
    joined = "".join(line["ascii"] for line in detail["lines"])
    assert "Pwn all the things!!!" in joined
    assert detail["stream"] == 2
    assert detail["summary"]["proto"] == "tcp"
    with pytest.raises(IndexError):
        pcap_filter.packet_detail(capture, 0)
    with pytest.raises(IndexError):
        pcap_filter.packet_detail(capture, 999)


def test_packet_detail_truncates_large_frames(monkeypatch: pytest.MonkeyPatch, capture: pcap.Capture) -> None:
    monkeypatch.setattr(pcap_filter, "MAX_DETAIL_BYTES", 32)
    detail = pcap_filter.packet_detail(capture, 6)
    assert detail["truncated"] is True
    assert sum(len(line["hex"].split()) for line in detail["lines"]) == 32


def test_follow_stream_alternates_directions(capture: pcap.Capture) -> None:
    result = pcap_filter.follow_stream(capture, 5)
    assert result["stream"] == 1
    assert [s["direction"] for s in result["segments"]] == [0, 1]
    assert result["segments"][0]["text"].startswith("GET /index.html")
    assert result["segments"][1]["text"].startswith("HTTP/1.1 200 OK")
    assert result["endpoints"][0].startswith("10.0.0.1:40000")


def test_follow_stream_of_a_packet_without_a_stream_is_none(capture: pcap.Capture) -> None:
    assert pcap_filter.follow_stream(capture, 2) is None
    with pytest.raises(IndexError):
        pcap_filter.follow_stream(capture, 500)


def test_follow_stream_is_capped(capture: pcap.Capture, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_filter, "MAX_FOLLOW_BYTES", 10)
    result = pcap_filter.follow_stream(capture, 4)
    assert result["truncated"] is True
    assert sum(len(s["text"]) for s in result["segments"]) == 10


@pytest.fixture
def client() -> TestClient:
    return TestClient(server.app)


def _upload(client: TestClient) -> dict:
    data = make_pcap([(1000 + i, 0, f) for i, f in enumerate(frames())])
    resp = client.post("/api/pcap/analyze", files={"file": ("x.pcap", data, "application/octet-stream")})
    assert resp.status_code == 200, resp.text
    return resp.json()


def test_packets_route_filters_and_pages(client: TestClient) -> None:
    cid = _upload(client)["capture_id"]
    resp = client.get(f"/api/pcap/packets/{cid}", params={"filter": 'frame contains "Pwn all the things!!!"'})
    assert resp.status_code == 200
    body = resp.json()
    assert body["matched"] == 1 and body["rows"][0]["no"] == 6
    page = client.get(f"/api/pcap/packets/{cid}", params={"filter": "tcp", "offset": 1, "limit": 2}).json()
    assert [r["no"] for r in page["rows"]] == [5, 6]


def test_packets_route_error_mapping(client: TestClient) -> None:
    cid = _upload(client)["capture_id"]
    bad = client.get(f"/api/pcap/packets/{cid}", params={"filter": "nosuch == 1"})
    assert bad.status_code == 400 and "unknown field" in bad.json()["detail"]
    assert client.get("/api/pcap/packets/deadbeef").status_code == 404
    assert client.get(f"/api/pcap/packets/{cid}", params={"limit": 0}).status_code == 422


def test_packet_and_follow_routes(client: TestClient) -> None:
    cid = _upload(client)["capture_id"]
    detail = client.get(f"/api/pcap/packet/{cid}/6")
    assert detail.status_code == 200 and detail.json()["no"] == 6
    assert client.get(f"/api/pcap/packet/{cid}/999").status_code == 404
    assert client.get("/api/pcap/packet/nope/1").status_code == 404
    follow = client.get(f"/api/pcap/follow/{cid}/4")
    assert follow.status_code == 200 and follow.json()["stream"] == 1
    assert client.get(f"/api/pcap/follow/{cid}/2").status_code == 404
    assert client.get(f"/api/pcap/follow/{cid}/999").status_code == 404
    assert client.get("/api/pcap/follow/nope/1").status_code == 404


def test_packet_table_survives_non_ethernet_captures() -> None:
    cap = pcap.read_capture(make_pcap([(1, 0, b"\x45\x00raw")], linktype=101))
    pcap_filter.index_capture(cap, pcap.build_streams(cap))
    page = pcap_filter.query_packets(cap, 'frame contains "raw"', 0, 10)
    assert [r["no"] for r in page["rows"]] == [1]
    assert pcap_filter.query_packets(cap, "tcp", 0, 10)["matched"] == 0


def test_truncated_and_junk_frames_do_not_raise() -> None:
    junk = [b"\x00", b"\x01" * 13, eth_frame(0x0800, b"\x45"), eth_frame(0x86DD, b"\x60" * 10)]
    cap = pcap.read_capture(make_pcap([(1, 0, f) for f in junk]))
    pcap_filter.index_capture(cap, pcap.build_streams(cap))
    assert pcap_filter.query_packets(cap, "", 0, 10)["matched"] == 4
    assert pcap_filter.query_packets(cap, 'ip.addr == 1.2.3.4 or tcp contains "x"', 0, 10)["matched"] == 0


def test_bare_fields_test_for_presence(capture: pcap.Capture) -> None:
    assert numbers(capture, "tcp.port") == [4, 5, 6, 7, 8, 9]
    assert numbers(capture, "frame") == list(range(1, 10))
    assert numbers(capture, "data") == [1, 3, 4, 5, 6, 7, 8, 9]
    assert numbers(capture, "http.request.method") == [4]


def test_text_field_operators(capture: pcap.Capture) -> None:
    assert numbers(capture, 'dns.qry.name icontains "EXAMPLE"') == [1]
    assert numbers(capture, 'http.request.method != "POST"') == [4]
    assert numbers(capture, 'http.request.method != "GET"') == []
    assert numbers(capture, r'http.request.uri contains "a\"b"') == []
    assert numbers(capture, "tcp.port != 80") == [6, 7, 8, 9]


def test_regex_with_alternation_and_lookahead(capture: pcap.Capture) -> None:
    assert numbers(capture, 'frame matches "Pwn all|nothing here"') == [6]
    assert numbers(capture, 'frame matches "(?=Pwn)Pwn all"') == [6]
    with pytest.raises(pcap_filter.FilterError, match="nested"):
        pcap_filter.compile_filter('frame matches "(ab|cd)+"')


@pytest.mark.parametrize(
    ("expr", "message"),
    [
        ("(" * 300, "too many terms"),
        ("== 3", "unexpected"),
        ("dns == 1", "takes no comparison"),
        ("ip.addr < 10.0.0.1", "address"),
        ("eth.src > 02:00:00:00:00:01", "address"),
        ('dns.qry.name > "a"', "not valid for the text field"),
        ('ip.addr == hex"aa"', "string value"),
        ('frame == "x"', "supports contains"),
        ("frame matches 5:", "quoted regex"),
        ("frame contains abc", "quoted string or hex"),
        ('frame contains ""', "empty search"),
    ],
)
def test_more_malformed_expressions(capture: pcap.Capture, expr: str, message: str) -> None:
    with pytest.raises(pcap_filter.FilterError, match=message):
        pcap_filter.compile_filter(expr)


def _tiny(frames_: list[bytes]) -> pcap.Capture:
    cap = pcap.read_capture(make_pcap([(1000 + i, 0, f) for i, f in enumerate(frames_)]))
    pcap_filter.index_capture(cap, pcap.build_streams(cap))
    return cap


def test_ipv6_icmpv6_arp_reply_and_plain_udp_rows() -> None:
    from _pcap_helpers import ipv6_packet

    reply = struct.pack(">HHBBH", 1, 0x0800, 6, 4, 2) + b"\xaa\xbb\xcc\xdd\xee\xff" + bytes([10, 0, 0, 5])
    reply += b"\x00" * 6 + bytes([10, 0, 0, 2])
    cap = _tiny(
        [
            eth_frame(0x86DD, ipv6_packet(58, b"\x80\x00\x00\x00")),
            eth_frame(0x86DD, ipv6_packet(17, udp_segment(7000, 9999, b"zz"))),
            eth_frame(0x0806, reply),
            eth_frame(0x0800, ipv4_packet(17, udp_segment(5000, 53, b"\x00junk"))),
            eth_frame(0x88B5, b"xx"),
        ]
    )
    rows = pcap_filter.query_packets(cap, "", 0, 10)["rows"]
    assert [r["proto"] for r in rows] == ["icmpv6", "udp", "arp", "dns", "eth"]
    assert rows[4]["info"] == "ethertype 0x88b5" and rows[4]["src"] == "02:00:00:00:00:02"
    assert rows[2]["info"] == "10.0.0.5 is at aa:bb:cc:dd:ee:ff"
    assert rows[1]["info"] == "7000 → 9999 Len=2"
    assert [r["no"] for r in pcap_filter.query_packets(cap, "ipv6.addr == fd00::9", 0, 10)["rows"]] == [1, 2]
    assert [r["no"] for r in pcap_filter.query_packets(cap, "ipv6 and not ip", 0, 10)["rows"]] == [1, 2]
    assert pcap_filter.query_packets(cap, "ip.addr == fd00::9", 0, 10)["matched"] == 0
    assert pcap_filter.query_packets(cap, 'dns.qry.name == "x"', 0, 10)["matched"] == 0


def test_follow_stream_merges_consecutive_segments_of_one_direction() -> None:
    cap = _tiny(tcp_flow(b"abcdefghij", b"0123456789", dport=9999, chunk=3))
    result = pcap_filter.follow_stream(cap, 1)
    assert [(s["direction"], s["text"]) for s in result["segments"]] == [(0, "abcdefghij"), (1, "0123456789")]
