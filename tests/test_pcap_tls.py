from __future__ import annotations

import hashlib
import struct

import pytest
from _pcap_helpers import _client_hello as _bare_client_hello
from _pcap_helpers import eth_frame, ipv4_packet, make_pcap, tcp_segment
from fastapi.testclient import TestClient

from triage_web import pcap, pcap_tls, server


def _u16(value: int) -> bytes:
    return struct.pack(">H", value)


def _u24(value: int) -> bytes:
    return struct.pack(">I", value)[1:]


def ext(ext_type: int, body: bytes) -> bytes:
    return _u16(ext_type) + _u16(len(body)) + body


def sni_ext(name: str) -> bytes:
    raw = name.encode()
    entry = b"\x00" + _u16(len(raw)) + raw
    return ext(0, _u16(len(entry)) + entry)


def alpn_ext(names: list[str]) -> bytes:
    body = b"".join(bytes([len(n)]) + n.encode() for n in names)
    return ext(16, _u16(len(body)) + body)


def groups_ext(groups: list[int]) -> bytes:
    body = b"".join(_u16(g) for g in groups)
    return ext(10, _u16(len(body)) + body)


def point_formats_ext() -> bytes:
    return ext(11, b"\x01\x00")


def sigalgs_ext(algs: list[int]) -> bytes:
    body = b"".join(_u16(a) for a in algs)
    return ext(13, _u16(len(body)) + body)


def versions_ext(versions: list[int]) -> bytes:
    body = b"".join(_u16(v) for v in versions)
    return ext(43, bytes([len(body)]) + body)


def server_versions_ext(version: int) -> bytes:
    return ext(43, _u16(version))


def handshake(hs_type: int, body: bytes) -> bytes:
    return bytes([hs_type]) + _u24(len(body)) + body


def client_hello_message(
    ciphers: list[int],
    extensions: list[bytes],
    version: int = 0x0303,
    session_id: bytes = b"",
) -> bytes:
    cipher_bytes = b"".join(_u16(c) for c in ciphers)
    ext_bytes = b"".join(extensions)
    body = (
        _u16(version)
        + b"R" * 32
        + bytes([len(session_id)])
        + session_id
        + _u16(len(cipher_bytes))
        + cipher_bytes
        + b"\x01\x00"
        + _u16(len(ext_bytes))
        + ext_bytes
    )
    return handshake(1, body)


def server_hello_message(cipher: int, extensions: list[bytes], version: int = 0x0303) -> bytes:
    ext_bytes = b"".join(extensions)
    body = _u16(version) + b"S" * 32 + b"\x00" + _u16(cipher) + b"\x00" + _u16(len(ext_bytes)) + ext_bytes
    return handshake(2, body)


def record(content_type: int, payload: bytes, version: int = 0x0303) -> bytes:
    return bytes([content_type]) + _u16(version) + _u16(len(payload)) + payload


def der(tag: int, content: bytes) -> bytes:
    n = len(content)
    if n < 0x80:
        length = bytes([n])
    elif n < 0x100:
        length = b"\x81" + bytes([n])
    else:
        length = b"\x82" + _u16(n)
    return bytes([tag]) + length + content


def der_oid(dotted: str) -> bytes:
    parts = [int(p) for p in dotted.split(".")]
    out = bytearray([parts[0] * 40 + parts[1]])
    for value in parts[2:]:
        chunk = [value & 0x7F]
        value >>= 7
        while value:
            chunk.append(0x80 | (value & 0x7F))
            value >>= 7
        out += bytes(reversed(chunk))
    return der(0x06, bytes(out))


def der_name(cn: str, org: str | None = None) -> bytes:
    rdns = b""
    if org:
        rdns += der(0x31, der(0x30, der_oid("2.5.4.10") + der(0x0C, org.encode())))
    rdns += der(0x31, der(0x30, der_oid("2.5.4.3") + der(0x0C, cn.encode())))
    return der(0x30, rdns)


def make_cert(
    subject_cn: str,
    issuer_cn: str,
    sans: list[str] | None = None,
    not_before: bytes = b"230101000000Z",
    not_after: bytes = b"330101000000Z",
    serial: int = 0x1234,
) -> bytes:
    san_names = b"".join(der(0x82, s.encode()) for s in (sans or []))
    extensions = b""
    if sans:
        extensions = der(
            0xA3,
            der(0x30, der(0x30, der_oid("2.5.29.17") + der(0x04, der(0x30, san_names)))),
        )
    sig_alg = der(0x30, der_oid("1.2.840.113549.1.1.11") + der(0x05, b""))
    spki = der(0x30, der(0x30, der_oid("1.2.840.113549.1.1.1") + der(0x05, b"")) + der(0x03, b"\x00" + b"K" * 40))
    tbs = der(
        0x30,
        der(0xA0, der(0x02, b"\x02"))
        + der(0x02, serial.to_bytes(2, "big"))
        + sig_alg
        + der_name(issuer_cn, "Test CA")
        + der(0x30, der(0x17, not_before) + der(0x17, not_after))
        + der_name(subject_cn)
        + spki
        + extensions,
    )
    return der(0x30, tbs + sig_alg + der(0x03, b"\x00" + b"S" * 32))


def certificate_message(certs: list[bytes]) -> bytes:
    entries = b"".join(_u24(len(c)) + c for c in certs)
    return handshake(11, _u24(len(entries)) + entries)


GREASE = 0x0A0A
CIPHERS = [GREASE, 0x1301, 0x1302, 0xC02B, 0xC02F, 0x009C]


def rich_client_hello(sni: str = "furto.example.org") -> bytes:
    return client_hello_message(
        CIPHERS,
        [
            ext(GREASE, b""),
            sni_ext(sni),
            groups_ext([GREASE, 0x001D, 0x0017]),
            point_formats_ext(),
            alpn_ext(["h2", "http/1.1"]),
            sigalgs_ext([0x0403, 0x0804]),
            versions_ext([GREASE, 0x0304, 0x0303]),
        ],
    )


def tcp_flow(
    client: bytes,
    server: bytes,
    chunk: int = 1400,
    sport: int = 40000,
    dport: int = 443,
    server_chunk: int | None = None,
) -> list[bytes]:
    frames: list[bytes] = []
    seq = 1
    for i in range(0, len(client), chunk):
        part = client[i : i + chunk]
        frames.append(
            eth_frame(0x0800, ipv4_packet(6, tcp_segment(sport, dport, seq, part), src="10.0.0.1", dst="10.0.0.2"))
        )
        seq += len(part)
    seq = 1
    step = server_chunk or chunk
    for i in range(0, len(server), step):
        part = server[i : i + step]
        frames.append(
            eth_frame(0x0800, ipv4_packet(6, tcp_segment(dport, sport, seq, part), src="10.0.0.2", dst="10.0.0.1"))
        )
        seq += len(part)
    return frames


def analyze(frames: list[bytes]) -> tuple[pcap.Capture, list[dict], dict]:
    capture = pcap.read_capture(make_pcap([(1000 + i, 0, f) for i, f in enumerate(frames)]))
    streams = pcap.build_streams(capture)
    return capture, streams, pcap_tls.analyze_tls(capture, streams)


def records_of(capture: pcap.Capture) -> list[dict]:
    return capture.stats["_tls_records"]


def full_session() -> tuple[bytes, bytes]:
    leaf = make_cert("furto.example.org", "Test Issuing CA", sans=["furto.example.org", "*.furto.example.org"])
    root = make_cert("Test Issuing CA", "Test Root")
    client = (
        record(22, rich_client_hello(), 0x0301)
        + record(20, b"\x01")
        + record(22, b"\xaa" * 40)
        + record(23, b"A" * 100)
        + record(23, b"B" * 30)
        + record(21, b"\x01\x00")
    )
    server = (
        record(22, server_hello_message(0xC02F, [ext(0xFF01, b"\x00"), alpn_ext(["h2"])]))
        + record(22, certificate_message([leaf, root]))
        + record(22, handshake(14, b""))
        + record(20, b"\x01")
        + record(22, b"\xbb" * 40)
        + record(23, b"C" * 500)
    )
    return client, server


def test_handshake_split_across_segments_is_reassembled_and_parsed() -> None:
    client, server = full_session()
    capture, _streams, tls = analyze(tcp_flow(client, server, chunk=97))
    hello = next(r for r in records_of(capture) if "ClientHello" in r["hs"])
    assert hello["sni"] == "furto.example.org"
    assert hello["alpn"] == ["h2", "http/1.1"]
    assert hello["pkt"] == 0
    assert tls["streams"][0]["sni"] == "furto.example.org"
    assert hello["src"] == "10.0.0.1" and hello["dst"] == "10.0.0.2"
    assert hello["dir"] == "c2s"


def test_client_hello_detail_lists_ciphers_extensions_and_fingerprints() -> None:
    client, server = full_session()
    capture, _streams, _tls = analyze(tcp_flow(client, server))
    hello = next(r for r in records_of(capture) if "ClientHello" in r["hs"])
    message = hello["detail"]["handshakes"][0]
    assert message["offered_ciphers"][0]["id"] == GREASE
    names = [c["name"] for c in message["offered_ciphers"]]
    assert "TLS_AES_128_GCM_SHA256" in names and "ECDHE-RSA-AES128-GCM-SHA256" in names
    assert message["supported_versions"] == ["TLS 1.3", "TLS 1.2"]
    ja3_string = "771,4865-4866-49195-49199-156,0-10-11-16-13-43,29-23,0"
    assert message["ja3"] == ja3_string
    assert message["ja3_hash"] == hashlib.md5(ja3_string.encode(), usedforsecurity=False).hexdigest()
    ja4 = message["ja4"]
    assert ja4.startswith("t13d0506h2_")
    cipher_hash = hashlib.sha256(b"009c,1301,1302,c02b,c02f").hexdigest()[:12]
    ext_hash = hashlib.sha256(b"000a,000b,000d,002b_0403,0804").hexdigest()[:12]
    assert ja4 == f"t13d0506h2_{cipher_hash}_{ext_hash}"


def test_server_hello_selected_cipher_alpn_and_tls13_version() -> None:
    client, server = full_session()
    capture, _streams, tls = analyze(tcp_flow(client, server))
    hello = next(r for r in records_of(capture) if "ServerHello" in r["hs"])
    message = hello["detail"]["handshakes"][0]
    assert message["cipher"]["name"] == "ECDHE-RSA-AES128-GCM-SHA256"
    assert message["alpn"] == ["h2"]
    assert message["ja3s_hash"]
    assert tls["streams"][0]["cipher"] == "ECDHE-RSA-AES128-GCM-SHA256"
    assert tls["streams"][0]["version"] == "TLS 1.2"
    capture13, _s, tls13 = analyze(
        tcp_flow(
            record(22, rich_client_hello()),
            record(22, server_hello_message(0x1301, [server_versions_ext(0x0304)])),
        )
    )
    assert tls13["streams"][0]["version"] == "TLS 1.3"
    assert tls13["streams"][0]["cipher"] == "TLS_AES_128_GCM_SHA256"
    assert capture13 is not None


def test_certificate_message_yields_parsed_certificates() -> None:
    client, server = full_session()
    capture, _streams, tls = analyze(tcp_flow(client, server, chunk=300))
    row = next(r for r in records_of(capture) if "Certificate" in r["hs"])
    certs = row["detail"]["handshakes"][0]["certificates"]
    assert len(certs) == 2
    leaf = certs[0]
    assert leaf["subject"] == "CN=furto.example.org"
    assert leaf["issuer"] == "O=Test CA, CN=Test Issuing CA"
    assert leaf["not_before"] == "2023-01-01T00:00:00Z"
    assert leaf["not_after"] == "2033-01-01T00:00:00Z"
    assert leaf["sans"] == ["furto.example.org", "*.furto.example.org"]
    assert leaf["serial"] == "1234"
    assert len(leaf["sha256"]) == 64
    assert tls["streams"][0]["certs"][0] == "CN=furto.example.org"
    assert len(capture.stats["_tls_certs"]) == 2


def test_encrypted_handshake_and_app_data_are_counted_never_parsed() -> None:
    client, server = full_session()
    capture, _streams, tls = analyze(tcp_flow(client, server))
    rows = records_of(capture)
    encrypted = [r for r in rows if r["rtype"] == "handshake" and r["encrypted"]]
    assert len(encrypted) == 2
    assert all(r["hs"] == ["Encrypted Handshake"] for r in encrypted)
    summary = tls["streams"][0]
    assert summary["appdata_records"] == 3
    assert summary["appdata_bytes"] == 630
    app = [r for r in rows if r["rtype"] == "application_data"]
    assert sorted(r["length"] for r in app) == [30, 100, 500]
    ccs = [r for r in rows if r["rtype"] == "change_cipher_spec"]
    assert len(ccs) == 2


def test_plaintext_alert_is_decoded_and_encrypted_alert_is_not() -> None:
    capture, _s, tls = analyze(
        tcp_flow(
            record(22, rich_client_hello()), record(21, b"\x02\x28") + record(20, b"\x01") + record(21, b"\x11" * 26)
        )
    )
    alerts = [r for r in records_of(capture) if r["rtype"] == "alert"]
    assert alerts[0]["detail"]["alert"] == {"level": "fatal", "description": "handshake_failure"}
    assert alerts[1]["encrypted"] is True and "alert" not in alerts[1]["detail"]
    assert tls["streams"][0]["alerts"] == ["fatal handshake_failure"]


def test_handshake_message_spanning_two_records() -> None:
    message = rich_client_hello()
    cut = 60
    stream = record(22, message[:cut]) + record(22, message[cut:])
    capture, _s, _t = analyze(tcp_flow(stream, b""))
    rows = [r for r in records_of(capture) if r["rtype"] == "handshake"]
    assert rows[0]["hs"] == []
    assert rows[0]["detail"]["fragment"] is True
    assert rows[1]["hs"] == ["ClientHello"] and rows[1]["sni"] == "furto.example.org"


def test_every_truncation_of_a_session_never_raises() -> None:
    client, server = full_session()
    for cut in range(0, len(client), 7):
        analyze(tcp_flow(client[:cut], server[: cut // 2]))
    capture, _s, _t = analyze(tcp_flow(client[:-20], server))
    assert any(r.get("truncated") for r in records_of(capture))


def test_truncated_record_is_flagged_with_available_bytes() -> None:
    stream = record(22, rich_client_hello())[:-30]
    capture, _s, tls = analyze(tcp_flow(stream, b""))
    row = records_of(capture)[0]
    assert row["truncated"] is True
    assert tls["streams"][0]["truncated"] is True


def test_desync_inside_a_stream_stops_the_walk_with_a_note() -> None:
    stream = record(22, rich_client_hello()) + b"\x99\x99\x99\x99\x99\x99" + record(23, b"x" * 10)
    capture, _s, tls = analyze(tcp_flow(stream, b""))
    rows = records_of(capture)
    assert len(rows) == 1
    assert "desync" in tls["streams"][0]["note"]


def test_non_tls_flows_are_not_walked() -> None:
    http = tcp_flow(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", b"HTTP/1.1 200 OK\r\n\r\n", dport=80)
    capture, _s, tls = analyze(http)
    assert records_of(capture) == [] and tls["streams"] == []
    udp = eth_frame(
        0x0800, ipv4_packet(17, struct.pack(">HHHH", 40000, 443, 8 + len(rich_client_hello()), 0) + rich_client_hello())
    )
    capture, _s, tls = analyze([udp])
    assert records_of(capture) == [] and tls["streams"] == []


def test_random_ciphertext_on_443_does_not_become_records() -> None:
    capture, _s, tls = analyze(tcp_flow(bytes(range(256)) * 4, bytes(range(255, -1, -1)) * 4))
    assert records_of(capture) == [] and tls["streams"] == []


def test_record_cap_marks_the_summary(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_tls, "MAX_TLS_RECORDS", 3)
    stream = record(22, rich_client_hello()) + record(23, b"a") * 10
    capture, _s, tls = analyze(tcp_flow(stream, b""))
    assert len(records_of(capture)) == 3
    assert tls["capped"] is True


def test_parse_x509_rejects_garbage_and_truncations() -> None:
    cert = make_cert("a.example", "b.example")
    assert pcap_tls.parse_x509(cert)["subject"] == "CN=a.example"
    for cut in range(len(cert)):
        pcap_tls.parse_x509(cert[:cut])
    assert pcap_tls.parse_x509(b"\x30\x82\xff\xff" + b"\x00" * 10) is None
    assert pcap_tls.parse_x509(b"") is None
    assert pcap_tls.parse_x509(bytes(range(200))) is None


def test_ja3_ignores_grease_everywhere() -> None:
    plain = client_hello_message([0x1301], [sni_ext("a.example"), groups_ext([0x001D])])
    greased = client_hello_message(
        [GREASE, 0x1301], [ext(GREASE, b""), sni_ext("a.example"), groups_ext([GREASE, 0x001D])]
    )
    a = analyze(tcp_flow(record(22, plain), b""))[0]
    b = analyze(tcp_flow(record(22, greased), b""))[0]
    ja3_a = records_of(a)[0]["detail"]["handshakes"][0]["ja3_hash"]
    ja3_b = records_of(b)[0]["detail"]["handshakes"][0]["ja3_hash"]
    assert ja3_a == ja3_b


def test_bare_client_hello_from_the_existing_fixture_parses() -> None:
    capture, _s, tls = analyze(tcp_flow(_bare_client_hello("challs.example.com"), b""))
    assert tls["streams"][0]["sni"] == "challs.example.com"
    assert records_of(capture)[0]["hs"] == ["ClientHello"]


def _capture_with_session() -> tuple[bytes, bytes]:
    client, server = full_session()
    frames = tcp_flow(client, server)
    frames += tcp_flow(record(22, rich_client_hello("other.example")), b"", sport=40001)
    return make_pcap([(1000 + i, 0, f) for i, f in enumerate(frames)]), client


@pytest.fixture
def app_client() -> TestClient:
    return TestClient(server.app)


def _upload(client: TestClient, data: bytes) -> dict:
    resp = client.post("/api/pcap/analyze", files={"file": ("x.pcap", data, "application/octet-stream")})
    assert resp.status_code == 200, resp.text
    return resp.json()


def test_analyze_response_carries_tls_stream_summaries(app_client: TestClient) -> None:
    raw, _client = _capture_with_session()
    body = _upload(app_client, raw)
    tls = body["tls"]
    assert [s["sni"] for s in tls["streams"]] == ["furto.example.org", "other.example"]
    assert tls["records"] > 5
    first = tls["streams"][0]
    for key in ("stream", "ja3_hash", "ja4", "cipher", "version", "alpn", "certs", "handshakes", "appdata_bytes"):
        assert key in first
    assert "detail" not in first


def test_tls_route_filters_pages_and_hides_app_data(app_client: TestClient) -> None:
    raw, _client = _capture_with_session()
    body = _upload(app_client, raw)
    cid = body["capture_id"]
    everything = app_client.get(f"/api/pcap/tls/{cid}").json()
    assert everything["total"] == len(everything["rows"]) > 0
    assert all("detail" not in row for row in everything["rows"])
    only = app_client.get(f"/api/pcap/tls/{cid}", params={"stream": 0, "rtype": "application_data"}).json()
    assert only["total"] == 3
    hidden = app_client.get(f"/api/pcap/tls/{cid}", params={"hide_appdata": "true"}).json()
    assert all(r["rtype"] != "application_data" for r in hidden["rows"])
    by_hs = app_client.get(f"/api/pcap/tls/{cid}", params={"hs": "Certificate"}).json()
    assert [r["hs"] for r in by_hs["rows"]] == [["Certificate"]]
    by_text = app_client.get(f"/api/pcap/tls/{cid}", params={"text": "OTHER.example"}).json()
    assert by_text["total"] == 1
    page = app_client.get(f"/api/pcap/tls/{cid}", params={"limit": 2, "offset": 1}).json()
    assert len(page["rows"]) == 2 and page["offset"] == 1 and page["total"] == everything["total"]
    huge = app_client.get(f"/api/pcap/tls/{cid}", params={"limit": 10**9}).json()
    assert huge["limit"] <= 1000


def test_tls_detail_route_and_error_mapping(app_client: TestClient) -> None:
    raw, _client = _capture_with_session()
    body = _upload(app_client, raw)
    cid = body["capture_id"]
    rows = app_client.get(f"/api/pcap/tls/{cid}").json()["rows"]
    detail = app_client.get(f"/api/pcap/tls/{cid}/{rows[0]['id']}")
    assert detail.status_code == 200 and detail.json()["detail"]["handshakes"]
    assert app_client.get(f"/api/pcap/tls/{cid}/999999").status_code == 404
    assert app_client.get(f"/api/pcap/tls/{cid}/-1").status_code == 404
    assert app_client.get("/api/pcap/tls/" + "0" * 32).status_code == 404
    assert app_client.get("/api/pcap/tls/" + "0" * 32 + "/0").status_code == 404


def test_hostile_certificate_text_is_returned_as_data_only() -> None:
    cert = make_cert("<script>alert(1)</script>", "x", sans=["<img src=x onerror=1>"])
    parsed = pcap_tls.parse_x509(cert)
    assert parsed["subject"] == "CN=<script>alert(1)</script>"
    assert parsed["sans"] == ["<img src=x onerror=1>"]


def test_reader_take_and_sub_raise_when_short() -> None:
    with pytest.raises(pcap_tls._Short):
        pcap_tls._Reader(b"ab").take(5)
    with pytest.raises(pcap_tls._Short):
        pcap_tls._Reader(b"a").sub(5)


def test_malformed_extensions_block_is_flagged_without_extensions() -> None:
    out: dict = {}
    pcap_tls._parse_extensions(pcap_tls._Reader(b"\xff\xff"), out, True)
    assert out["malformed"] is True
    assert "extensions" not in out


def test_truncated_client_and_server_hellos_report_malformed() -> None:
    assert pcap_tls._parse_client_hello(b"\x03\x03" + b"\x01" * 10)["malformed"] is True
    assert pcap_tls._parse_server_hello(b"\x03\x03" + b"S" * 10)["malformed"] is True


def test_client_hello_with_overrunning_sni_entry_is_malformed() -> None:
    body = client_hello_message([0x1301], [ext(0, _u16(0x0E) + b"\x00\x00" + b"\xff\xff" + b"abc")])
    assert pcap_tls._parse_client_hello(body[4:])["malformed"] is True
    share = server_hello_message(0x1302, [ext(51, _u16(0x0017))])
    assert pcap_tls._parse_server_hello(share[4:])["key_share_group"] == 0x0017


def test_der_helpers_reject_truncations_and_decode_all_string_forms() -> None:
    with pytest.raises(ValueError):
        pcap_tls._der_oid(b"", 0, 0)
    with pytest.raises(ValueError):
        pcap_tls._der_name(b"\x02\x00", 0, 2)
    with pytest.raises(ValueError):
        pcap_tls._der_name(b"\x31\x02\x02\x00", 0, 4)
    with pytest.raises(ValueError):
        pcap_tls._der_name(b"\x31\x04\x30\x02\x02\x00", 0, 6)
    with pytest.raises(ValueError):
        pcap_tls._der_sans(b"\x02\x00", 0, 2)
    assert pcap_tls._der_string(0x1E, "hi".encode("utf-16-be")) == "hi"
    assert pcap_tls._der_string(0x13, b"ok") == "ok"
    assert pcap_tls._der_string(0x05, b"\x01") == "01"
    assert pcap_tls._der_time(0x18, b"garbage") == "garbage"


def test_der_sans_decodes_ipv4_and_ipv6_entries() -> None:
    names = der(0x30, der(0x87, b"\xc0\xa8\x01\x01") + der(0x87, bytes(range(16))))
    assert pcap_tls._der_sans(names, 0, len(names)) == [
        "192.168.1.1",
        "0001:0203:0405:0607:0809:0a0b:0c0d:0e0f",
    ]


@pytest.mark.parametrize(
    "tbs",
    [
        b"",
        der(0xA0, der(0x02, b"\x05")),
        der(0xA0, der(0x02, b"\x02")) + der(0x05, b""),
        der(0xA0, der(0x02, b"\x02")) + der(0x02, b"\x01\x23") + der(0x02, b""),
        der(0xA0, der(0x02, b"\x02"))
        + der(0x02, b"\x01\x23")
        + der(0x30, der_oid("1.2.840.113549.1.1.11") + der(0x05, b""))
        + der(0x02, b""),
        der(0xA0, der(0x02, b"\x02"))
        + der(0x02, b"\x01\x23")
        + der(0x30, der_oid("1.2.840.113549.1.1.11") + der(0x05, b""))
        + der_name("ca")
        + der(0x02, b""),
        der(0xA0, der(0x02, b"\x02"))
        + der(0x02, b"\x01\x23")
        + der(0x30, der_oid("1.2.840.113549.1.1.11") + der(0x05, b""))
        + der_name("ca")
        + der(0x30, der(0x17, b"230101000000Z") + der(0x17, b"330101000000Z"))
        + der(0x02, b""),
        der(0xA0, der(0x02, b"\x02"))
        + der(0x02, b"\x01\x23")
        + der(0x30, der_oid("1.2.840.113549.1.1.11") + der(0x05, b""))
        + der_name("ca")
        + der(0x30, der(0x17, b"230101000000Z") + der(0x17, b"330101000000Z"))
        + der_name("cn")
        + der(0x02, b""),
    ],
)
def test_parse_x509_malformed_tbs_fields_return_none(tbs: bytes) -> None:
    assert pcap_tls.parse_x509(der(0x30, der(0x30, tbs))) is None


def test_parse_x509_rejects_a_non_sequence_tbs_certificate() -> None:
    assert pcap_tls.parse_x509(der(0x30, der(0x02, b"\x01"))) is None


def test_der_extensions_reads_sans_and_basic_constraints() -> None:
    exts = der(
        0x30,
        der(0x30, der_oid("2.5.29.17") + der(0x04, der(0x30, der(0x82, b"a.example"))))
        + der(0x30, der_oid("2.5.29.19") + der(0x01, b"\xff") + der(0x04, der(0x30, der(0x01, b"\xff"))))
        + der(0x30, der_oid("2.5.29.15") + der(0x02, b"\x05")),
    )
    sans, ca = pcap_tls._der_extensions(exts, 0, len(exts))
    assert sans == ["a.example"] and ca is True
    plain = der(0x30, der(0x30, der_oid("2.5.29.19") + der(0x04, der(0x30, b""))))
    assert pcap_tls._der_extensions(plain, 0, len(plain)) == ([], False)
    with pytest.raises(ValueError):
        pcap_tls._der_extensions(der(0x30, der(0x02, b"")), 0, 6)
    with pytest.raises(ValueError):
        pcap_tls._der_extensions(der(0x30, der(0x30, der(0x02, b""))), 0, 10)
    with pytest.raises(ValueError):
        pcap_tls._der_extensions(b"\x02\x00", 0, 2)


def test_parse_certificate_tls13_format_and_failures() -> None:
    leaf = make_cert("srv.example", "ca")
    listing = _u24(len(leaf)) + leaf + _u16(2) + b"\x00\x00"
    body = b"\x00" + _u24(len(listing)) + listing
    out = pcap_tls._parse_certificate(body, {"certs": []})
    assert out["tls13_format"] is True
    assert out["certificates"][0]["subject"] == "CN=srv.example"
    assert pcap_tls._parse_certificate(b"\xff\x00\x00", {"certs": []})["malformed"] is True
    junk = _u24(4) + b"junk"
    out = pcap_tls._parse_certificate(_u24(len(junk)) + junk, {"certs": []})
    assert out["certificates"][0]["unparsed"] is True
    overrun = _u24(1000) + b"xy"
    assert pcap_tls._parse_certificate(_u24(len(overrun)) + overrun, {"certs": []})["malformed"] is True


def test_handshake_message_extras_and_info_labels() -> None:
    ctx: dict = {"certs": []}
    ske = pcap_tls._parse_handshake_message(12, b"\x03" + _u16(0x0017) + b"\xaa" * 8, ctx)
    assert ske["curve"] == "secp256r1"
    assert pcap_tls._message_info(ske) == "ServerKeyExchange secp256r1"
    ticket = pcap_tls._parse_handshake_message(4, b"\x00\x00\x07\xb0", ctx)
    assert ticket["lifetime_hint"] == 1968


def test_locate_layout_edge_cases() -> None:
    assert pcap_tls._locate([], [], 0) == (None, None)
    assert pcap_tls._locate([(10, 1, 3, 2.0)], [10], 0) == (3, 2.0)


def test_empty_handshake_record_heartbeat_and_unknown_handshake_rows() -> None:
    client = (
        record(22, rich_client_hello(), 0x0301)
        + record(22, b"")
        + record(24, b"\x01" + b"\x00" * 17)
        + record(22, b"\x63\x00\x00\x04abcd")
        + record(22, b"\x02\x00\x00\x04abcd")
    )
    capture, _streams, _tls = analyze(tcp_flow(client, record(23, b"C" * 10)))
    rows = records_of(capture)
    heartbeat = next(r for r in rows if r["rtype"] == "heartbeat")
    assert heartbeat["info"] == "Heartbeat 18 B" and heartbeat["encrypted"] is False
    empty = next(r for r in rows if r["info"] == "Handshake")
    assert empty["detail"]["handshakes"] == []
    unknown = next(r for r in rows if r["hs"] == ["Unrecognised Handshake"])
    assert unknown["encrypted"] is False
    assert "Encrypted Handshake 8 B" in [r["info"] for r in rows]


def test_analyze_stops_when_the_stream_material_is_shorter() -> None:
    client, server = full_session()
    capture, streams, _tls = analyze(tcp_flow(client, server))
    capture.stats["_stream_material"].clear()
    result = pcap_tls.analyze_tls(capture, streams)
    assert result["streams"] == [] and result["records"] == 0


def test_analyze_skips_streams_without_record_like_directions(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap, "_tls_record_like", lambda data: False)
    client, server = full_session()
    capture, _streams, tls = analyze(tcp_flow(client, server))
    assert tls["records"] == 0
    assert records_of(capture) == []


def test_server_only_tls_stream_falls_back_to_the_server_side() -> None:
    client = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"
    server = record(22, server_hello_message(0xC02F, [alpn_ext(["h2"])])) + record(23, b"C" * 20)
    capture, _streams, tls = analyze(tcp_flow(client, server))
    rows = records_of(capture)
    assert rows and all(r["dir"] == "s2c" for r in rows)
    assert tls["streams"][0]["cipher"] == "ECDHE-RSA-AES128-GCM-SHA256"


def test_record_budget_of_zero_marks_the_summary_capped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_tls, "MAX_TLS_RECORDS", 0)
    client, server = full_session()
    _capture, _streams, tls = analyze(tcp_flow(client, server))
    assert tls["records"] == 0 and tls["capped"] is True
    assert tls["streams"] == []
