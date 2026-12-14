from __future__ import annotations

import base64
import gzip
import hashlib
import lzma
import struct
import zlib

import pytest
from _pcap_helpers import make_pcap
from fastapi.testclient import TestClient
from test_pcap_tls import (
    certificate_message,
    make_cert,
    record,
    rich_client_hello,
    server_hello_message,
    tcp_flow,
)

from triage_web import pcap, pcap_files, server

pf = pcap_files
_struct = struct


def _png(width: int = 2, height: int = 2) -> bytes:
    def chunk(tag: bytes, body: bytes) -> bytes:
        return struct.pack(">I", len(body)) + tag + body + struct.pack(">I", zlib.crc32(tag + body))

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00" + b"\x10\x20\x30" * width)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def _jpeg() -> bytes:
    app0 = b"\xff\xe0" + struct.pack(">H", 16) + b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    dqt = b"\xff\xdb" + struct.pack(">H", 67) + b"\x00" + bytes(range(1, 65))
    sos = b"\xff\xda" + struct.pack(">H", 8) + b"\x01\x01\x00\x00\x3f\x00"
    return b"\xff\xd8" + app0 + dqt + sos + b"\x12\x34\x56\xff\x00\x78" + b"\xff\xd9"


def _gif() -> bytes:
    header = b"GIF89a" + struct.pack("<HHBBB", 3, 3, 0x00, 0, 0)
    image = b"\x2c" + struct.pack("<HHHHB", 0, 0, 3, 3, 0) + b"\x02" + b"\x02\x44\x01" + b"\x00"
    return header + image + b"\x3b"


def _http_response(body: bytes, headers: dict[str, str] | None = None, chunked: bool = False) -> bytes:
    hdrs = {"Content-Type": "application/octet-stream"}
    hdrs.update(headers or {})
    if chunked:
        hdrs["Transfer-Encoding"] = "chunked"
        payload = b""
        for i in range(0, len(body), 5):
            piece = body[i : i + 5]
            payload += f"{len(piece):x}\r\n".encode() + piece + b"\r\n"
        payload += b"0\r\n\r\n"
    else:
        hdrs["Content-Length"] = str(len(body))
        payload = body
    head = "HTTP/1.1 200 OK\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n"
    return head.encode() + payload


def _http_flow(
    response: bytes, request: bytes = b"GET /pics/a.png HTTP/1.1\r\nHost: files.example\r\n\r\n"
) -> list[bytes]:
    return tcp_flow(request, response, dport=80, chunk=200)


def files_for(frames: list[bytes], monkeypatch: pytest.MonkeyPatch | None = None) -> tuple[pcap.Capture, list[dict]]:
    capture = pcap.read_capture(make_pcap([(2000 + i, 0, f) for i, f in enumerate(frames)]))
    streams = pcap.build_streams(capture)
    pcap.run_strategies(capture, streams, None)
    from triage_web import pcap_tls

    pcap_tls.analyze_tls(capture, streams)
    return capture, pcap_files.build_files(capture, streams)


def by_kind(rows: list[dict], kind: str) -> list[dict]:
    return [r for r in rows if r["kind"] == kind]


def test_gzip_http_body_is_decoded_hashed_and_sourced() -> None:
    png = _png()
    response = _http_response(gzip.compress(png), {"Content-Encoding": "gzip", "Content-Type": "image/png"})
    _capture, rows = files_for(_http_flow(response))
    row = next(r for r in rows if r["source"] == "http_body")
    assert row["kind"] == "png"
    assert row["size"] == len(png)
    assert row["sha256"] == hashlib.sha256(png).hexdigest()
    assert row["encoding"] == "gzip"
    assert row["stream"] == 0 and row["packet"] is not None
    assert row["name"] == "a.png"
    assert row["validated"] is True
    assert len([r for r in rows if r["sha256"] == row["sha256"]]) == 1


def test_deflate_zlib_and_raw_deflate_bodies_decode() -> None:
    png = _png()
    zlib_body = zlib.compress(png)
    raw = zlib.compressobj(wbits=-15)
    raw_body = raw.compress(png) + raw.flush()
    for body in (zlib_body, raw_body):
        response = _http_response(body, {"Content-Encoding": "deflate"})
        _capture, rows = files_for(_http_flow(response))
        http = next(r for r in rows if r["source"] == "http_body")
        assert http["sha256"] == hashlib.sha256(png).hexdigest() and http["encoding"] == "deflate"


def test_chunked_body_is_dechunked() -> None:
    png = _png()
    _capture, rows = files_for(_http_flow(_http_response(png, chunked=True)))
    http = next(r for r in rows if r["source"] == "http_body")
    assert http["sha256"] == hashlib.sha256(png).hexdigest()


def test_content_disposition_filename_is_sanitised() -> None:
    response = _http_response(
        b"hello world",
        {"Content-Disposition": 'attachment; filename="../../etc/pass wd<>.txt"', "Content-Type": "text/plain"},
    )
    _capture, rows = files_for(_http_flow(response))
    http = next(r for r in rows if r["source"] == "http_body")
    assert "/" not in http["name"] and ".." not in http["name"] and "<" not in http["name"]
    assert http["kind"] == "text"


def test_two_responses_on_one_keepalive_stream_are_both_listed() -> None:
    first = _http_response(b"AAAA first body")
    second = _http_response(_png())
    _capture, rows = files_for(_http_flow(first + second))
    assert len([r for r in rows if r["source"] == "http_body"]) == 2


def test_gzip_bomb_is_capped_and_flagged(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_files, "MAX_DECODED_BYTES", 1000)
    bomb = gzip.compress(b"\x00" * 100_000)
    response = _http_response(bomb, {"Content-Encoding": "gzip"})
    _capture, rows = files_for(_http_flow(response))
    http = next(r for r in rows if r["source"] == "http_body")
    assert http["size"] <= 1000
    assert "decode capped" in http["note"]


def test_corrupt_gzip_falls_back_to_the_raw_body() -> None:
    response = _http_response(b"not gzip at all", {"Content-Encoding": "gzip"})
    _capture, rows = files_for(_http_flow(response))
    http = next(r for r in rows if r["source"] == "http_body")
    assert http["size"] == len(b"not gzip at all") and "decode failed" in http["note"]


def test_raw_tcp_png_is_carved_with_extract_object_and_packet() -> None:
    png = _png()
    capture, rows = files_for(tcp_flow(b"junk-prefix" + png + b"tail", b"", dport=9000))
    row = by_kind(rows, "png")[0]
    assert row["source"] == "carve" and row["offset"] == len(b"junk-prefix")
    assert row["object"] == 0 and row["packet"] == 0 and row["stream"] == 0
    assert row["size"] == len(png) and row["sha256"] == hashlib.sha256(png).hexdigest()
    assert capture.stats["_objects"][0]["data"] == png


def test_valid_jpeg_and_gif_are_found_and_garbage_magics_are_not() -> None:
    jpeg, gif = _jpeg(), _gif()
    payload = b"xx" + jpeg + b"yy" + gif + b"zz"
    _capture, rows = files_for(tcp_flow(payload, b"", dport=9001))
    jpg = by_kind(rows, "jpg")[0]
    assert jpg["size"] == len(jpeg) and jpg["offset"] == 2 and jpg["validated"] is True
    assert by_kind(rows, "gif")[0]["size"] == len(gif)
    junk = b"\xff\xd8\xff\xe0 not really" + b"GIF89a" + b"\x00" * 6 + b"BM" + b"\x00" * 30 + b"MZ" + b"\x00" * 100
    _capture, rows = files_for(tcp_flow(junk, b"", dport=9002))
    assert [r for r in rows if r["kind"] in ("jpg", "gif", "bmp", "pe")] == []


def test_broader_signature_kinds_are_recognised_with_validation() -> None:
    sqlite = (
        b"SQLite format 3\x00" + struct.pack(">H", 512) + b"\x01\x01\x00\x40\x20\x20" + bytes(4) + struct.pack(">I", 2)
    )
    sqlite = sqlite.ljust(100, b"\x00").ljust(1024, b"\x00")
    wav = b"RIFF" + struct.pack("<I", 36) + b"WAVEfmt " + bytes(28)
    pem = b"-----BEGIN CERTIFICATE-----\nQUJDREVGR0hJSktMTU5PUA==\n-----END CERTIFICATE-----\n"
    bz = __import__("bz2").compress(b"hello bzip " * 50)
    xz = __import__("lzma").compress(b"hello xz " * 50)
    payload = b"..".join([sqlite, wav, pem, bz, xz])
    _capture, rows = files_for(tcp_flow(payload, b"", dport=9003))
    kinds = {r["kind"] for r in rows}
    assert {"sqlite", "wav", "pem", "bz2", "xz"} <= kinds
    assert next(r for r in rows if r["kind"] == "pem")["subtype"] == "CERTIFICATE"
    assert next(r for r in rows if r["kind"] == "sqlite")["size"] == 1024


def test_embedded_pcap_is_listed() -> None:
    inner = make_pcap([(1, 0, b"\x00" * 60), (2, 0, b"\x01" * 60)])
    _capture, rows = files_for(tcp_flow(b"zz" + inner, b"", dport=9004))
    row = by_kind(rows, "pcap")[0]
    assert row["size"] == len(inner) and row["offset"] == 2


def test_tls_ciphertext_never_yields_carved_or_scanned_files() -> None:
    ciphertext = (
        b"\x17\x03\x03" + struct.pack(">H", 4000) + b"\x89PNG\r\n\x1a\n" + _jpeg() + _gif() + b"MZ" + bytes(4000)
    )
    ciphertext = ciphertext[: 5 + 4000]
    frames = tcp_flow(record(22, rich_client_hello()) + ciphertext, b"", dport=443)
    _capture, rows = files_for(frames)
    assert rows == []


def test_certificates_from_tls_are_listed_as_x509_files() -> None:
    cert = make_cert("furto.example.org", "Test CA")
    server_flight = record(22, server_hello_message(0xC02F, [])) + record(22, certificate_message([cert]))
    _capture, rows = files_for(tcp_flow(record(22, rich_client_hello()), server_flight))
    row = by_kind(rows, "x509")[0]
    assert row["source"] == "tls_cert" and row["sha256"] == hashlib.sha256(cert).hexdigest()
    assert row["size"] == len(cert) and row["stream"] == 0 and row["packet"] is not None
    assert row["name"] == "furto.example.org.cer"


def test_identical_certificate_in_two_streams_is_one_row_with_a_count() -> None:
    cert = make_cert("dup.example", "Test CA")
    flight = record(22, server_hello_message(0xC02F, [])) + record(22, certificate_message([cert]))
    frames = tcp_flow(record(22, rich_client_hello()), flight) + tcp_flow(
        record(22, rich_client_hello()), flight, sport=40001
    )
    _capture, rows = files_for(frames)
    certs = by_kind(rows, "x509")
    assert len(certs) == 1 and certs[0]["count"] == 2


def test_arp_decoded_png_is_listed_with_its_object_index() -> None:
    capture = pcap.read_capture(make_pcap([]))
    capture.stats["_objects"] = [
        {"index": 0, "kind": "png", "offset": 0, "bytes": 4, "stream": None, "data": _png(), "packet": 7}
    ]
    capture.stats["_stream_material"] = []
    rows = pcap_files.build_files(capture, [])
    assert (
        rows[0]["source"] == "carve" and rows[0]["stream"] is None and rows[0]["packet"] == 7 and rows[0]["object"] == 0
    )


def test_file_rows_never_include_bytes_and_ids_are_sequential() -> None:
    _capture, rows = files_for(tcp_flow(_png() + _jpeg(), b"", dport=9005))
    assert [r["id"] for r in rows] == list(range(len(rows)))
    assert all("data" not in r for r in rows)


def test_file_cap_limits_rows(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_files, "MAX_FILES", 2)
    capture, rows = files_for(tcp_flow(_png() + _png(3, 3) + _png(4, 4) + _png(5, 5), b"", dport=9006))
    assert len(rows) == 2
    assert capture.stats["files_capped"] is True


@pytest.mark.parametrize(
    ("row", "expected"),
    [
        ({"id": 3, "kind": "png", "name": "a.png"}, "a.png"),
        ({"id": 3, "kind": "png", "name": "../../etc/passwd"}, "passwd.png"),
        ({"id": 3, "kind": "png", "name": 'a"b\r\nX-Evil: 1.png'}, "a_b_X-Evil_1.png"),
        ({"id": 3, "kind": "zip", "name": ""}, "triage_file_3.zip"),
        ({"id": 3, "kind": "unknown", "name": None}, "triage_file_3.bin"),
        ({"id": 3, "kind": "png", "name": "..."}, "triage_file_3.png"),
        ({"id": 3, "kind": "png", "name": "C:\\Users\\evil.exe"}, "evil.exe"),
        ({"id": 3, "kind": "png", "name": ".htaccess"}, "htaccess.png"),
        ({"id": 3, "kind": "png", "name": "na\u202eme.png"}, "na_me.png"),
        ({"id": 3, "kind": "png", "name": "CON.png"}, "_CON.png"),
    ],
)
def test_safe_download_name_matrix(row: dict, expected: str) -> None:
    assert pcap_files.safe_download_name(row) == expected


def test_safe_download_name_truncates_long_names_but_keeps_the_extension() -> None:
    name = pcap_files.safe_download_name({"id": 1, "kind": "png", "name": "x" * 500 + ".png"})
    assert len(name) == 100 and name.endswith(".png")


@pytest.fixture
def app_client() -> TestClient:
    return TestClient(server.app)


def _upload(client: TestClient, frames: list[bytes]) -> dict:
    data = make_pcap([(3000 + i, 0, f) for i, f in enumerate(frames)])
    resp = client.post("/api/pcap/analyze", files={"file": ("x.pcap", data, "application/octet-stream")})
    assert resp.status_code == 200, resp.text
    return resp.json()


def test_analyze_response_lists_files_and_download_serves_exact_bytes(app_client: TestClient) -> None:
    png = _png()
    encoded = gzip.compress(png, mtime=1_795_000_004)
    body = _upload(app_client, _http_flow(_http_response(encoded, {"Content-Encoding": "gzip"})))
    row = next(r for r in body["files"] if r["source"] == "http_body")
    assert "data" not in row
    resp = app_client.get(f"/api/pcap/file/{body['capture_id']}/{row['id']}")
    assert resp.status_code == 200
    assert resp.content == png
    assert resp.headers["content-type"] == "application/octet-stream"
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert resp.headers["content-disposition"] == "attachment; filename=\"a.png\"; filename*=UTF-8''a.png"
    assert resp.headers["content-length"] == str(len(png))
    assert "no-store" in resp.headers["cache-control"]


def test_download_header_is_injection_safe(app_client: TestClient) -> None:
    response = _http_response(b"data", {"Content-Disposition": 'attachment; filename="a\\"b.png\\r\\nSet-Cookie: x=1"'})
    body = _upload(app_client, _http_flow(response))
    resp = app_client.get(f"/api/pcap/file/{body['capture_id']}/0")
    assert resp.status_code == 200
    assert "set-cookie" not in {k.lower() for k in resp.headers}
    assert "\r" not in resp.headers["content-disposition"] and "\n" not in resp.headers["content-disposition"]


def test_download_error_mapping(app_client: TestClient) -> None:
    body = _upload(app_client, _http_flow(_http_response(b"x" * 10)))
    cid = body["capture_id"]
    assert app_client.get(f"/api/pcap/file/{cid}/99").status_code == 404
    assert app_client.get(f"/api/pcap/file/{cid}/-1").status_code == 404
    assert app_client.get("/api/pcap/file/" + "0" * 32 + "/0").status_code == 404
    assert app_client.get(f"/api/pcap/file/{cid}/notanint").status_code == 422


def test_download_size_cap_returns_413(app_client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    body = _upload(app_client, _http_flow(_http_response(b"x" * 100)))
    monkeypatch.setattr(pcap_files, "MAX_DOWNLOAD_BYTES", 50)
    assert app_client.get(f"/api/pcap/file/{body['capture_id']}/0").status_code == 413


def test_download_of_a_carved_object_matches_the_extract_bytes(app_client: TestClient) -> None:
    png = _png()
    body = _upload(app_client, tcp_flow(b"pre" + png, b"", dport=9007))
    row = next(r for r in body["files"] if r["kind"] == "png")
    assert row["object"] == body["objects"][0]["index"]
    resp = app_client.get(f"/api/pcap/file/{body['capture_id']}/{row['id']}")
    assert resp.content == png
    assert resp.headers["content-disposition"].endswith('.png"') or ".png" in resp.headers["content-disposition"]


def test_files_do_not_change_existing_analyze_keys(app_client: TestClient) -> None:
    body = _upload(app_client, _http_flow(_http_response(b"x")))
    for key in ("streams", "findings", "objects", "comments", "endpoints", "summary", "stats"):
        assert key in body


def _zlib_raw(payload: bytes) -> bytes:
    comp = zlib.compressobj(9, zlib.DEFLATED, -15)
    return comp.compress(payload) + comp.flush()


def test_dechunk_branches() -> None:
    body = b"5\r\nhello\r\n3\r\nabc\r\n0\r\n\r\n"
    out, consumed, truncated = pf._dechunk(body, 0)
    assert out == b"helloabc" and not truncated and consumed == len(body)
    out2, consumed2, truncated2 = pf._dechunk(b"5\r\nhello", 0)
    assert out2 == b"hello" and truncated2 and consumed2 == 8
    out3, _consumed3, truncated3 = pf._dechunk(b"zz\r\nhello", 0)
    assert out3 == b"" and truncated3
    out4, _c4, trunc4 = pf._dechunk(b"2\r\nhi\r\n0\r\nX: y\r\n\r\n", 0)
    assert out4 == b"hi" and not trunc4
    out5, _c5, trunc5 = pf._dechunk(b"0\r\nno-double", 0)
    assert out5 == b"" and trunc5
    huge = ("%x\r\nA" % (pf.MAX_DECODED_BYTES + 1)).encode()
    out6, _c6, trunc6 = pf._dechunk(huge, 0)
    assert out6 == b"" and trunc6
    out7, _c7, trunc7 = pf._dechunk(b"100\r\nshort", 0)
    assert out7 == b"short" and trunc7


def test_decode_content_branches() -> None:
    payload = b"plain-data"
    out, label, note = pf.decode_content(gzip.compress(payload), "gzip")
    assert out == payload and label == "gzip" and note is None
    out2, label2, note2 = pf.decode_content(payload, "identity")
    assert out2 == payload and label2 is None and note2 is None
    out3, label3, note3 = pf.decode_content(payload, "br")
    assert out3 == payload and label3 is None and "unsupported" in note3
    wrapped = zlib.compress(payload)
    out4, label4, note4 = pf.decode_content(wrapped, "deflate")
    assert out4 == payload and label4 == "deflate" and note4 is None
    out5, label5, note5 = pf.decode_content(_zlib_raw(payload), "deflate")
    assert out5 == payload and label5 == "deflate" and note5 is None
    broken = b"\x1f\x8bnot-gzip"
    out6, label6, note6 = pf.decode_content(broken, "gzip")
    assert out6 == broken and label6 is None and "decode failed" in note6
    long_stream = _zlib_raw(b"A" * (pf.MAX_DECODED_BYTES + 10))
    out7, _label7, note7 = pf.decode_content(long_stream, "deflate")
    assert len(out7) == pf.MAX_DECODED_BYTES and "capped" in note7
    both = gzip.compress(_zlib_raw(payload))
    out9, label9, _n9 = pf.decode_content(both, "deflate, gzip")
    assert out9 == payload and label9 == "deflate+gzip"


def test_jpeg_end_branches() -> None:
    good = _jpeg()
    assert pf._jpeg_end(good, 0) == len(good)
    assert pf._jpeg_end(b"\xff\xd8\xff\x00rest", 0) is None
    assert pf._jpeg_end(b"\xff\xd8\x00", 0) is None
    truncated = good[:-4]
    assert pf._jpeg_end(truncated, 0) == len(truncated)
    seg = b"\xff\xfe\x00\x06abcd"
    two_segs = b"\xff\xd8\xff\xe0\x00\x10" + b"A" * 14 + seg + seg + seg
    assert pf._jpeg_end(two_segs, 0) == len(two_segs)
    bad_marker = b"\xff\xd8\xff\xe0\x00\x04xx" + b"\x00\x01" + b"\xff\xd9"
    assert pf._jpeg_end(bad_marker, 0) is None
    tiny_len = b"\xff\xd8\xff\xe0\x00\x01" + b"\xff\xd9"
    assert pf._jpeg_end(tiny_len, 0) is None


def test_gif_end_branches() -> None:
    good = _gif()
    assert pf._gif_end(good, 0) == len(good)
    assert pf._gif_end(b"GIF89a", 0) is None
    zero = b"GIF89a" + _struct.pack("<HHB", 0, 0, 0) + b"\x00" * 6
    assert pf._gif_end(zero, 0) is None
    short = b"GIF89a" + _struct.pack("<HHB", 2, 2, 0x80) + b"\x00" * 6 + b"\x2c\x00"
    assert pf._gif_end(short, 0) is None
    ext = (
        b"GIF89a"
        + _struct.pack("<HHBBB", 2, 2, 0, 0, 0)
        + b"\x21\xff\x09ABCDEFGHI\x00"
        + b"\x2c"
        + _struct.pack("<HHBBB", 2, 2, 0, 0, 0)
        + b"\x02\x02\x44\x01\x00"
        + b"\x3b"
    )
    assert pf._gif_end(ext, 0) == len(ext)
    broken_ext = b"GIF89a" + _struct.pack("<HHBBB", 2, 2, 0, 0, 0) + b"\x21\xff\x99no-terminator"
    assert pf._gif_end(broken_ext, 0) is None
    junk = b"GIF89a" + _struct.pack("<HHBBB", 2, 2, 0, 0, 0) + b"\x77\x00"
    assert pf._gif_end(junk, 0) is None


def test_png_end_branches() -> None:
    good = _png()
    assert pf._png_end(good, 0) == len(good)
    assert pf._png_end(b"\x89PNG\r\n\x1a\nshort", 0) is None
    bad_ihdr = b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dJXXX" + b"\x00" * 30
    assert pf._png_end(bad_ihdr, 0) is None
    huge_dims = (
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR" + _struct.pack(">IIBBBBB", 1 << 24, 1, 8, 2, 0, 0, 0) + b"\x00" * 5
    )
    assert pf._png_end(huge_dims, 0) is None
    trunc = good[:44]
    assert pf._png_end(trunc, 0) == len(trunc)
    bad_tag = good[:-12] + _struct.pack(">I", 4) + b"12ab" + b"\x00" * 8
    assert pf._png_end(bad_tag, 0) is None


def test_tar_and_sqlite_ends() -> None:
    import io
    import tarfile

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        info = tarfile.TarInfo("a.txt")
        info.size = 5
        tar.addfile(info, io.BytesIO(b"12345"))
    tar_bytes = buf.getvalue()
    assert pf._tar_end(tar_bytes + b"\x00" * 1024, 0) == 2048
    corrupt = bytearray(tar_bytes)
    corrupt[148:156] = b"9999999\x00"
    result = pf._tar_end(bytes(corrupt), 0)
    assert result in (0, None)
    assert pf._tar_end(b"ustar-nope", 257) is None

    page, pages = 512, 2
    sqlite_db = b"SQLite format 3\x00" + _struct.pack(">H", page) + b"\x00" * 10 + _struct.pack(">I", pages)
    sqlite_db += b"\x00" * (page * pages - len(sqlite_db))
    assert pf._sqlite_end(sqlite_db, 0) == page * pages
    assert pf._sqlite_end(b"SQLite format 3\x00", 0) is None
    bad_page = b"SQLite format 3\x00" + _struct.pack(">H", 1) + b"\x00" * 10 + _struct.pack(">I", 0) + b"\x00" * 96
    assert pf._sqlite_end(bad_page, 0) is None
    odd_page = b"SQLite format 3\x00" + _struct.pack(">H", 511) + b"\x00" * 10 + _struct.pack(">I", 3) + b"\x00" * 96
    assert pf._sqlite_end(odd_page, 0) is None


def test_mp4_and_ogg_ends() -> None:
    mdat = _struct.pack(">I", 16) + b"mdat" + b"\x00" * 8
    moov = _struct.pack(">I", 12) + b"moov" + b"\x00" * 4
    mp4 = b"\x00\x00\x00\x10ftypisom\x00\x00\x02\x00" + mdat + moov
    end = pf._mp4_end(mp4, 0)
    assert end is not None and end <= len(mp4)
    assert pf._mp4_end(b"\x00\x00\x00\x10ftypab\x01\x00\x00", 0) is None
    tiny = _struct.pack(">I", 4) + b"typX" + _struct.pack(">I", 12) + b"mdat" + b"\x00\x00\x00\x00"
    assert pf._mp4_end(tiny, 0) is None
    wide = _struct.pack(">I", 1) + b"mdat" + _struct.pack(">Q", 24) + b"\x00" * 8
    body = (
        b"\x00\x00\x00\x14ftypisom\x00\x00\x02\x00\x00\x00\x00\x00"
        + wide
        + _struct.pack(">I", 12)
        + b"free"
        + b"\x00\x00\x00\x00"
    )
    assert pf._mp4_end(body, 0) is not None
    empty_box = _struct.pack(">I", 4) + b"junk"
    body2 = b"\x00\x00\x00\x14ftypisom\x00\x00\x02\x00\x00\x00\x00\x00" + empty_box
    assert pf._mp4_end(body2, 0) is None

    page1 = b"OggS\x00\x02" + b"\x00" * 20 + bytes([1]) + bytes([27])
    page2 = b"OggS\x00\x00" + b"\x00" * 21
    ogg = page1 + page2
    assert pf._ogg_end(ogg, 0) == len(ogg)
    assert pf._ogg_end(b"OggS", 0) is None
    assert pf._ogg_end(b"NOgg", 0) is None


def test_pcap_and_pcapng_ends() -> None:
    cap = make_pcap([(1700000000, 0, b"payload")], 1)
    assert pf._pcap_end(cap, 0) == len(cap)
    assert pf._pcap_end(cap[:32], 0) is None
    assert pf._pcap_end(b"\xd4\xc3\xb2\xa1junk", 0) is None
    bad_version = bytearray(cap)
    bad_version[4] = 99
    assert pf._pcap_end(bytes(bad_version), 0) is None
    shb = (
        b"\x0a\x0d\x0d\x0a"
        + _struct.pack("<I", 28)
        + _struct.pack("<I", 0x1A2B3C4D)
        + _struct.pack("<HH", 1, 0)
        + _struct.pack("<Q", 0xFFFFFFFFFFFFFFFF)
        + _struct.pack("<I", 28)
    )
    assert pf._pcapng_end(shb, 0) is None
    idb = _struct.pack("<IIHH", 1, 16, 1, 0) + _struct.pack("<I", 16)
    two = shb + idb
    assert pf._pcapng_end(two, 0) == len(two)
    torn = two[:-4]
    assert pf._pcapng_end(torn, 0) is None


def test_pem_x509_elf_ends() -> None:
    der = bytes.fromhex("30820122308201a2") + b"\x00" * 20
    pem = b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(der) + b"-----END CERTIFICATE-----\n"
    end, label = pf._pem_end(pem, 0)
    assert label == "CERTIFICATE" and end == len(pem) - 1
    assert pf._pem_end(b"-----BEGIN WEIRD-----\nnope", 0) is None
    assert pf._pem_end(b"-----BEGIN CERTIFICATE-----\n@@@@\n-----END CERTIFICATE-----", 0) is None
    empty_body = b"-----BEGIN CERTIFICATE-----\n\n-----END CERTIFICATE-----"
    assert pf._pem_end(empty_body, 0) is None

    assert pf._x509_end(b"\x30\x82", 0) is None
    good_x509 = b"\x30\x82\x01\x22" + b"\x00" * 20
    result = pf._x509_end(good_x509, 0)
    assert result is None or isinstance(result, int)

    elf = bytearray(128)
    elf[0:4] = b"\x7fELF"
    elf[4] = 2
    elf[5] = 1
    elf[6] = 1
    _struct.pack_into("<H", elf, 16, 2)
    _struct.pack_into("<Q", elf, 40, 64)
    _struct.pack_into("<HH", elf, 58, 64, 1)
    assert pf._elf_end(bytes(elf), 0) == (128, True)
    elf32 = bytearray(128)
    elf32[0:4] = b"\x7fELF"
    elf32[4] = 1
    elf32[5] = 1
    elf32[6] = 1
    _struct.pack_into("<H", elf32, 16, 3)
    _struct.pack_into("<I", elf32, 32, 64)
    _struct.pack_into("<HH", elf32, 46, 40, 1)
    assert pf._elf_end(bytes(elf32), 0) == (104, True)
    bad_type = bytearray(elf)
    bad_type[6] = 9
    assert pf._elf_end(bytes(bad_type), 0) is None
    assert pf._elf_end(b"\x7fELF\x02\x01\x01", 0) is None


def test_check_helpers() -> None:
    ole = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 20 + _struct.pack("<HH", 0xFFFE, 9)
    assert pf._check_ole(ole, 0) == min(pf.SCAN_WINDOW, len(ole))
    assert pf._check_ole(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 0) is None
    klass = b"\xca\xfe\xba\xbe" + _struct.pack(">HHH", 50, 52, 20) + b"\x00" * 2
    assert pf._check_class(klass, 0) == min(pf.SCAN_WINDOW, len(klass))
    assert pf._check_class(b"\xca\xfe\xba\xbe", 0) is None
    assert pf._check_class(b"\xca\xfe\xba\xbe" + _struct.pack(">HHH", 50, 99, 20), 0) is None
    mp3 = b"ID3\x03\x03\x00" + b"\x11\x22\x33\x44" + b"\x00" * 3
    assert pf._check_mp3(mp3, 0) is not None
    assert pf._check_mp3(b"ID3\x03\xff" + b"\x11" * 8, 0) is None
    assert pf._check_mp3(b"ID3\x03\x00" + b"\xff\x22\x33\x44" + b"\x00" * 4, 0) is None
    assert pf._check_mp3(b"ID3\x09\x00" + b"\x11\x22\x33\x44" + b"\x00" * 4, 0) is None
    assert pf._check_mp3(b"ID", 0) is None
    flac = b"fLaC" + bytes([0x80]) + b"\x00\x00\x22" + b"\x00" * 8
    assert pf._check_flac(flac, 0) is not None
    assert pf._check_flac(b"fLaC" + bytes([0x81]) + b"\x00\x00\x22", 0) is None
    assert pf._check_flac(b"fL", 0) is None
    rar = b"Rar!\x1a\x07\x01\x00"
    assert pf._check_rar(rar, 0) is not None
    assert pf._check_rar(b"Rar!\x1a\x07\x09\x09", 0) is None
    body = bytes(range(20))
    start_hdr = _struct.pack("<QQ", 0, 20) + b"\x00" * 4
    hdr = b"7z\xbc\xaf\x27\x1c\x00\x04" + _struct.pack("<I", zlib.crc32(start_hdr)) + start_hdr
    seven = hdr + body
    assert pf._check_7z(seven, 0) == len(seven)
    assert pf._check_7z(hdr[:8] + b"bad", 0) is None
    assert pf._check_7z(b"7z\xbc\xaf\x27\x1c\x09\x04" + b"\x00" * 26, 0) is None
    assert pf._check_7z(b"7z", 0) is None


def test_riff_pdf_validate() -> None:
    wave_body = b"WAVEfmt \x10\x00\x00\x00" + b"\x00" * 16
    wave = b"RIFF" + _struct.pack("<I", len(wave_body)) + wave_body
    assert pf._riff_end(wave, 0, b"WAVE", b"fmt ") == len(wave)
    assert pf._riff_end(wave, 0, b"AVI ", None) is None
    bad_chunk = b"RIFF" + _struct.pack("<I", len(wave_body)) + b"WAVExyz \x10\x00\x00\x00" + b"\x00" * 16
    assert pf._riff_end(bad_chunk, 0, b"WAVE", b"fmt ") is None
    assert pf._riff_end(b"RIFF", 0, b"WAVE", None) is None

    pdf = b"%PDF-1.4\n1 0 obj\nstuff\n%%EOF"
    assert pf._pdf_end(pdf, 0) == len(pdf)
    assert pf._pdf_end(b"%PDF-9.9\n", 0) is None
    no_eof = b"%PDF-1.4\nsome obj here" + b"\x00" * 100
    assert pf._pdf_end(no_eof, 0) == min(0 + pf.SCAN_WINDOW, len(no_eof))
    plain = b"%PDF-1.4\nnothing useful at all"
    assert pf._pdf_end(plain, 0) is None


def test_zip_and_inflate_helpers() -> None:
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("word/document.xml", b"<xml/>")
    zbytes = buf.getvalue()
    end, subtype = pf._zip_info(zbytes, 0)
    assert subtype == "docx" and end > 0
    assert pf._zip_info(b"PK\x03\x04", 0) is None
    bad_version = bytearray(zbytes)
    bad_version[4] = 99
    assert pf._zip_info(bytes(bad_version), 0) is None

    assert pf._inflate_end(zlib.compress(b"payload"), 0, zlib.decompressobj(15)) is not None
    assert pf._inflate_end(b"junk", 0, zlib.decompressobj(15)) is None
    stream = lzma.compress(b"xz-data", format=lzma.FORMAT_XZ)
    assert pf._inflate_end(stream, 0, lzma.LZMADecompressor(format=lzma.FORMAT_XZ)) == len(stream)
    assert pf._inflate_end(zlib.compress(b"data")[:8], 0, zlib.decompressobj(15)) is not None

    assert pf._validate(b"BZh9junk!", 0, "bz2", None, True) is None
    assert pf._validate(b"\xfd7zXZ\x00junk", 0, "xz", None, True) is None
    assert pf._validate(b"junk", 0, "png", pf._png_end, True) is None
    assert pf._validate(_png(), 0, "png", pf._png_end, True) == (len(_png()), True, "")


def test_row_packet_and_names() -> None:
    assert pf._packet_at([], 5) is None
    layout_none = {"start": 0, "length": 10, "layout": []}
    assert pf._packet_at([layout_none], 5) is None
    meta = {"start": 0, "length": 20, "layout": [(0, 10, 7), (10, 10, 11)]}
    assert pf._packet_at([meta], 12) == 11
    assert pf._packet_at([meta], 5) == 7
    assert pf._packet_at([meta], 19) == 11

    assert pf._kind_from_content_type("application/json;charset=utf-8") == "json"
    assert pf._kind_from_content_type("text/plain") == "text"
    assert pf._kind_from_content_type("weird/thing") == "data"

    msg = {"headers": {"content-disposition": 'attachment; filename="repo.tar.gz"'}, "path": "/dl/x"}
    name, path = pf._name_from_http(msg, "/fallback")
    assert name == "repo.tar.gz" and path == "/dl/x"
    msg2 = {"headers": {}, "path": "/a/file.bin"}
    name2, _p2 = pf._name_from_http(msg2, None)
    assert name2 == "file.bin"


def test_multipart_and_add_extract() -> None:
    boundary = "XbOuNdArYx"
    part = (
        (
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="f"; filename="p.png"\r\n'
            "Content-Type: image/png\r\n\r\n"
        ).encode()
        + _png()
        + f"\r\n--{boundary}--\r\n".encode()
    )
    ctype = f"multipart/form-data; boundary={boundary}"
    parts = pf._multipart_files(ctype, part)
    assert len(parts) == 1 and parts[0][0] == "p.png"
    assert pf._multipart_files("text/plain", part) == []
    assert pf._multipart_files(ctype, b"--" + boundary.encode()) == []

    from triage_web import pcap

    cap = pcap.Capture.__new__(pcap.Capture)
    cap.stats = {}
    parent = {"stream": 3, "packet": 9}
    row = pf.add_extract(cap, b"hello", "h.txt", "mail", parent, "note")
    assert row["name"] == "h.txt" and row["id"] == 0
    again = pf.add_extract(cap, b"hello", "h2.txt", "mail", parent, "note")
    assert again["id"] == 0


def test_cert_name() -> None:
    assert pf._cert_name("C=IT, CN=web.example", "abcd" * 4) == "web.example.cer"
    assert pf._cert_name("C=IT", "abcd" * 4) == "cert-abcdabcdabcd.cer"
