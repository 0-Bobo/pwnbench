from __future__ import annotations

import hashlib
import hmac
import io
import struct
import zipfile
import zlib

import pytest
from fastapi.testclient import TestClient
from test_pcap_files import _http_flow, _http_response, _png, _upload
from test_pcap_tls import tcp_flow

from triage_web import pcap_archives, pcap_files, pcap_images, pcap_stego, server


@pytest.fixture
def client() -> TestClient:
    return TestClient(server.app)


@pytest.fixture(autouse=True)
def no_external_tools(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_images, "find_ocr", lambda: None)
    monkeypatch.setattr(pcap_stego, "find_tool", lambda name: None)


def _zip(name: str, stored: bytes, method: int, size: int, crc: int, extra: bytes = b"") -> bytes:
    raw = name.encode()
    sizes = (crc, len(stored), size, len(raw), len(extra))
    local = struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 1, method, 0, 0, *sizes) + raw + extra + stored
    central = struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, 1, method, 0, 0, *sizes, 0, 0, 0, 0, 0)
    central += raw + extra
    end = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, len(central), len(local), 0)
    return local + central + end


def _zipcrypto(name: str, content: bytes, password: bytes) -> bytes:
    keys = [0x12345678, 0x23456789, 0x34567890]

    def crc_step(crc: int, byte: int) -> int:
        return zlib.crc32(bytes([byte]), crc ^ 0xFFFFFFFF) ^ 0xFFFFFFFF

    def update(byte: int) -> None:
        keys[0] = crc_step(keys[0], byte)
        keys[1] = ((keys[1] + (keys[0] & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
        keys[2] = crc_step(keys[2], keys[1] >> 24)

    for byte in password:
        update(byte)
    crc = zlib.crc32(content)
    out = bytearray()
    for byte in bytes(11) + bytes([crc >> 24]) + content:
        temp = keys[2] | 2
        out.append(byte ^ (((temp * (temp ^ 1)) >> 8) & 0xFF))
        update(byte)
    return _zip(name, bytes(out), 0, len(content), crc)


def _aes_zip(name: str, content: bytes, password: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    salt = bytes(range(16))
    derived = hashlib.pbkdf2_hmac("sha1", password, salt, 1000, 66)
    compressor = zlib.compressobj(wbits=-15)
    packed = compressor.compress(content) + compressor.flush()
    encryptor = Cipher(algorithms.AES(derived[:32]), modes.ECB()).encryptor()
    stream = encryptor.update(b"".join(n.to_bytes(16, "little") for n in range(1, len(packed) // 16 + 2)))
    cipher = bytes(a ^ b for a, b in zip(packed, stream, strict=False))
    tag = hmac.new(derived[32:64], cipher, hashlib.sha1).digest()[:10]
    stored = salt + derived[64:] + cipher + tag
    extra = struct.pack("<HHH2sBH", 0x9901, 7, 2, b"AE", 3, 8)
    return _zip(name, stored, 99, len(content), 0, extra)


def _multipart(filename: str, content: bytes) -> bytes:
    body = (
        b'--XyZ\r\nContent-Disposition: form-data; name="nofile"\r\n\r\n12345\r\n'
        b'--XyZ\r\nContent-Disposition: form-data; name="upload"; filename="' + filename.encode() + b'"\r\n'
        b"Content-Type: application/octet-stream\r\n\r\n" + content + b"\r\n--XyZ--\r\n"
    )
    head = (
        "POST /up HTTP/1.1\r\nHost: c2.example\r\nContent-Type: multipart/form-data; boundary=XyZ\r\n"
        f"Content-Length: {len(body)}\r\n\r\n"
    )
    return head.encode() + body


def _capture(client: TestClient, archive: bytes, chat: bytes) -> dict:
    frames = _http_flow(_http_response(b"ok"), _multipart("secret.zip", archive))
    frames += tcp_flow(chat, b"", sport=40111, dport=12345)
    return _upload(client, frames)


def _by_source(body: dict, source: str) -> list[dict]:
    return [r for r in body["files"] if r["source"] == source]


def _found(body: dict) -> list[str]:
    return [f["value"] for f in body["findings"] if f["strategy"] == "archive"]


def _secret_row(body: dict) -> dict:
    return next(r for r in body["files"] if r["name"] == "secret.zip")


def test_multipart_uploads_are_listed_as_named_files(client: TestClient) -> None:
    png = _png(40, 30)
    body = _upload(client, _http_flow(_http_response(b"ok"), _multipart("cat.png", png)))
    row = next(r for r in body["files"] if r["name"] == "cat.png")
    assert row["kind"] == "png" and row["source"] == "http_body"
    assert client.get(f"/api/pcap/file/{body['capture_id']}/{row['id']}").content == png


def test_identical_files_across_many_streams_collapse_into_a_count(client: TestClient) -> None:
    frames: list[bytes] = []
    for number in range(8):
        frames += tcp_flow(b"GET / HTTP/1.1\r\n\r\n", _http_response(_png(40, 30)), sport=41000 + number, dport=80)
    rows = [r for r in _upload(client, frames)["files"] if r["kind"] == "png"]
    assert len(rows) == pcap_files.MAX_COPIES
    assert sum(r["count"] for r in rows) == 8


@pytest.mark.parametrize("build", [_zipcrypto, _aes_zip])
def test_encrypted_zip_is_opened_with_a_password_sent_in_the_capture(client: TestClient, build) -> None:
    archive = build("notes.txt", "flag{caffè_n0t3s}".encode(), b"pw7synthetic")
    body = _capture(client, archive, 'La password per il file? La password è "pw7synthetic"'.encode())
    assert _by_source(body, "unzipped")[0]["name"] == "notes.txt"
    assert _secret_row(body)["encrypted"] is True
    assert "pw7synthetic" in _secret_row(body)["note"]
    assert _found(body) == ["flag{caffè_n0t3s}"]


@pytest.mark.parametrize("chat", [b"PASS hunter22\r\n", b"pwd=hunter22&x=1", b"the password is hunter22, ok?"])
def test_password_cues_in_common_forms_are_found(client: TestClient, chat: bytes) -> None:
    body = _capture(client, _zipcrypto("a.txt", b"flag{cue_forms}", b"hunter22"), chat)
    assert _found(body) == ["flag{cue_forms}"]


def test_unrelated_words_are_not_tried_and_a_typed_password_opens_it(client: TestClient) -> None:
    archive = _zipcrypto("a.txt", b"flag{typed_by_user}", b"correcthorse")
    body = _capture(client, archive, b"correcthorse battery staple")
    assert not _by_source(body, "unzipped")
    row = _secret_row(body)
    assert "no password" in row["note"]
    url = f"/api/pcap/stego/{body['capture_id']}/{row['id']}"
    wrong = client.post(url, data={"password": "nope"})
    assert wrong.status_code == 200, wrong.text
    assert not _by_source(wrong.json(), "unzipped")
    right = client.post(url, data={"password": "correcthorse"})
    assert [f["value"] for f in right.json()["findings"]] == ["flag{typed_by_user}"]


def test_oversized_member_is_not_extracted(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_archives, "MAX_MEMBER_BYTES", 8)
    body = _capture(client, _zipcrypto("a.txt", b"flag{too_large_here}", b"pw123456"), b"password: pw123456")
    assert not _by_source(body, "unzipped")


@pytest.mark.parametrize(
    "archive",
    [
        b"PK\x03\x04garbage",
        _zip("a.txt", bytes(32), 99, 4, 0, struct.pack("<HHH2sBH", 0x9901, 7, 2, b"AE", 9, 8)),
        _zip("a.txt", bytes(32), 99, 4, 0),
    ],
)
def test_malformed_archives_fail_closed(archive: bytes) -> None:
    assert pcap_archives.read_members(archive, ["x"]) == (None, [])


def test_aes_zip_that_declares_a_host_system_in_its_version_is_recognised(client: TestClient) -> None:
    archive = bytearray(_aes_zip("notes.txt", b"flag{host_byte}", b"pw123456"))
    archive[4:6] = struct.pack("<H", 0x0333)
    body = _capture(client, bytes(archive), b"password: pw123456")
    assert _secret_row(body)["kind"] == "zip"
    assert _found(body) == ["flag{host_byte}"]


def test_plain_zip_is_left_alone(client: TestClient) -> None:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as handle:
        handle.writestr("a.txt", "hello")
    body = _capture(client, buffer.getvalue(), b"password: x1234567")
    assert not _by_source(body, "unzipped")
    assert _secret_row(body)["encrypted"] is False
