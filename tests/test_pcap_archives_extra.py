from __future__ import annotations

import hashlib
import hmac
import io
import struct
import zipfile
import zlib

import pytest
from fastapi.testclient import TestClient
from test_pcap_archives import _aes_zip, _capture

from triage_web import pcap, pcap_archives, pcap_files, server


def _client() -> TestClient:
    return TestClient(server.app)


def _cap(material: list[dict]) -> pcap.Capture:
    return pcap.Capture("pcap", "little", 0, (2, 4), 65535, 1, [], {"_stream_material": material})


def test_candidates_skip_tls_classified_material() -> None:
    cap = _cap([{"tls_class": "tls", "data": b"password secret-hunt"}])
    assert pcap_archives.candidates(cap) == []


def test_candidates_stop_after_the_cue_budget() -> None:
    data = b"password pass pw " * 600
    cap = _cap([{"data": data}])
    out = pcap_archives.candidates(cap)
    assert len(out) <= pcap_archives.MAX_CANDIDATES


def test_is_encrypted_returns_false_for_garbage() -> None:
    assert pcap_archives.is_encrypted(b"PK\x03\x04truncated-garbage") is False


def test_aes_parameters_skip_an_earlier_extra_field() -> None:
    info = zipfile.ZipInfo("s.zip")
    prefix = struct.pack("<HH", 0x28CA, 4) + b"abcd"
    info.extra = prefix + struct.pack("<HHH2sBH", 0x9901, 7, 2, b"AE", 3, 8)
    assert pcap_archives._aes_parameters(info) == (32, 8)


def test_aes_parameters_reject_an_unknown_strength() -> None:
    info = zipfile.ZipInfo("s.zip")
    info.extra = struct.pack("<HHH2sBH", 0x9901, 7, 2, b"AE", 9, 8)
    with pytest.raises(pcap_archives._Rejected):
        pcap_archives._aes_parameters(info)


def _aes_stored(content: bytes, password: bytes, method: int = 8) -> tuple[bytes, bytes, zipfile.ZipInfo]:
    salt = bytes(range(16))
    derived = hashlib.pbkdf2_hmac("sha1", password, salt, 1000, 2 * 32 + 2)
    compressor = zlib.compressobj(wbits=-15)
    packed = compressor.compress(content) + compressor.flush() if method == zipfile.ZIP_DEFLATED else content
    encryptor = (
        __import__("cryptography")
        .hazmat.primitives.ciphers.Cipher(
            __import__("cryptography").hazmat.primitives.ciphers.algorithms.AES(derived[:32]),
            __import__("cryptography").hazmat.primitives.ciphers.modes.ECB(),
        )
        .encryptor()
    )
    stream = encryptor.update(b"".join(n.to_bytes(16, "little") for n in range(1, len(packed) // 16 + 2)))
    cipher = bytes(a ^ b for a, b in zip(packed, stream, strict=False))
    tag = hmac.new(derived[32:64], cipher, hashlib.sha1).digest()[:10]
    stored = salt + derived[64:] + cipher + tag
    info = zipfile.ZipInfo("name")
    info.header_offset = 0
    info.compress_size = len(stored)
    info.compress_type = 99
    info.extra = struct.pack("<HHH2sBH", 0x9901, 7, 2, b"AE", 3, method)
    data = b"\x00" * 26 + struct.pack("<HH", 4, 0) + b"name" + stored
    return data, stored, info


def test_read_aes_rejects_truncated_member() -> None:
    data, _stored, info = _aes_stored(b"abc", b"pw")
    info.compress_size = 10
    data = data[: 30 + 4 + 10]
    with pytest.raises(pcap_archives._Rejected):
        pcap_archives._read_aes(data, info, b"pw")


def test_read_aes_rejects_a_wrong_password() -> None:
    data, _stored, info = _aes_stored(b"abc", b"right")
    with pytest.raises(pcap_archives._Rejected):
        pcap_archives._read_aes(data, info, b"wrong")


def test_read_aes_rejects_a_bad_authentication_tag() -> None:
    _data, stored, info = _aes_stored(b"abc", b"pw")
    corrupt = bytearray(stored)
    corrupt[18] ^= 0xFF
    corrupt = bytes(corrupt)
    data2 = b"\x00" * 26 + struct.pack("<HH", 4, 0) + b"name" + corrupt
    info2 = zipfile.ZipInfo("name")
    info2.header_offset = 0
    info2.compress_size = len(corrupt)
    info2.extra = info.extra
    with pytest.raises(pcap_archives._Rejected):
        pcap_archives._read_aes(data2, info2, b"pw")


def test_read_aes_returns_stored_plaintext_when_method_is_stored() -> None:
    content = b"plain bytes!!"
    data, _stored, info = _aes_stored(content, b"pw", method=zipfile.ZIP_STORED)
    out = pcap_archives._read_aes(data, info, b"pw")
    assert out == content


def test_read_aes_rejects_unsupported_compression() -> None:
    data, _stored, info = _aes_stored(b"abc", b"pw", method=99)
    with pytest.raises(pcap_archives._Rejected):
        pcap_archives._read_aes(data, info, b"pw")


def test_read_member_rejects_an_oversized_aes_member(monkeypatch: pytest.MonkeyPatch) -> None:
    content = b"0123456789abcdef0123456789abcdef"
    data, _stored, info = _aes_stored(content, b"pw", method=zipfile.ZIP_STORED)
    monkeypatch.setattr(pcap_archives, "MAX_MEMBER_BYTES", 8)
    with pytest.raises(pcap_archives._Rejected):
        pcap_archives._read_member(data, None, info, "pw")


def test_open_with_stops_when_the_archive_budget_is_exhausted(monkeypatch: pytest.MonkeyPatch) -> None:
    sizes = {"a.txt": 16, "b.txt": 100}

    def fake_read_member(data, archive, info, password):
        content = b"z" * sizes[info.filename]
        if len(content) > pcap_archives.MAX_MEMBER_BYTES:
            raise pcap_archives._Rejected("member exceeds the size limit")
        return content

    monkeypatch.setattr(pcap_archives, "_read_member", fake_read_member)
    monkeypatch.setattr(pcap_archives, "MAX_ARCHIVE_BYTES", 50)
    archive = zipfile.ZipFile(io.BytesIO(b"PK\x05\x06" + b"\x00" * 18))
    members = []
    for name in sizes:
        info = zipfile.ZipInfo(name)
        info.flag_bits |= 1
        members.append(info)
    opened = pcap_archives._open_with(b"", archive, members, "pw")
    assert [name for name, _ in opened] == ["a.txt"]


def test_read_members_rejects_an_oversized_archive(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_archives, "MAX_ARCHIVE_BYTES", 8)
    assert pcap_archives.read_members(b"x" * 9, ["pw"]) == (None, [])


def test_open_file_annotates_the_opened_archive() -> None:
    archive = _aes_zip("s.zip", b"flag{aes_ok}", b"hunter2")
    with _client() as client:
        _capture(client, archive, b"the password is 'hunter2' ok")
        capture = list(pcap._CAPTURES.values())[-1]
        rows = pcap_files.build_files(capture, capture.stats.get("_stream_material") or [])
        zrow = next(r for r in rows if r.get("kind") == "zip")
        found = pcap_archives.open_file(capture, zrow["id"], ["hunter2"], None)
        assert any("flag{aes_ok}" in str(f) for f in found)
