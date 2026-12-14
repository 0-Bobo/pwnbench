from __future__ import annotations

import hashlib
import hmac
import io
import re
import struct
import zipfile
import zlib

from triage_web import pcap, pcap_files, pcap_stego

MAX_ARCHIVES = 10
MAX_MEMBERS = 20
MAX_MEMBER_BYTES = 16 * 1024 * 1024
MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
MAX_CANDIDATES = 200
MAX_CUES = 500
CUE_WINDOW = 120
_AES_METHOD = 99
_AES_EXTRA = 0x9901
_AES_KEY_BYTES = {1: 16, 2: 24, 3: 32}
_CUE_RE = re.compile(rb"(?<![A-Za-z])(?:password|passphrase|passwd|passw|pass|pwd|pw)(?![A-Za-z])", re.IGNORECASE)
_QUOTED_RE = re.compile("[\"'«“]([^\"'«»“”\r\n]{3,64})[\"'»”]")
_TOKEN_RE = re.compile("[^\\s\"'«»“”=:,;&<>()]{3,64}")


class _Rejected(Exception):
    pass


_FAILURES = (
    _Rejected,
    RuntimeError,
    ImportError,
    zipfile.BadZipFile,
    zlib.error,
    struct.error,
    ValueError,
    OSError,
    NotImplementedError,
    EOFError,
)


def candidates(capture: pcap.Capture) -> list[str]:
    quoted: list[str] = []
    plain: list[str] = []
    seen = 0
    for entry in capture.stats.get("_stream_material") or []:
        if entry.get("tls_class"):
            continue
        data = entry["data"]
        for match in _CUE_RE.finditer(data):
            seen += 1
            if seen > MAX_CUES:
                break
            window = data[match.end() : match.end() + CUE_WINDOW].decode("utf-8", "replace")
            quoted.extend(_QUOTED_RE.findall(window))
            for value in _TOKEN_RE.findall(window)[:8]:
                plain.extend((value, value.rstrip(".!?")))
    return list(dict.fromkeys(quoted + plain))[:MAX_CANDIDATES]


def _aes_parameters(info: zipfile.ZipInfo) -> tuple[int, int]:
    pos = 0
    extra = info.extra
    while pos + 4 <= len(extra):
        tag, size = struct.unpack_from("<HH", extra, pos)
        if tag == _AES_EXTRA and size >= 7 and pos + 11 <= len(extra):
            strength = extra[pos + 8]
            if strength not in _AES_KEY_BYTES:
                break
            return _AES_KEY_BYTES[strength], struct.unpack_from("<H", extra, pos + 9)[0]
        pos += 4 + size
    raise _Rejected("unsupported AES parameters")


def _read_aes(data: bytes, info: zipfile.ZipInfo, password: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    key_bytes, method = _aes_parameters(info)
    name_length, extra_length = struct.unpack_from("<HH", data, info.header_offset + 26)
    start = info.header_offset + 30 + name_length + extra_length
    stored = data[start : start + info.compress_size]
    salt_bytes = key_bytes // 2
    if len(stored) < salt_bytes + 12:
        raise _Rejected("truncated member")
    derived = hashlib.pbkdf2_hmac("sha1", password, stored[:salt_bytes], 1000, 2 * key_bytes + 2)
    if derived[-2:] != stored[salt_bytes : salt_bytes + 2]:
        raise _Rejected("wrong password")
    cipher = stored[salt_bytes + 2 : -10]
    tag = hmac.new(derived[key_bytes : 2 * key_bytes], cipher, hashlib.sha1).digest()[:10]
    if not hmac.compare_digest(tag, stored[-10:]):
        raise _Rejected("authentication failed")
    counters = b"".join(n.to_bytes(16, "little") for n in range(1, (len(cipher) + 15) // 16 + 1))
    stream = Cipher(algorithms.AES(derived[:key_bytes]), modes.ECB()).encryptor().update(counters)
    mixed = int.from_bytes(cipher, "little") ^ int.from_bytes(stream[: len(cipher)], "little")
    plain = mixed.to_bytes(len(cipher), "little")
    if method == zipfile.ZIP_STORED:
        return plain
    if method != zipfile.ZIP_DEFLATED:
        raise _Rejected("unsupported compression")
    return zlib.decompressobj(-15).decompress(plain, MAX_MEMBER_BYTES + 1)


def _read_member(data: bytes, archive: zipfile.ZipFile, info: zipfile.ZipInfo, password: str) -> bytes:
    secret = password.encode("utf-8")
    if info.compress_type == _AES_METHOD:
        content = _read_aes(data, info, secret)
    else:
        with archive.open(info, pwd=secret) as handle:
            content = handle.read(MAX_MEMBER_BYTES + 1)
    if len(content) > MAX_MEMBER_BYTES:
        raise _Rejected("member exceeds the size limit")
    return content


def is_encrypted(data: bytes) -> bool:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            return any(info.flag_bits & 1 for info in archive.infolist()[:MAX_MEMBERS])
    except _FAILURES:
        return False


def _open_with(
    data: bytes, archive: zipfile.ZipFile, members: list[zipfile.ZipInfo], password: str
) -> list[tuple[str, bytes]]:
    opened: list[tuple[str, bytes]] = []
    total = 0
    for info in members:
        try:
            content = _read_member(data, archive, info, password)
        except _FAILURES:
            break
        total += len(content)
        if total > MAX_ARCHIVE_BYTES:
            break
        opened.append((info.filename, content))
    return opened


def read_members(data: bytes, passwords: list[str]) -> tuple[str | None, list[tuple[str, bytes]]]:
    if len(data) > MAX_ARCHIVE_BYTES:
        return None, []
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            members = [
                info
                for info in archive.infolist()[:MAX_MEMBERS]
                if info.flag_bits & 1 and not info.is_dir() and info.file_size <= MAX_MEMBER_BYTES
            ]
            for password in passwords:
                opened = _open_with(data, archive, members, password)
                if opened:
                    return password, opened
    except _FAILURES:
        return None, []
    return None, []


def open_file(capture: pcap.Capture, file_id: int, passwords: list[str], flag_pattern: str | None) -> list[dict]:
    row, data = pcap_files.get_file(capture, file_id)
    password, members = read_members(data, passwords)
    if password is None:
        row["note"] = "encrypted, no password from the capture opened it; type one and press Check"
        return []
    row["note"] = f'opened with the password "{password}"'
    found: list[dict] = []
    with pcap.flag_shape(pcap.compile_flag_format(capture.stats.get("_flag_format"))):
        for name, content in members:
            member = pcap_files.add_extract(
                capture, content, pcap_files.clean_name(name), "unzipped", row, f"member of file {file_id}"
            )
            location = {"stream": row["stream"], "packet": row["packet"], "file": member["id"]}
            for finding in pcap_stego._findings(content.decode("utf-8", "replace"), name, location, flag_pattern):
                found.append({**finding, "strategy": "archive", "detail": f"inside {row['name'] or 'a zip'}"})
    return found


def annotate(capture: pcap.Capture, body: dict, flag_pattern: str | None) -> list[dict]:
    targets = []
    for row in body["files"]:
        if row["kind"] != "zip":
            continue
        row["encrypted"] = is_encrypted(pcap_files.get_file(capture, row["id"])[1])
        if row["encrypted"]:
            targets.append(row["id"])
    found: list[dict] = []
    if targets:
        passwords = candidates(capture)
        for file_id in targets[:MAX_ARCHIVES]:
            found.extend(open_file(capture, file_id, passwords, flag_pattern))
    body["files"] = [entry["row"] for entry in capture.stats.get("_files") or []]
    return found
